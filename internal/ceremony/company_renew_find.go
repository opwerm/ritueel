package ceremony

import (
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/trustset"
	"ritueel.id/ritueel/internal/wanted"
)

// This file finds that the yearly renewal of a company's root is due (record 0007, rules 15, 16 and 18). It is due
// from renewalDueMonths before the first of three ends: the root list, and the certificate and the OpenPGP primary of
// the card of the year. The root list ends 13 months after it was signed, so it is the yearly clock. The card of the
// year is the one whose key signed longest ago; a birth counts for both keys, and a tie goes to the lower label. A
// certificate root has no primary, so its renewal is of two ends.

// noCompanyRenewalWith is the usage error of --with where no renewal of a company's root is planned.
const noCompanyRenewalWith = "--with and --reason name the card that signs a renewal of a company's root in place of the card of the year, " +
	"and no such renewal is due in this bundle: leave them out"

// noCompanyRenewalWithout is the usage error of --allow-missing where no renewal of a company's root is planned.
const noCompanyRenewalWithout = "--allow-missing lets a renewal of a company's root go on without the new request of a service, " +
	"and no such renewal is planned in this bundle: leave it out"

// dueCompanyRenewal is a renewal of a company's root as Find judged it.
type dueCompanyRenewal struct {
	// label is the key that renews, on the card card of the serial number serial, in row row. year is the label of the
	// card of the year and yearCard its card file; reason says why another signs, and is empty when label is year.
	label, card, serial, year, yearCard, reason string
	row                                         int64
	pin, fingerprint                            string
	name, address                               string
	test                                        bool
	// certificateOnly is the marker of the plan of the birth: a root without an OpenPGP primary.
	certificateOnly bool
	minFirmware     string
	// setDir is the newest completed trust set, and list, caBundle and keyring are its files. earlier and dead are the
	// history of the root lists. A certificate root has no keyring.
	setDir                  string
	list, caBundle, keyring []byte
	earlier                 []history.RootList
	dead                    []int64
	// crls are the CRLs of the set, by the label of the key: from the first intermediate on, a key has one.
	crls map[string][]byte
	// entries are the entries that the next CRL of such a key must have, by the label of the key ([NextCRLEntries]).
	entries map[string][]pki.CRLEntry
	// asked is the request for an intermediate that this ceremony signs too, or nil.
	asked *askedIntermediate
	// intermediates are those of the wanted delegations, and without the names of --allow-missing, sorted.
	intermediates []CompanyIntermediate
	without       []string
	// the ends before the renewal: of the certificate and the primary of the key that renews, and of the root list
	certEnd, primaryEnd, listEnd time.Time
	// first is the first end of what is due, firstWhat what it is of, and at the clock of Find.
	first     time.Time
	firstWhat string
	at        time.Time
	// cloud is where the keys of a root in the cloud key service are; nil for a root on cards, which alone has a card.
	cloud *dueCloud
}

// RenewsCompany reports whether this apply is the renewal of the company's root and signs no intermediate beside it.
func (f *Found) RenewsCompany() bool {
	return f != nil && f.company != nil && f.company.renewal != nil && !f.SignsIntermediate()
}

// input is what the trust set of the renewal is made from, without the ceremony time and the serials.
func (r *dueCompanyRenewal) input() CompanyRenewIn {
	in := r.oldInput(r.label)
	in.PreviousCRLs, in.Entries = r.crls, r.entries[r.label]
	return in
}

// cardOfTheYear is the label whose key signed longest ago; a tie goes to the lower label (record 0007, rule 16).
func cardOfTheYear(used map[string]int) string {
	year := ""
	for _, l := range slices.Sorted(maps.Keys(used)) {
		if year == "" || used[l] < used[year] {
			year = l
		}
	}
	return year
}

// companyKeyNow is what the newest set holds of one key, and the ends that its renewal would move. signed is when its
// root list was signed.
type companyKeyNow struct {
	pin, fingerprint            string
	cert, primary, list, signed time.Time
}

// companyRenewalDue says whether apply renews at the time at what first ends at first.
func companyRenewalDue(first, at time.Time) bool {
	return !first.After(mustMonths(at, renewalDueMonths))
}

// newestCompanySet reads the newest completed trust set of a company whose root is made, for its renewal and for
// status. made is the plan of the birth and st the state of the history.
func newestCompanySet(fsys fsx.FS, made *files.CompanyBirthPlan, st *history.State) (*dueCompanyRenewal, error) {
	if st.NewestListed == nil {
		return nil, fmt.Errorf("the root of this company is made, and no ceremony record lists a trust set: run ritueel check history; nothing was written")
	}
	r := &dueCompanyRenewal{name: made.Name, address: made.ReleaseAddress, test: made.Test, certificateOnly: made.CertificateOnly,
		setDir: trustDir + "/" + st.NewestListed.Name, earlier: st.Lists, dead: st.DeadNumbers}
	for _, f := range []struct {
		name string
		to   *[]byte
	}{{trustset.RootListFile, &r.list}, {trustset.CABundleFile, &r.caBundle}, {trustset.KeyringFile, &r.keyring}} {
		if made.CertificateOnly && f.name == trustset.KeyringFile {
			continue // the plan of the birth says so, and the history refused a set that holds one
		}
		var err error
		if *f.to, err = fsx.ReadFile(fsys, r.setDir+"/"+f.name); err != nil {
			return nil, fmt.Errorf("%s/%s cannot be read, and nothing was written: %w", jsonset.EscapeExact(r.setDir), f.name, err)
		}
	}
	for _, k := range made.Keys {
		name := crlFileName(k.Label)
		data, err := fsx.ReadFile(fsys, r.setDir+"/"+name)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			return nil, fmt.Errorf("%s/%s cannot be read, and nothing was written: %w", jsonset.EscapeExact(r.setDir), name, err)
		}
		if r.crls == nil {
			r.crls, r.entries = map[string][]byte{}, map[string][]pki.CRLEntry{}
		}
		r.crls[k.Label] = data
		if r.entries[k.Label], err = NextCRLEntries(fsys, st, k.Label, nil); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// oldInput is the input of [readCompanyOld] for the key of the label.
func (r *dueCompanyRenewal) oldInput(label string) CompanyRenewIn {
	return CompanyRenewIn{Name: r.name, Address: r.address, Test: r.test, CertificateOnly: r.certificateOnly, Label: label,
		PreviousList: r.list, PreviousCABundle: r.caBundle, PreviousKeyring: r.keyring}
}

// readCompanyKey is what the newest set holds of the key of the label. A certificate root has no fingerprint, and its
// end of the primary is the zero time.
func readCompanyKey(r *dueCompanyRenewal, label string) (companyKeyNow, error) {
	var k companyKeyNow
	old, err := readCompanyOld(r.oldInput(label))
	if err != nil {
		return k, fmt.Errorf("the newest trust set cannot be read for a renewal, and nothing was written: %w", err)
	}
	c, err := x509.ParseCertificate(old.certs[old.at])
	if err != nil {
		return k, ownErr(err, "the certificate of %s does not parse", label)
	}
	if !r.certificateOnly {
		if k.primary, err = primaryEnd(old.keys[old.at], old.primaries[old.at].Created()); err != nil {
			return k, err
		}
	}
	k.pin, k.fingerprint = old.list.Roots[old.at].X509SPKISHA256, old.list.Roots[old.at].OpenPGPFingerprint
	k.cert, k.list, k.signed = c.NotAfter, old.list.ExpiresAt, old.list.SignedAt
	return k, nil
}

// firstEnd is the first of the ends, and what it is the end of: whose names the card or the key. A certificate root has no primary: its end is the zero
// time, which is no end.
func firstEnd(cert, primary, list time.Time, whose string) (time.Time, string) {
	first, what := list, "the root list"
	if cert.Before(first) {
		first, what = cert, "the certificate of the "+whose
	}
	if !primary.IsZero() && primary.Before(first) {
		first, what = primary, "the OpenPGP primary of the "+whose
	}
	return first, what
}

// companyTurn is a company whose root signs next: the card of the year with its ends, before it is known who signs. A
// root in the cloud key service has one key, which signs every time, and no card.
type companyTurn struct {
	companyWanted
	r    *dueCompanyRenewal
	year files.CompanyKeyPlan
	ends companyKeyNow
}

// companyTurnOf reads the newest trust set and tells the card of the year.
func companyTurnOf(w companyWanted) (*companyTurn, error) {
	in, made := w.in, w.past.root()
	if in.Now == nil {
		return nil, errors.New("there is no clock, so it cannot be judged whether a renewal is due")
	}
	at, err := Env{Now: in.Now}.now()
	if err != nil {
		return nil, err
	}
	r, err := newestCompanySet(in.FS, made, w.st)
	if err != nil {
		return nil, err
	}
	r.minFirmware, r.at = w.s.Policy.MinFirmware, at
	r.year = cardOfTheYear(w.past.used)
	i := slices.IndexFunc(made.Keys, func(k files.CompanyKeyPlan) bool { return k.Label == r.year })
	if i < 0 {
		return nil, ownf("the birth of the history has no key of the card of the year; nothing was written")
	}
	year := made.Keys[i]
	r.yearCard = year.Card
	ends, err := readCompanyKey(r, r.year)
	if err != nil {
		return nil, err
	}
	r.first, r.firstWhat = firstEnd(ends.cert, ends.primary, ends.list, w.past.whose(year.Label, year.Card))
	return &companyTurn{companyWanted: w, r: r, year: year, ends: ends}, nil
}

// asksForMade reports whether the wanted files still ask for the root that the birth made.
func (w companyWanted) asksForMade() bool {
	if w.past.cloud != nil {
		return sameCloud(w.past.cloud, w.s, w.rf.roots[0].Test)
	}
	return sameCompany(w.in.FS, w.past.made, w.s, w.rf.roots[0].Test, w.cards)
}

// due reports whether the renewal is due.
func (c *companyTurn) due() bool { return companyRenewalDue(c.r.first, c.r.at) }

// findCompanyRenewal is Find for a company whose root is made: it plans the renewal when it is due. The wanted files
// must still ask for what the birth made, since a renewal changes no subject and no card.
func findCompanyRenewal(in FindInput, s *wanted.Settings, rf rootFiles, cardFiles []*wanted.Card, st *history.State, past companyPast) (*Found, error) {
	turn, err := companyTurnOf(companyWanted{in: in, s: s, rf: rf, cards: cardFiles, st: st, past: past})
	if err != nil {
		return nil, err
	}
	if past.cloud != nil {
		return turn.cloudRenewal()
	}
	r, year, due := turn.r, turn.year, turn.due()
	if !turn.asksForMade() {
		msg := "the root of this company is made, in the ceremony history/" + jsonset.EscapeExact(past.madeIn) +
			", and the wanted files ask for another: a renewal changes no name, address, test mark, label or card, and no other ceremony of a company's root is built"
		if due {
			msg += "; a renewal is due: put ritueel.yaml, the root files and the card files back to what the birth was made from, and run apply again"
		}
		return nil, fmt.Errorf("%w: %s; nothing was written", ErrNotFirst, msg)
	}

	if !due {
		if in.With != "" || in.Reason != "" {
			return nil, &UsageError{Msg: noCompanyRenewalWith}
		}
		if len(in.WithoutRequest) != 0 {
			return nil, &UsageError{Msg: noCompanyRenewalWithout}
		}
		found := &Found{Settings: s, State: st, company: &dueCompany{made: true}}
		found.Notes = []string{fmt.Sprintf("the root of this company is made, in the ceremony history/%s: check the records with ritueel check history; "+
			"the next renewal is due from %s, %d months before %s ends on %s, and the card of the year is %s (key %s)",
			jsonset.EscapeExact(past.madeIn), timeText(mustMonths(r.first, -renewalDueMonths)), renewalDueMonths, r.firstWhat, timeText(r.first),
			jsonset.EscapeExact(year.Card), jsonset.EscapeExact(r.year))}
		return found, nil
	}
	found, err := turn.sign()
	if err != nil {
		return nil, err
	}
	found.Notes = r.dueNotes()
	return found, nil
}

// sign says which card signs, the card of the year or the one of --with, and what its renewal applies. The one key of a
// root in the cloud key service signs every time.
func (c *companyTurn) sign() (*Found, error) {
	// the names that the renewal goes on without, and the intermediates that they are judged by (record 0007, rule 19):
	// of a root on cards and of one in the cloud alike
	c.r.without = slices.Clone(c.in.WithoutRequest)
	slices.Sort(c.r.without)
	c.r.without = slices.Compact(c.r.without)
	used := c.past.used
	active := func(label string) bool { _, ok := used[label]; return ok }
	var err error
	if c.r.intermediates, err = wantedIntermediatesOf(c.in.FS, c.past.signed, active); err != nil {
		return nil, err
	}
	if c.past.cloud != nil {
		return c.signInCloud()
	}
	in, past, made, r, year := c.in, c.past, c.past.made, c.r, c.year
	found := &Found{Settings: c.s, State: c.st, company: &dueCompany{made: true, renewal: r}}
	signer := year
	if in.With != "" {
		active := past.active()
		i := slices.IndexFunc(active, func(k files.CompanyKeyPlan) bool { return k.Card == in.With })
		switch {
		case i < 0 && len(past.revoked) > 0:
			return nil, &UsageError{Msg: fmt.Sprintf("--with names the card file of a root card whose key still signs for this company, and one is left: %s",
				jsonset.EscapeExact(year.Card))}
		case i < 0:
			return nil, &UsageError{Msg: fmt.Sprintf("--with names the card file of one of the two root cards of this company: %s or %s",
				jsonset.EscapeExact(made.Keys[0].Card), jsonset.EscapeExact(made.Keys[1].Card))}
		}
		signer = active[i]
	}
	switch other := signer.Label != r.year; {
	case other && strings.TrimSpace(in.Reason) == "":
		return nil, &UsageError{Msg: fmt.Sprintf("%s is not the card of the year, %s: say why with --reason, and the reason is recorded",
			jsonset.EscapeExact(signer.Card), jsonset.EscapeExact(year.Card))}
	case other:
		if r.reason, err = CheckCloseReason(in.Reason); err != nil {
			return nil, err
		}
	case in.Reason != "":
		return nil, &UsageError{Msg: fmt.Sprintf("%s is the card of the year, so it signs without a reason: leave --reason out", jsonset.EscapeExact(year.Card))}
	}
	r.label, r.card, r.serial, r.row = signer.Label, signer.Card, signer.Serial, signer.Row
	own, err := readCompanyKey(r, r.label)
	if err != nil {
		return nil, err
	}
	r.pin, r.fingerprint, r.certEnd, r.primaryEnd, r.listEnd = own.pin, own.fingerprint, own.cert, own.primary, own.list
	if found.company.sequence, err = nextCompanySequence(in.FS, past); err != nil {
		return nil, err
	}

	found.Wanted = []wanted.File{c.s.File}
	for _, card := range c.cards {
		if slices.ContainsFunc(made.Keys, func(k files.CompanyKeyPlan) bool { return k.Card == card.Name }) {
			found.Wanted = append(found.Wanted, card.File)
		}
	}
	for _, root := range c.rf.roots {
		found.Wanted = append(found.Wanted, root.File)
	}
	slices.SortFunc(found.Wanted, func(a, b wanted.File) int { return strings.Compare(a.Path, b.Path) })
	found.Applies = []Change{{Change: files.ChangeRenew, Object: "roots/" + r.label}, {Change: files.ChangeRenew, Object: files.RenewRootList}}
	return found, nil
}

// dueNotes say why the renewal is due.
func (r *dueCompanyRenewal) dueNotes() []string {
	notes := []string{fmt.Sprintf("renewal: the renewal of the company's root is due, since %s ends on %s", r.firstWhat, timeText(r.first))}
	if !r.listEnd.After(r.at) {
		notes = append(notes, fmt.Sprintf("renewal: the root list ended on %s: a host refuses it until the new list is published", timeText(r.listEnd)))
	}
	return notes
}
