package ceremony

import (
	"fmt"
	"maps"
	"math/big"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/trustset"
	"ritueel.id/ritueel/internal/wanted"
)

// This file finds that root_keys of ritueel.yaml asks for a root key that a company does not have yet (record 0007, rules
// 5 to 9 and 16). A change of the root keys runs alone, so it is offered when nothing else is due: a request for an
// intermediate and a renewal come first.

// ReasonRootReturns is a new root key that is one that the bundle had before: a label, a pin or a fingerprint that an
// earlier root list held (record 0006, rule 54).
const ReasonRootReturns = trustset.CodeRootReturns

// dueCompanyAdd is the adding of a root key as Find judged it: the plan without what depends on the ceremony time.
type dueCompanyAdd struct {
	plan     files.CompanyAddPlan
	sequence int64
	// set is the newest completed trust set, which the ceremony starts from, and jws the signatures of its root list.
	set *dueCompanyRenewal
	jws []byte
	// reason says why another key than that of the card of the year vouches, or is empty.
	reason string
}

// AddsCompanyKey reports whether this apply adds a root key to a company's root.
func (f *Found) AddsCompanyKey() bool { return f != nil && f.company != nil && f.company.add != nil }

// findCompanyAdd is Find for a company whose root is made and whose root_keys holds one key more. It returns nil when no
// key is asked for, when a renewal is due, and when the wanted files ask for another root: the renewal says that. While the
// card of the new key has no answer with its secrets, found holds the request, or the adoption of that card, and no key to add.
func findCompanyAdd(w companyWanted) (*Found, error) {
	in, s, past := w.in, w.s, w.past
	if in.FS == nil || s == nil {
		return nil, nil // the renewal says what is missing
	}
	added, same := w.asksForMade() // a root in the cloud key service has none: it gets no second key
	if !same || len(added) == 0 {
		return nil, nil
	}
	turn, err := companyTurnOf(w)
	if err != nil {
		return nil, err
	}
	r, year := turn.r, turn.year
	if turn.due() {
		return nil, nil
	}
	settings := func(format string, args ...any) error {
		return companyFileRefused(&wanted.Error{Path: wanted.SettingsPath, Msg: fmt.Sprintf(format, args...)})
	}
	if len(added) > 1 {
		return nil, settings("root_keys asks for the new root keys %s and %s, and each new root key is made alone: remove one entry, and add it again after the first is made",
			added[0].Label, added[1].Label)
	}
	key := added[0]
	if err := checkNewCompanyLabel(w, key.Label); err != nil {
		return nil, err
	}
	// The set of root keys does not change while the entries say another thing of an overlap than the history does.
	if faults := madeReplaces(past, s); len(faults) > 0 {
		return nil, settings("the new root key %s is not added yet. %s", key.Label, faults[0].text())
	}
	if !key.RetireOn.IsZero() {
		return nil, settings("the new root key %s has retire_on and retire_reason, and a key that is not made yet has no end: remove both there", key.Label)
	}
	if key.Replaces != "" {
		// Two days of this form are in the order of their texts.
		switch day := r.at.UTC().Format(time.DateOnly); {
		case !past.isActive(key.Replaces):
			return nil, settings("the new root key %s replaces %s, and that key signs no more for this company, so the two cannot stand beside each other: remove replaces and overlap_until. "+
				"The new key takes the empty place all the same", key.Label, key.Replaces)
		case key.OverlapUntil.String() <= day:
			return nil, settings("overlap_until of the new root key %s is %s, and today is %s: write a later day", key.Label, key.OverlapUntil, day)
		}
	}
	voucher, reason, err := pickCompanyCard(in, past, year)
	if err != nil {
		return nil, err
	}

	at := slices.IndexFunc(w.cards, func(c *wanted.Card) bool { return c.Name == key.Card })
	if at < 0 {
		return nil, fmt.Errorf("the card file of %s was not read, so the new root key is not planned; nothing was written", jsonset.EscapeExact(key.Card))
	}
	card := w.cards[at]
	row, err := companyRow(card, past.made.CertificateOnly)
	if err != nil {
		return nil, companyFileRefused(err)
	}
	if err := refuseLostCard(past, card, int64(row)); err != nil {
		return nil, err
	}
	found, secrets, err := secretsOfNewCard(w, card, key.Label)
	if err != nil || secrets == nil {
		// while only the adoption of the new card is due, or the request for its secrets, no card of a root key signs
		if err == nil && (in.With != "" || in.Reason != "") {
			return nil, &UsageError{Msg: noCompanyRenewalWith}
		}
		return found, err
	}
	due := &dueCompanyAdd{set: r, reason: reason, plan: files.CompanyAddPlan{CertificateOnly: past.made.CertificateOnly, Name: s.Name,
		ReleaseAddress: s.ReleaseAddress, Test: past.made.Test, Store: files.StorePIV, PreviousSet: r.setDir, VouchedBy: voucher.Label,
		Replaces: key.Replaces, OverlapUntil: key.OverlapUntil.String()}}
	due.plan.Reasons = slices.Clone(birthOfAdded(&due.plan).RevocationReasons())
	if due.plan.Key, err = newCompanyKeyPlan(s, card, int64(row), key.Label, past.made.Test, secrets); err != nil {
		return nil, err
	}
	if err := due.halfBorn(past); err != nil {
		return nil, err
	}
	for _, k := range past.active() {
		now, err := readCompanyKey(r, k.Label)
		if err != nil {
			return nil, err
		}
		due.plan.Signers = append(due.plan.Signers, files.CompanyAddSigner{Label: k.Label, X509: now.pin, OpenPGP: now.fingerprint,
			Store: files.StorePIV, Card: k.Card, CardSerial: k.Serial, Row: k.Row})
	}
	if due.sequence, err = nextCompanySequence(in.FS, past); err != nil {
		return nil, err
	}
	if due.jws, err = fsx.ReadFile(in.FS, r.setDir+"/"+trustset.RootListJWSFile); err != nil {
		return nil, fmt.Errorf("%s/%s cannot be read, and nothing was written: %w", jsonset.EscapeExact(r.setDir), trustset.RootListJWSFile, err)
	}

	requests, err := requestNames(in.FS)
	if err != nil {
		return nil, err
	}
	for _, name := range requests {
		if slices.ContainsFunc(past.signed, func(q pastIntermediate) bool { return q.Stem == name }) {
			continue // it has its answer, so this ceremony leaves out nothing of it
		}
		found.LeavesOut = append(found.LeavesOut, LeftOut{Object: "requests/" + name, Reason: leftOutReason})
	}
	found.Wanted = []wanted.File{s.File, card.File}
	for _, c := range w.cards {
		if slices.ContainsFunc(due.plan.Signers, func(k files.CompanyAddSigner) bool { return k.Card == c.Name }) {
			found.Wanted = append(found.Wanted, c.File)
		}
	}
	for _, root := range w.rf.roots {
		found.Wanted = append(found.Wanted, root.File)
	}
	slices.SortFunc(found.Wanted, func(a, b wanted.File) int { return strings.Compare(a.Path, b.Path) })
	found.Applies, found.company.add = []Change{{Change: files.ChangeAddCompanyKey, Object: key.Label}}, due
	return found, nil
}

// checkNewCompanyLabel refuses a label that a root key has or had, and one that a stopped ceremony used: a label names one
// key for ever (record 0007, rule 4), and the files of a stopped one are never replaced.
func checkNewCompanyLabel(w companyWanted, label string) error {
	if slices.ContainsFunc(w.past.keys(), func(k files.CompanyKeyPlan) bool { return k.Label == label }) {
		return refused(ReasonRootReturns, "a root key of this company has already had the label %s, and a key that left never returns: "+
			"give the new key a new label in root_keys of ritueel.yaml, then run apply again", label)
	}
	used := slices.Contains(w.past.labels, label) || slices.ContainsFunc(w.st.Lists, func(l history.RootList) bool {
		return slices.ContainsFunc(l.Keys, func(k history.RootKey) bool { return k.Label == label })
	})
	if used {
		return refused(ReasonBirthStopped, "a stopped ceremony was to make the root key %s, and a label is never used again: "+
			"give the new key another label in root_keys of ritueel.yaml, then run apply again", label)
	}
	held, err := holdsFile(rootsDir+"/"+label, w.in.FS)
	if err != nil {
		return err
	}
	if held {
		return refused(ReasonSetStands, "roots/ holds files under the label %s, and a new root key replaces nothing: look at them with ritueel check history", label)
	}
	return nil
}

// newCardSecrets are the files that give the run the secrets of the card of a new root key: the request and its answer, or
// the sealed file of a card that this bundle adopted.
type newCardSecrets struct{ request, answer, sealed *files.FileRef }

// secretsOfNewCard are those files. secrets is nil while there are none: found then holds the request that waits for its
// answer, or the adoption of the card by this bundle, which a certificate root does itself (record 0019, rule 3).
func secretsOfNewCard(w companyWanted, card *wanted.Card, label string) (found *Found, secrets *newCardSecrets, err error) {
	found = &Found{Settings: w.s, State: w.st, company: &dueCompany{made: true}}
	if w.past.made.CertificateOnly {
		sealed, err := personalstate.ReadRootCards(w.in.FS, w.st)
		if err != nil {
			return nil, nil, factsError(err)
		}
		cards := []*wanted.Card{card}
		if err := checkKeptCards(cards, sealed); err != nil {
			return nil, nil, companyFileRefused(err)
		}
		if ownCards(cards) {
			adopts := &Found{Settings: w.s, State: w.st, Root: w.rf.roots[0]}
			if err := planOwnRootCard(adopts, cards, sealed); err != nil {
				return nil, nil, err
			}
			if adopts.rootCard != nil {
				return adopts, nil, nil
			}
			return found, &newCardSecrets{sealed: &sealed[card.SerialKey()].Current.File}, nil
		}
	}
	ask, answer, err := askCardSecrets(w.in.FS, card)
	if err != nil {
		return nil, nil, err
	}
	if answer == nil || !ask.Stands {
		ask.NewKey = label
		found.company.asks = []CardSecretsAsk{ask}
		return found, nil, nil
	}
	return found, &newCardSecrets{request: &files.FileRef{Path: ask.Path, SHA256: files.Digest(ask.Data)},
		answer: &files.FileRef{Path: ask.AnswerPath, SHA256: files.Digest(answer)}}, nil
}

// newCompanyKeyPlan is what is born on the card of a new root key, without the serial of its certificate.
func newCompanyKeyPlan(s *wanted.Settings, card *wanted.Card, row int64, label string, test bool, secrets *newCardSecrets) (files.CompanyKeyPlan, error) {
	certificateName, userID, err := companyTexts(s.CertificateOnly(), s.Name, s.ReleaseAddress, label, test)
	if err != nil {
		return files.CompanyKeyPlan{}, companyFileRefused(&wanted.Error{Path: wanted.SettingsPath, Msg: err.Error()})
	}
	slots := files.SlotsOfCompanyKey(row, s.CertificateOnly(), s.BackupRecovery())
	k := files.CompanyKeyPlan{Label: label, Card: card.Name, Serial: card.SerialKey(), Row: row,
		Slots: slots, Needs: files.NeedsOfCompanyKey(s.Policy.MinFirmware),
		CertificateName: certificateName, UserID: userID, Rules: files.RulesOfCompanySlots(row, slots),
		CardSteps: files.StepsOfCompanySlots(0, slots),
		Request:   secrets.request, Answer: secrets.answer, Sealed: secrets.sealed}
	if k.Sealed != nil {
		k.Needs = k.WantedNeeds()
	}
	return k, nil
}

// halfBorn adds to the plan the delete of the keys that closed ceremonies may have left in the row of the new key, and lists
// those on other cards as left behind. What an earlier ceremony that was completed has dealt with is not counted: its keys
// took those slots.
func (d *dueCompanyAdd) halfBorn(past companyPast) error {
	left := slices.DeleteFunc(slices.Clone(past.halfBorn), func(h personalstate.HalfBornSlot) bool {
		return h.Ceremony < past.handled && slices.ContainsFunc(past.keys(), func(k files.CompanyKeyPlan) bool {
			return k.Serial == h.Serial && slices.Contains(files.RootCardSlots(k.Row), h.Slot)
		})
	})
	b := birthOfAdded(&d.plan)
	if err := planCompanyHalfBorn(b, left); err != nil {
		return err
	}
	d.plan.Key, d.plan.LeftBehind = b.Keys[0], b.LeftBehind
	return nil
}

// birthOfAdded is what is born in the ceremony that adds a root key, as the birth of a company's root with one key.
func birthOfAdded(a *files.CompanyAddPlan) *files.CompanyBirthPlan {
	return &files.CompanyBirthPlan{CertificateOnly: a.CertificateOnly, Name: a.Name, ReleaseAddress: a.ReleaseAddress, Test: a.Test, Ends: a.Ends, Keys: []files.CompanyKeyPlan{a.Key},
		Reasons: a.Reasons, Writes: a.Writes, OutsideFiles: a.OutsideFiles, LeftBehind: a.LeftBehind}
}

// addIn is the input of [AddCompanyKey] at the ceremony time t, without what the cards give.
func (d *dueCompanyAdd) addIn(t time.Time, end string, serial, cross *big.Int) CompanyAddIn {
	previous := d.set.extras.files()
	maps.Copy(previous, map[string][]byte{trustset.RootListFile: d.set.list, trustset.CABundleFile: d.set.caBundle, trustset.RootListJWSFile: d.jws})
	if !d.plan.CertificateOnly {
		previous[trustset.KeyringFile] = d.set.keyring
	}
	return CompanyAddIn{Name: d.plan.Name, Address: d.plan.ReleaseAddress, Test: d.plan.Test, CertificateOnly: d.plan.CertificateOnly, Time: t, Sequence: d.sequence, LastRecordSHA256: end,
		Previous: previous, Entries: d.set.entries, Earlier: d.set.earlier, DeadNumbers: d.set.dead, Label: d.plan.Key.Label, Voucher: d.plan.VouchedBy,
		Serial: serial, CrossSerial: cross}
}
