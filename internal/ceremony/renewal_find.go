package ceremony

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/wanted"
)

// This file finds that a renewal of a person's keys is due (record 0007, rules 18 and 19; record 0008, rules 7, 30
// and 37): the bindings of the live subkeys of the published key and its certification of the standby, or the bindings
// that ceremonies made under the adopted key while there is no published one. A due renewal is planned (renewal_plan.go) and run (renewal_run.go) as an apply of its own.

const (
	// renewalDueMonths is the window of record 0007, rule 18: a renewal is due from this long before an end.
	renewalDueMonths = 4
	// renewalAlongMonths is how far ahead a ceremony that renews looks: what ends within it is renewed too, so that
	// one visit to the card is enough.
	renewalAlongMonths = 6
	// renewalUrgentMonths: an end this close, or one that has passed, puts the renewal before the card steps too.
	renewalUrgentMonths = 1
)

// Reason codes of a renewal.
const (
	// ReasonRenewalRefused is a renewal whose signatures cannot be planned (exit code 3).
	ReasonRenewalRefused = "renewal-refused"
	// ReasonRenewalTooLarge is a renewal that a certificate or a vouch file has no room for (exit code 3).
	ReasonRenewalTooLarge = "renewal-too-large"
	// The codes of what a renewal leaves out. They are shown in words and refuse nothing.
	ReasonRenewalNotWanted     = "delegation-not-wanted"
	ReasonRenewalEncryptionOff = "encryption-not-wanted"
	ReasonRenewalStandbyEnded  = "standby-ended"
	ReasonRenewalNotRecorded   = "subkey-not-recorded"
	// ReasonRenewalRequestNeeded is a signing or authentication subkey that no ceremony of the bundle made (record 0007,
	// rule 19).
	ReasonRenewalRequestNeeded = "request-needed"
)

// The key flags of the subkeys that are renewed (RFC 9580, section 5.2.3.29).
const (
	renewFlagSign, renewFlagAuthenticate, renewFlagEncrypt = 0x02, 0x20, 0x0C
	renewRevocationType                                    = 0x28
)

// renewalThing is one signed thing of the published key that has an end: a binding or the certification of the standby.
type renewalThing struct {
	// object is the object of the change, key the fingerprint of what is signed again, and end its end now.
	object, key string
	end         time.Time
	// code and why are set for a thing that is not renewed.
	code, why string
	// file is the wanted delegation of a binding, when it has one.
	file *wanted.File
	// standby is set for the certification of the standby.
	standby *renewalStandby
	// self is set for the end of the main key itself, where that end is due like the others and the extension of the key
	// renews it: a key for software, and a key that was brought along and signs with its key file.
	self bool
}

type renewalStandby struct {
	label string
	// own is the certificate of the standby without the certifications of others, full as a set holds it, and vouch the
	// vouch file.
	own, full, vouch []byte
	// userIDs are the live user IDs that the published key certified, and ends the end of the standby key itself.
	userIDs []string
	keyEnd  time.Time
}

// dueRenewal is what Find read for a renewal of the keys under the active main key: the published key, or the adopted key
// while there is no published one.
type dueRenewal struct {
	label, fingerprint string
	// byFile is true under the adopted key, whose key file signs and no root card.
	byFile bool
	// own is the certificate of that key without the certifications of others, and full as the set holds it.
	own, full []byte
	things    []renewalThing
	// newest is the newest certification of the standby by the published key.
	newest time.Time
	// setDir is the trust set that the renewal starts from, and setFiles the names of its files below that folder.
	setDir   string
	setFiles []string
	// wanted are the wanted files of every renewal: ritueel.yaml, the root file, the user IDs and the root card.
	wanted []wanted.File
	// due is true when something ended or ends within renewalDueMonths of the clock of Find, and at is that clock.
	due bool
	at  time.Time
	// until is set while a new pair of main keys waits for a renewal: what ends before it is due now ([Found.pairUntil]).
	until time.Time
	// visit is set for the visit of the standby's card: label and the certificates above are then the standby's.
	visit *standbyVisit
}

// RenewalDue reports whether a renewal is due.
func (f *Found) RenewalDue() bool { return f != nil && f.renewal != nil && f.renewal.due }

// ShowsRenewal reports whether a renewal may be planned: it is due, and no birth of a main key goes before it (a
// missing standby comes first). A saved plan of a renewal is run on this alone.
func (f *Found) ShowsRenewal() bool { return f.RenewalDue() && f.mainKeys == nil }

// Renews reports whether this apply is the renewal: it goes before every other change of the wanted files, which the
// next apply does ([renewalGoesFirst]).
func (f *Found) Renews() bool { return f != nil && f.renewalNow }

// Notes of a renewal: fixed words, and the object and the code of what is left out.
const (
	renewalNotePrefix = "renewal: "
	renewalWaitsBirth = renewalNotePrefix + "a renewal is due and waits: the birth of a new main key comes first"
	renewalWaitsCard  = renewalNotePrefix + "a renewal is due and waits for this step, which needs no root card: the ritueel apply after it renews. Within the last month before an end the renewal goes first"
	renewalFirst      = renewalNotePrefix + "a renewal is due and goes first: run ritueel apply again after it for the other changes of the wanted files"
)

// renewalGoesFirst puts a due renewal before the other changes of this apply. A missing standby goes before it. A new
// subkey and a new encryption key wait, since the same root card signs both. A step that needs no root card (a card
// that is set up or loaded, a root card that is adopted, an answer for card secrets) goes before the renewal while
// every end is more than renewalUrgentMonths away, so that a root card that is far away stops nothing else.
func renewalGoesFirst(found *Found, urgent bool) {
	cardStep := found.setup != nil || found.load != nil || found.rootCard != nil || found.cardAnswer != nil
	switch {
	case !found.renewal.due:
	case found.mainKeys != nil:
		found.Notes = append(found.Notes, renewalWaitsBirth)
	case cardStep && !urgent:
		found.Notes = append(found.Notes, renewalWaitsCard)
	default:
		if len(found.Applies) > 0 {
			found.Notes = append(found.Notes, renewalFirst)
		}
		found.Applies, found.binds, found.setup, found.encryption, found.load, found.rootCard, found.cardAnswer = nil, nil, nil, nil, nil, nil, nil
		found.renewalNow = true
	}
}

// planRenewal reads what a renewal would sign again, says in Notes what of it is not renewed, and has a due renewal go
// first ([renewalGoesFirst]). It refuses nothing: an error is a file that cannot be read.
func planRenewal(found *Found, fsys fsx.FS, chain []history.CeremonyInfo, pf personalFiles) error {
	key := found.Key
	if key == nil || found.now == nil {
		return nil
	}
	at, err := Env{Now: found.now}.now()
	if err != nil {
		return err
	}
	bound, err := personalstate.BoundDelegations(fsys, chain)
	if err != nil {
		return err
	}
	p := publishedOf(key)
	byFile := p == nil // the adopted key is the active one, and its key file signs
	if byFile {
		p = key.Adopted()
	}
	if p == nil || p.Revoked || key.Revoked {
		return nil // Find refused it before
	}
	r := &dueRenewal{label: p.Label, fingerprint: p.Fingerprint, own: p.OwnCertificate, full: p.Certificate, setDir: key.SetDir, at: at, byFile: byFile, until: found.pairUntil}
	if byFile {
		if r.own, _, err = openpgp.SplitCertifications(p.Certificate); err != nil {
			return ownErr(err, "the certificate of the adopted key does not split; nothing was written")
		}
	}
	k, err := readOwnCertificate(r.own)
	if err != nil {
		return ownErr(err, "the certificate of %s cannot be read again; nothing was written", signerWords(key))
	}
	// the subkeys that a ceremony of this bundle made: only those are renewed with no new request
	born, err := personalstate.BornKeys(fsys, chain)
	if err != nil {
		return err
	}
	held, err := boundKeys(r.own)
	if err != nil {
		return ownErr(err, "the subkeys of %s cannot be read again; nothing was written", signerWords(key))
	}
	made := map[string]bool{}
	for digest, fingerprint := range held {
		if born[digest] {
			made[strings.ToLower(fingerprint)] = true
		}
	}
	encryption := ""
	if c := key.EncryptionOf(p).Current; c != nil {
		encryption = c.Fingerprint
	}
	for _, s := range k.Subkeys {
		if !s.Bound || subkeyRevoked(s) || s.Expires.IsZero() {
			continue
		}
		thing := renewalThing{key: s.Fingerprint, end: s.Expires}
		switch {
		case byFile && len(bound[s.Fingerprint]) == 0 && !strings.EqualFold(s.Fingerprint, encryption):
			continue // a subkey that the key had when it was brought along ends as it is
		case s.Flags == renewFlagSign || s.Flags == renewFlagAuthenticate:
			capability := "sign"
			if s.Flags == renewFlagAuthenticate {
				capability = "authenticate"
			}
			renewalDelegation(&thing, bound[s.Fingerprint], capability, made[strings.ToLower(s.Fingerprint)], key, pf)
		case s.Flags != 0 && s.Flags&^renewFlagEncrypt == 0:
			if !strings.EqualFold(s.Fingerprint, encryption) {
				continue // an encryption key that a newer one replaced ends as it is
			}
			thing.object = found.Root.Name + files.EncryptionObjectSuffix
			if on, _ := found.Root.Encryption(); !on {
				thing.code, thing.why = ReasonRenewalEncryptionOff, "the root file asks for no encryption key"
			}
		default:
			continue
		}
		r.things = append(r.things, thing)
	}
	slices.SortStableFunc(r.things, func(a, b renewalThing) int {
		// delegations by name, then the encryption key
		if c := boolOrder(!strings.HasPrefix(a.object, leftOutDelegationPrefix), !strings.HasPrefix(b.object, leftOutDelegationPrefix)); c != 0 {
			return c
		}
		return strings.Compare(a.object+"/"+a.key, b.object+"/"+b.key)
	})
	if err := r.readStandby(fsys, key, p); err != nil {
		return err
	}
	// A person's published key on a root card is extended only when a new subkey needs it (record 0007, rule 15;
	// record 0008, rule 30). A key for software is extended at each use (record 0009, rule 1).
	if end := k.SigningBasis().ExpiryEarliest; !end.IsZero() && (byFile || SoftwareKey(key)) {
		r.things = append(r.things, renewalThing{object: renewalRootPrefix + p.Label, key: p.Fingerprint, end: end, self: true})
	}
	if s := key.LiveStandby(); s != nil && s.HasEnd {
		if i := slices.IndexFunc(pf.cards, func(c *wanted.Card) bool { return c.SerialKey() == s.CardSerial }); i >= 0 {
			found.standbyCard, found.standbyEnd = pf.cards[i].Name, s.End.UTC()
		}
	}
	if err := r.readSet(fsys); err != nil {
		return err
	}
	r.wanted = personalWanted(found.Settings, found.Root, pf)
	if !byFile {
		i := slices.IndexFunc(pf.cards, func(c *wanted.Card) bool { return c.Name == found.publishedCard })
		if i < 0 {
			return errors.New("the card file of the published key was not read, so no renewal is planned; nothing was written")
		}
		r.wanted = append(r.wanted, pf.cards[i].File)
	}

	due, left, err := r.at4(at)
	if err != nil {
		return err
	}
	r.due = len(due) > 0
	for _, t := range left {
		if r.due || !t.end.After(mustMonths(at, renewalDueMonths)) || !t.end.After(r.until) {
			found.Notes = append(found.Notes, fmt.Sprintf("%s%s is not renewed (%s): %s", renewalNotePrefix, jsonset.EscapeExact(t.object), t.code, t.why))
		}
	}
	found.renewal = r
	// With the key alone due, a ceremony that binds or makes a key goes first: it extends the main key itself. A card
	// step goes first as before anything else that is due, until the last month.
	selfAlone := len(due) > 0 && !slices.ContainsFunc(due, func(t renewalThing) bool { return !t.self })
	if selfAlone && (len(found.binds) > 0 || found.encryption != nil) {
		return nil
	}
	soon := mustMonths(at, renewalUrgentMonths)
	renewalGoesFirst(found, slices.ContainsFunc(due, func(t renewalThing) bool { return !t.end.After(soon) }))
	return nil
}

func boolOrder(a, b bool) int {
	switch {
	case a == b:
		return 0
	case b:
		return -1
	}
	return 1
}

// mustMonths is t moved by the months of a window; a time that leaves the years of a certificate stays.
func mustMonths(t time.Time, months int) time.Time {
	if u, err := pki.AddMonths(t, months); err == nil {
		return u
	}
	return t
}

// at4 judges the things at the time t. due are those that are renewed by a ceremony at t: none unless one of them
// ended or ends within renewalDueMonths, and then all that end within renewalAlongMonths. left are those that are not
// renewed and end within renewalAlongMonths. A new pair of main keys that waits for a renewal moves both times to the end
// of its overlap, when that is later.
func (r *dueRenewal) at4(t time.Time) (due, left []renewalThing, err error) {
	window, err := pki.AddMonths(t, renewalDueMonths)
	if err != nil {
		return nil, nil, fmt.Errorf("the time of the renewal window cannot be computed: %w", err)
	}
	along, err := pki.AddMonths(t, renewalAlongMonths)
	if err != nil {
		return nil, nil, fmt.Errorf("the time of the renewal window cannot be computed: %w", err)
	}
	if r.until.After(window) {
		window = r.until
	}
	if r.until.After(along) {
		along = r.until
	}
	opens := false
	for _, thing := range r.things {
		if thing.end.After(along) {
			continue
		}
		if s := thing.standby; thing.code == "" && s != nil && !s.keyEnd.IsZero() && !s.keyEnd.After(t) {
			thing.code, thing.why = ReasonRenewalStandbyEnded, "the standby key "+s.label+" has ended, so it cannot be certified again"
		}
		if thing.code != "" {
			left = append(left, thing)
			continue
		}
		due = append(due, thing)
		opens = opens || !thing.end.After(window)
	}
	if !opens {
		due = nil
	}
	return due, left, nil
}

// renewalDelegation gives the binding of a subkey that signs or authenticates its delegation, or says why it is not
// renewed. It judges as the history does (package history, renewing.delegation): a record bound the subkey for the
// delegation, and no card that holds it was lost. Further than the history, only a key that a ceremony made (made) is
// renewed with no new request.
func renewalDelegation(thing *renewalThing, records []personalstate.BoundFor, capability string, made bool, key *personalstate.State, pf personalFiles) {
	if len(records) == 0 {
		thing.object = leftOutDelegationPrefix + thing.key
		thing.code, thing.why = ReasonRenewalNotRecorded, "no ceremony record says for which delegation the subkey was bound"
		return
	}
	// the newest record names the delegation
	name := records[len(records)-1].Delegation
	thing.object = leftOutDelegationPrefix + name
	serial, onCard := "", false
	for _, b := range records {
		if b.Delegation != name {
			continue
		}
		onCard = b.Card
		if b.Card && (b.CardSerial == "" && len(key.LostCards) > 0 || b.CardSerial != "" && key.LostCard(b.CardSerial)) {
			thing.code, thing.why = ReasonLostCard, "its card was lost: its subkeys were revoked, and nothing more is made for it"
			return
		}
		serial = b.CardSerial
	}
	i := slices.IndexFunc(pf.delegations, func(d *wanted.Delegation) bool { return d.Name == name })
	if i < 0 {
		thing.code, thing.why = ReasonRenewalNotWanted, "the wanted files hold this delegation no more, so its subkey ends as it is"
		return
	}
	d := pf.delegations[i]
	if d.Cloud != nil && d.Capability == capability && !onCard {
		// a ceremony of this bundle made the key, maybe one that was stopped after its request, and the cloud key service is not asked for a renewal
		thing.file = &d.File
		return
	}
	card, err := cardOf(pf.cards, d)
	if d.Cloud != nil || d.Capability != capability || err != nil || serial != "" && card.SerialKey() != serial {
		thing.code, thing.why = ReasonRenewalNotWanted, "the delegation now asks for another capability or card than the subkey was bound for"
		return
	}
	if !made {
		thing.code, thing.why = ReasonRenewalRequestNeeded, "the key was made elsewhere, and its maker has to send a new request; this version cannot take that request for a renewal yet"
		return
	}
	thing.file = &d.File
}

// readStandby adds the certification of the live standby by the published key, when the newest set holds one.
func (r *dueRenewal) readStandby(fsys fsx.FS, key *personalstate.State, p *personalstate.MainKey) error {
	s := key.LiveStandby()
	if s == nil {
		return nil
	}
	name := personalset.VouchName(s.Label, p.Label)
	vouch, err := fsx.ReadFile(fsys, key.SetDir+"/"+personalset.VouchesDir+"/"+name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("the vouch file of the standby cannot be read, and nothing was written: %w", err)
	}
	k, err := readOwnCertificate(s.OwnCertificate)
	if err != nil {
		return ownErr(err, "the certificate of the standby cannot be read again; nothing was written")
	}
	placed, err := openpgp.PlacedSignatures(s.Certificate)
	if err != nil {
		return ownErr(err, "the signatures of the standby cannot be read again; nothing was written")
	}
	st := &renewalStandby{label: s.Label, own: s.OwnCertificate, full: s.Certificate, vouch: vouch}
	if s.HasEnd {
		st.keyEnd = s.End
	}
	var end time.Time
	for _, u := range k.SigningBasis().UserIDs {
		if u.Revoked {
			continue
		}
		certified := false
		for _, sig := range placed {
			if sig.UserID != u.Text || sig.Type != sigTypeVouch || sig.Issuer != p.Fingerprint {
				continue
			}
			certified = true
			if sig.Expires.After(end) {
				end = sig.Expires
			}
			if sig.Created.After(r.newest) {
				r.newest = sig.Created
			}
		}
		if certified {
			st.userIDs = append(st.userIDs, u.Text)
		}
	}
	if len(st.userIDs) == 0 || end.IsZero() {
		return nil
	}
	r.things = append(r.things, renewalThing{object: "vouches/" + name, key: s.Fingerprint, end: end, standby: st})
	return nil
}

// readSet lists the files of the newest trust set, which the next set holds under its own folder.
func (r *dueRenewal) readSet(fsys fsx.FS) error {
	list := func(dir, prefix string) error {
		ents, err := fsx.ReadDir(fsys, dir)
		if err != nil {
			return fmt.Errorf("the newest trust set cannot be listed, and nothing was written: %w", err)
		}
		for _, e := range ents {
			if !e.IsDir() && !fsx.HasTempPrefix(e.Name()) {
				r.setFiles = append(r.setFiles, prefix+e.Name())
			}
		}
		return nil
	}
	if err := list(r.setDir, ""); err != nil {
		return err
	}
	if err := list(r.setDir+"/"+personalset.VouchesDir, personalset.VouchesDir+"/"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	slices.Sort(r.setFiles)
	return nil
}

func readOwnCertificate(cert []byte) (*openpgp.ForeignKey, error) {
	held, err := openpgp.ParseHeldDigest(files.Digest(cert))
	if err != nil {
		return nil, err
	}
	return openpgp.ReadForeignCertificate(cert, held)
}

// subkeyRevoked reports whether the subkey is revoked, or holds a revocation that a newer binding outranks.
func subkeyRevoked(s openpgp.ForeignSubkey) bool {
	return s.Revoked || s.UnreadableRevocations != 0 || slices.ContainsFunc(s.Signatures, func(g openpgp.ForeignSignature) bool {
		return g.Type == renewRevocationType && g.Status.Counts()
	})
}

// encryptionEnded reports whether the encryption key that was made under the published key is bound, not revoked and
// past its end: a renewal gives it a later end.
func encryptionEnded(key *personalstate.State, now func() time.Time) bool {
	p := publishedOf(key)
	if p == nil {
		return false
	}
	current := key.EncryptionOf(p).Current
	at, err := Env{Now: now}.now()
	if current == nil || err != nil {
		return false
	}
	return slices.ContainsFunc(p.Subkeys, func(s personalstate.Subkey) bool {
		return strings.EqualFold(s.Fingerprint, current.Fingerprint) && !s.Revoked && s.HasEnd && !s.End.After(at)
	})
}
