package ceremony

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

// This file holds what differs once the published key on a root card is the active main key (record 0008, rules 25 to 30): what the root file must list,
// which cards may be written, when an encryption key is due, and the words for the signer. All of it is behind the switch [wanted.CardBornKeys].

// Reason codes of the plans under the published key (exit code 3).
const (
	// ReasonOldCard is a card that was written for a key of the adopted key, which ritueel writes no more.
	ReasonOldCard = "old-card"
	// ReasonRootCardAsDayCard is a day-to-day card that is a root card.
	ReasonRootCardAsDayCard = "root-card-as-day-card"
	// ReasonNameBound is a delegation whose name was bound under the adopted key and that names another card now.
	ReasonNameBound = "name-bound-under-the-adopted-key"
	// ReasonPublishedRunNotSupported is the run of a plan under the published key, which this version does not do.
	ReasonPublishedRunNotSupported = "published-run-not-supported"
)

// publishedOf is the published key of the state when it is the active main key, else nil.
func publishedOf(st *personalstate.State) *personalstate.MainKey {
	if st == nil {
		return nil
	}
	return st.Published()
}

// UnderPublished reports whether the published key on a root card is the active main key of what Find found.
func (f *Found) UnderPublished() bool { return f.Adopted() && publishedOf(f.Key) != nil }

// SignsOnRootCard reports whether a key on a root card signs what the plan says, so no key file is opened.
func (p *PlanOut) SignsOnRootCard() bool {
	return p != nil && (p.Bindings != nil && p.Bindings.RootCard != nil || p.EncryptionKey != nil && p.EncryptionKey.RootCard != nil)
}

// signingCert is the certificate that the active key signs with, without the certifications of other keys, and its digest.
func signingCert(st *personalstate.State) (cert []byte, digest string) {
	if p := publishedOf(st); p != nil {
		return p.OwnCertificate, files.Digest(p.OwnCertificate)
	}
	return st.Certificate, st.CertificateSHA256
}

// signerWords names the active key of the state in a refusal.
func signerWords(st *personalstate.State) string {
	if p := publishedOf(st); p != nil {
		return "the published key " + p.Label
	}
	return "the adopted key"
}

// rootSigner is the root card that holds the published key, as a plan names it; nil when the adopted key is the active one.
func (f *Found) rootSigner() *files.RootSigner {
	p := publishedOf(f.Key)
	if p == nil {
		return nil
	}
	slots := files.RootCardSlots(p.Row)
	if slots == nil {
		return nil
	}
	return &files.RootSigner{Card: f.publishedCard, Serial: p.CardSerial, Row: p.Row, Slot: slots[1]}
}

// planRoot is the member root of a plan that the active key signs.
func planRoot(st *personalstate.State, signer *files.RootSigner) *files.PlanRoot {
	return planRootWant(st.Label, st.Fingerprint, st.Test, signer)
}

// planRootWant is the member root of a plan of the key with the label: a key file, or, with a signer, a key on a root card.
func planRootWant(label, fingerprint string, test bool, signer *files.RootSigner) *files.PlanRoot {
	root := &files.PlanRoot{Label: label, Store: storeSoftware, OpenPGP: fingerprint, Test: test, Copyable: true}
	if signer != nil {
		root.Store, root.Copyable = files.StorePIV, false
	}
	return root
}

// checkRootSigner judges the member root_card of a plan that the published key signs. day is the serial of the day-to-day card of the plan, or "".
func checkRootSigner(s *files.RootSigner, day string) error {
	if s == nil {
		return nil
	}
	slots := files.RootCardSlots(s.Row)
	switch {
	case !wanted.CardBornKeys():
		return errors.New("root_card is not made by this version")
	case wanted.ValidName(s.Card) != nil || s.Serial == "" || wanted.SerialKey(s.Serial) != s.Serial || slots == nil || s.Slot != slots[1]:
		return errors.New("root_card is not a root card with its row and slot")
	case s.Serial == day:
		return errors.New("the root card and the day-to-day card are one card")
	}
	return nil
}

// publishedNamed judges the members published and published_card of a plan that the published key does not sign: both or neither.
func publishedNamed(label, card string) bool {
	if label == "" {
		return card == ""
	}
	return wanted.CardBornKeys() && isRootLabel(label) && wanted.ValidName(card) == nil
}

// setupPassphraseWords says which passphrase the person may use for a sealed file. published is the label of the published key, or "".
func setupPassphraseWords(published string) string {
	if published != "" {
		return "use the one of your backup or a new one"
	}
	return "use the one of your key file or your backup"
}

// setupUnusedWords says which signer the set-up of a card does not use. card is the name of the root card of the published key, or "".
func setupUnusedWords(card string) string {
	if card != "" {
		return "root card " + jsonset.EscapeExact(card) + " is not used"
	}
	return "no key file is opened"
}

// loadUnusedWords says which signer the load of a card does not use. card is the name of the root card of the published key, or "".
func loadUnusedWords(card string) string {
	if card != "" {
		return "the main key on root card " + jsonset.EscapeExact(card) + " is not used"
	}
	return "the main key and your key file are not used"
}

// boundOf are the digests of the public keys, as a birth journal gives them, of every subkey that a main key has bound, in the newest set and in the closed
// ones. A subkey that is not on P-384 has no digest and is not in it: a slot that holds a key that nothing matches is refused by [holdSlot].
func boundOf(fsys fsx.FS, key *personalstate.State) (map[string]bool, error) {
	subkeys, err := key.BoundSubkeys(fsys)
	if err != nil {
		return nil, fmt.Errorf("nothing was written: %w", err)
	}
	out := map[string]bool{}
	for _, s := range subkeys {
		if s.PublicKeySHA256 != "" {
			out[s.PublicKeySHA256] = true
		}
	}
	return out, nil
}

// checkPublishedRoot holds the root file to the main keys of the newest trust set: the adopted key with its fingerprint, each born key with its label, its
// role and its root card, the day of the overlap, and no other key. The name of the card file of the published key is returned.
func checkPublishedRoot(root *wanted.Root, cards []*wanted.Card, key *personalstate.State) (string, error) {
	differs := func() (string, error) {
		return "", fmt.Errorf("%w: the root file %s must list the main keys as the newest trust set holds them: the adopted key with its fingerprint, each born key with its label, its role and its root card, the published key with its overlap_until, and no other key; nothing was written", ErrNotBuilt, jsonset.EscapeExact(root.File.Path))
	}
	keys := root.Keys()
	if len(keys) != len(key.MainKeys) {
		return differs()
	}
	card := ""
	for _, k := range keys {
		i := slices.IndexFunc(key.MainKeys, func(m personalstate.MainKey) bool { return m.Label == k.Label })
		if i < 0 {
			return differs()
		}
		m := key.MainKeys[i]
		if k.Role != wanted.RolePublished && k.Role != wanted.RoleStandby {
			if m.Role != personalstate.RoleAdopted || m.Fingerprint != k.Fingerprint {
				return differs()
			}
			continue
		}
		j := slices.IndexFunc(cards, func(c *wanted.Card) bool { return c.Name == k.Card })
		if string(m.Role) != string(k.Role) || j < 0 || cards[j].SerialKey() != m.CardSerial {
			return differs()
		}
		if k.Role == wanted.RolePublished {
			if !m.OverlapUntil.IsZero() && !k.OverlapUntil.Time().Equal(m.OverlapUntil) {
				return differs()
			}
			card = k.Card
		}
	}
	return card, nil
}

// bornKeysDiffer says whether the root file asks for another state of the published or the standby key than its certificate shows: other user IDs than
// those of its entry, another primary one, or a reason for which no revocation is kept. Neither has a wanted end.
func bornKeysDiffer(s *wanted.Settings, root *wanted.Root, users *wanted.UserIDs, main []personalstate.MainKey) (bool, error) {
	for _, k := range root.Keys() {
		if k.Role != wanted.RolePublished && k.Role != wanted.RoleStandby {
			continue
		}
		i := slices.IndexFunc(main, func(m personalstate.MainKey) bool { return m.Label == k.Label })
		if i < 0 {
			return true, nil
		}
		m := main[i]
		ids, err := mainKeyUserIDs(*s.Person, users, &k)
		if err != nil {
			return false, err
		}
		other := func(a, b []string) bool {
			return slices.ContainsFunc(a, func(id string) bool { return !slices.Contains(b, id) })
		}
		if len(ids) == 0 || ids[0] != m.PrimaryUserID || other(ids, m.UserIDs) || other(m.UserIDs, ids) ||
			slices.ContainsFunc(reasonWords(root.RevocationReasons()), func(r string) bool { _, have := m.Revocations[r]; return !have }) {
			return true, nil
		}
	}
	return false, nil
}

// samePublished reports whether the members published and published_card of a plan say what Find found now: both empty under the adopted key.
func samePublished(found *Found, label, card string) bool {
	if p := publishedOf(found.Key); p != nil {
		return label == p.Label && card == found.publishedCard
	}
	return label == "" && card == ""
}

// rootCardSerial reports whether the serial is that of a root card: of a born key, of a key of the root file, or of an adopted root card.
func rootCardSerial(serial string, root *wanted.Root, cards []*wanted.Card, facts *personalstate.Facts, key *personalstate.State) bool {
	if _, ok := facts.RootCards[serial]; ok {
		return true
	}
	if slices.ContainsFunc(key.MainKeys, func(m personalstate.MainKey) bool { return m.CardSerial == serial }) {
		return true
	}
	return slices.ContainsFunc(root.Keys(), func(k wanted.Key) bool {
		return k.Card != "" && slices.ContainsFunc(cards, func(c *wanted.Card) bool { return c.Name == k.Card && c.SerialKey() == serial })
	})
}

// refuseDayCard refuses a card that the published key must not write as a day-to-day card: an old card, or a root card. what says who names it.
func refuseDayCard(what string, card *wanted.Card, root *wanted.Root, cards []*wanted.Card, facts *personalstate.Facts, key *personalstate.State) error {
	serial, name := card.SerialKey(), jsonset.EscapeExact(card.Name)
	switch {
	case key.OldCard(serial):
		return refused(ReasonOldCard, "%s names the card %s, which was written for a key of the adopted key, and ritueel writes nothing more to it: add a new card with a card file of its own, and name new delegations for it; or take %s out", what, name, what)
	case rootCardSerial(serial, root, cards, facts, key):
		return refused(ReasonRootCardAsDayCard, "%s names the card %s, whose serial is that of a root card: a root card is never a day-to-day card; name another card, or take the application openpgp out of the card file of the root card", what, name)
	}
	return nil
}

// refuseBoundName refuses a delegation whose name was bound under the adopted key and that names a card which is not old: the name is not used again.
func refuseBoundName(object string, card *wanted.Card, key *personalstate.State) error {
	a, p := key.Adopted(), key.Published()
	if a == nil || !slices.Contains(a.Delegations, object) || slices.Contains(p.Delegations, object) || key.OldCard(card.SerialKey()) {
		return nil
	}
	return refused(ReasonNameBound, "the name of %s was bound under the adopted key and is not used again, and its file now names the card %s: write a delegation with a new name", jsonset.EscapeExact(object), jsonset.EscapeExact(card.Name))
}

// encryptionDueUnder is [encryptionDue] under the published key: all are the keys of the whole history, mine those that were made under the published key,
// and live says that the published key has a live encryption subkey. A new key has a generation above every one of the history; a stopped make under the
// published key is finished with its own. A backup of an earlier main key is never finished.
func encryptionDueUnder(root *wanted.Root, all, mine personalstate.Encryption, live bool) (*dueEncryption, error) {
	want := int64(root.EncryptionGeneration())
	if want < 1 {
		return nil, nil
	}
	var highest int64
	for _, k := range slices.Concat([]*personalstate.EncryptionKey{all.Current}, all.Replaced, all.Candidates) {
		if k != nil {
			highest = max(highest, k.Generation)
		}
	}
	refuse := func(format string, args ...any) (*dueEncryption, error) {
		return nil, fmt.Errorf("a wanted file is refused, and nothing was written: %w", &wanted.Error{Path: root.File.Path, Msg: fmt.Sprintf(format, args...)})
	}
	if live && mine.Current != nil && mine.Current.Generation >= want {
		if want < highest {
			return refuse("encryption_generation is %d, and the bundle holds an encryption key of generation %d: write that number or a higher one", want, highest)
		}
		return nil, nil
	}
	var finishes *personalstate.EncryptionKey
	need := highest + 1
	for _, k := range mine.Candidates { // oldest first
		if k.Generation == want {
			finishes = k
		}
		if k.Generation == highest {
			need = highest
		}
	}
	switch {
	case finishes != nil && want >= highest:
		return &dueEncryption{generation: want, finishes: finishes}, nil
	case want > highest:
		return &dueEncryption{generation: want}, nil
	}
	return refuse("encryption_generation is %d, and the published key has no live encryption key: write %d", want, need)
}

// encryptionLive reports whether the published key has a live encryption subkey at the time of now.
func encryptionLive(key *personalstate.State, now func() time.Time) (bool, error) {
	at, err := Env{Now: now}.now()
	if err != nil {
		return false, err
	}
	due := key.DueUnderPublished(at)
	return due != nil && !due.Encryption, nil
}

// madeForAdopted reports whether a request that the published key refuses for its primary names the adopted key: the check of the primaries passes
// under the adopted key.
func madeForAdopted(ctx context.Context, f *Found, b bindWanted, in ChangeInputs, t time.Time) bool {
	a := f.Key.Adopted()
	if a == nil {
		return false
	}
	held, err := openpgp.ParseHeldDigest(files.Digest(a.OwnCertificate))
	if err != nil {
		return false
	}
	fk, err := openpgp.ReadForeignCertificate(a.OwnCertificate, held)
	if err != nil {
		return false
	}
	verdict, err := checkBindRequest(ctx, f.Settings, b, in, fk, t)
	return err == nil && verdict.Code != handoff.CodeUnknownPrimary
}

// refusePublishedRun refuses the run of a plan under the published key, before a folder, a passphrase or a card is asked for. A plan that signs says it
// itself; the plan of a set-up or of a load is judged by the history of the bundle. A history that cannot be read stops the run.
func refusePublishedRun(ctx context.Context, fsys fsx.FS, p *PlanOut) error {
	if !wanted.CardBornKeys() {
		return nil
	}
	if !p.SignsOnRootCard() {
		active, err := publishedActive(ctx, fsys)
		if err != nil || !active {
			return err
		}
	}
	return refused(ReasonPublishedRunNotSupported, "the published key on a root card is the active main key, and this version makes the plan of such a ceremony (apply --plan-only) and does not run it yet; nothing was asked and no card was opened")
}

// publishedActive reports whether the history of the personal bundle in fsys has a published key.
func publishedActive(ctx context.Context, fsys fsx.FS) (bool, error) {
	insp, err := inspect(ctx, fsys)
	if err != nil {
		return false, err
	}
	facts, err := personalstate.ReadFacts(fsys, insp.State)
	if err != nil {
		return false, factsError(err)
	}
	_, key, err := bundleState(fsys, insp, facts)
	if err != nil {
		return false, err
	}
	return publishedOf(key) != nil, nil
}
