package ceremony

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

// This file holds what differs once the published key on a root card is the active main key (record 0008, rules 25 to 30): what the root file must list,
// which cards may be written, when an encryption key is due, and the words for the signer.

// Reason codes of the plans under the published key (exit code 3).
const (
	// ReasonOldCard is a card that was written for a key of the adopted key, which ritueel writes no more.
	ReasonOldCard = "old-card"
	// ReasonLostCard is a card whose subkeys were revoked, which ritueel writes no more.
	ReasonLostCard = "lost-card"
	// ReasonRootCardAsDayCard is a day-to-day card that is a root card.
	ReasonRootCardAsDayCard = "root-card-as-day-card"
	// ReasonNameBound is a delegation whose name was bound under an earlier main key and that names another card now.
	ReasonNameBound = "name-bound-under-an-earlier-key"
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
	return p != nil && (p.Bindings != nil && p.Bindings.RootCard != nil || p.EncryptionKey != nil && p.EncryptionKey.RootCard != nil ||
		p.ChangesSubkeys() && p.revocations().RootCard != nil || p.Renews() && !p.renewsByFile() || p.renewsCompanyKey() && !p.SignsInCloud())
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
	return isRootLabel(label) && wanted.ValidName(card) == nil
}

// setupPassphraseWords says which passphrase the person is to use for a sealed file: one of its own (record 0003, rule 15). published is the label
// of the published key, or "" for a set-up under the adopted key, which has a key file.
func setupPassphraseWords(published string) string {
	if published != "" {
		return "use one of its own, which opens nothing else"
	}
	return "use one of its own, which opens nothing else, not that of your key file"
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

// newStandby is the entry of the root file that asks for a new standby: one is due (record 0008, rule 34), and the entry of the role standby is not a
// revoked standby listed as before, on its card. It is nil when there is none. An entry with the label of a former key is not one: [checkPublishedRoot]
// says to take that key out. Whether the entry can be born is for [planStandby].
func newStandby(root *wanted.Root, cards []*wanted.Card, key *personalstate.State) *wanted.Key {
	if !key.StandbyDue() {
		return nil
	}
	for _, k := range root.Keys() {
		if k.Role != wanted.RoleStandby {
			continue
		}
		i := slices.IndexFunc(key.MainKeys, func(m personalstate.MainKey) bool { return m.Label == k.Label })
		if i >= 0 {
			m := key.MainKeys[i]
			j := slices.IndexFunc(cards, func(c *wanted.Card) bool { return c.Name == k.Card })
			if m.Role == personalstate.RoleFormer || m.Role == personalstate.RoleReplaced || m.Role == personalstate.RoleStandby && j >= 0 && cards[j].SerialKey() == m.CardSerial {
				return nil
			}
		}
		return &k
	}
	return nil
}

// checkPublishedRoot holds the root file to the main keys of the newest trust set: the adopted key with its fingerprint, each born key with its label, its
// role and its root card, the day of the overlap, and no other key. In the bundle of a person who had no key before there is no adopted key and no
// overlap, and the reader of the root file takes a published key with neither only when it says so. A key that a standby took over is not listed, and a revoked standby may be left
// out. The one other key is a new standby while one is due ([newStandby]). After the birth of a new pair (record 0035) the adopted key is not listed, a
// standby behind the key that the pair replaces is not either, and the published key names that key. A root file that asks for a new pair is held to the
// bundle by [checkPairRoot]. The name of the card file of the published key is returned.
func checkPublishedRoot(root *wanted.Root, cards []*wanted.Card, key *personalstate.State) (string, error) {
	if wantedPair(root, key) != nil {
		return checkPairRoot(root, cards, key)
	}
	replaces, left := key.PublishedReplaces(), key.LeftStandbys()
	pair := replaces != nil && replaces.Role != personalstate.RoleAdopted
	added := newStandby(root, cards, key)
	keys := root.Keys()
	if added != nil {
		keys = slices.DeleteFunc(keys, func(k wanted.Key) bool { return k.Label == added.Label })
	}
	var former []string
	var main []personalstate.MainKey
	for _, m := range key.MainKeys {
		switch {
		case m.Role == personalstate.RoleFormer:
			former = append(former, m.Label)
		case m.Role == personalstate.RoleReplaced, m.Role == personalstate.RoleAdopted && pair:
		case slices.ContainsFunc(left, func(k *personalstate.MainKey) bool { return k.Label == m.Label }):
		case m.Role == personalstate.RoleStandby && m.Revoked && !slices.ContainsFunc(keys, func(k wanted.Key) bool { return k.Label == m.Label }):
		default:
			main = append(main, m)
		}
	}
	differs := func() (string, error) {
		if SoftwareKey(key) {
			return "", fmt.Errorf("%w: the root file %s must list the main keys as the newest trust set holds them: the published key with replaces: %s and the standby, each with its label and its root card, and no other key; a new standby is not built for a software key; nothing was written",
				ErrNotBuilt, jsonset.EscapeExact(root.File.Path), wanted.ReplacesNone)
		}
		for _, k := range keys {
			if p := key.Published(); k.Role == wanted.RolePublished && k.Replaces == p.Label && k.Label != p.Label {
				return "", fmt.Errorf("a wanted file is refused, and nothing was written: %w", &wanted.Error{Path: root.File.Path, Msg: fmt.Sprintf(
					"key %s is to replace the published key %s, and the bundle holds a key %s already: a new pair of main keys has two labels that no key has had", k.Label, p.Label, k.Label)})
			}
			if slices.ContainsFunc(left, func(m *personalstate.MainKey) bool { return m.Label == k.Label }) {
				return "", fmt.Errorf("a wanted file is refused, and nothing was written: %w", &wanted.Error{Path: root.File.Path, Msg: fmt.Sprintf(
					"key %s stands behind a key that a new pair replaced, and it never becomes the published key: take the entry of key %s out, which ends nothing", k.Label, k.Label)})
			}
		}
		if live, other := key.LiveStandby(), otherStandby(root, key); live != nil && other != "" {
			return "", fmt.Errorf("%w: the root file %s lists %s as the standby, and key %s is the standby and is not revoked: a standby that is not revoked is never replaced. List %s as it was. Only if its card is lost or stolen, revoke %s first with ritueel revoke; nothing was written",
				ErrNotBuilt, jsonset.EscapeExact(root.File.Path), other, live.Label, live.Label, live.Label)
		}
		if len(former) > 0 {
			return "", takeoverRootError(root, cards, key, former)
		}
		if pair {
			return "", fmt.Errorf("%w: the root file %s must list the main keys as the newest trust set holds them: the published key with replaces: %s and its overlap_until, and its standby, each with its label, its role and its root card, and no other key; the entry of the key %s may stay as it was; nothing was written",
				ErrNotBuilt, jsonset.EscapeExact(root.File.Path), replaces.Label, replaces.Label)
		}
		if key.NoEarlierKey {
			return "", fmt.Errorf("%w: the root file %s must list the main keys as the newest trust set holds them: each key with its label, its role and its root card, the published key with replaces: %s, since you had no key before it, and no other key; nothing was written",
				ErrNotBuilt, jsonset.EscapeExact(root.File.Path), wanted.ReplacesNone)
		}
		return "", fmt.Errorf("%w: the root file %s must list the main keys as the newest trust set holds them: the adopted key with its fingerprint, each born key with its label, its role and its root card, the published key with its overlap_until, and no other key; nothing was written", ErrNotBuilt, jsonset.EscapeExact(root.File.Path))
	}
	if len(keys) != len(main) {
		return differs()
	}
	if err := checkReplacedEntry(root, cards, key); err != nil {
		return "", err
	}
	card := ""
	for _, k := range keys {
		i := slices.IndexFunc(main, func(m personalstate.MainKey) bool { return m.Label == k.Label })
		if i < 0 {
			return differs()
		}
		m := main[i]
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
			if replaces == nil && !k.First || replaces != nil && k.Replaces != replaces.Label {
				return differs()
			}
			if !m.OverlapUntil.IsZero() && !k.OverlapUntil.Time().Equal(m.OverlapUntil) {
				return differs()
			}
			card = k.Card
		}
	}
	return card, nil
}

// otherStandby is the label of the entry of the role standby that is of no main key of the bundle, or "".
func otherStandby(root *wanted.Root, key *personalstate.State) string {
	for _, k := range root.Keys() {
		if k.Role == wanted.RoleStandby && !slices.ContainsFunc(key.MainKeys, func(m personalstate.MainKey) bool { return m.Label == k.Label }) {
			return k.Label
		}
	}
	return ""
}

// takeoverRootError refuses a root file that does not say what a takeover left, and says what the file must hold (record 0008, rules 31 to 33). former are
// the labels of the revoked keys that a standby took over.
func takeoverRootError(root *wanted.Root, cards []*wanted.Card, key *personalstate.State, former []string) error {
	a, p := key.Adopted(), key.Published()
	card := "of its root card"
	if i := slices.IndexFunc(cards, func(c *wanted.Card) bool { return c.SerialKey() == p.CardSerial }); i >= 0 {
		card = jsonset.EscapeExact(cards[i].Name)
	}
	overlap := "the day of the overlap"
	if !p.OverlapUntil.IsZero() {
		overlap = `"` + p.OverlapUntil.Format(time.DateOnly) + `"`
	}
	rest := "and list no other key, but a new standby if you want one: a key of the role standby with a new label, on a root card that has held no key of this bundle"
	if s := key.LiveStandby(); s != nil {
		standby := "of its root card"
		if i := slices.IndexFunc(cards, func(c *wanted.Card) bool { return c.SerialKey() == s.CardSerial }); i >= 0 {
			standby = jsonset.EscapeExact(cards[i].Name)
		}
		rest = fmt.Sprintf("keep key %s with role: standby and card: %s, and list no other key", s.Label, standby)
	}
	if old := key.PublishedReplaces(); old != nil && old.Role != personalstate.RoleAdopted {
		return fmt.Errorf("a wanted file is refused, and nothing was written: %w", &wanted.Error{Path: root.File.Path, Msg: fmt.Sprintf(
			"key %s is revoked, and key %s is the published key now. Give key %s role: published, card: %s, replaces: %s and overlap_until: %s, and keep its user_ids. The entry of key %s, which a new pair replaced, may stay as it was. Take every other revoked key that was published out of keys; %s",
			strings.Join(former, ", "), p.Label, p.Label, card, old.Label, overlap, old.Label, rest)})
	}
	if key.NoEarlierKey {
		return fmt.Errorf("a wanted file is refused, and nothing was written: %w", &wanted.Error{Path: root.File.Path, Msg: fmt.Sprintf(
			"key %s is revoked, and key %s is the published key now. Take every revoked key that was published (%s) out of keys. Give key %s role: published, card: %s and replaces: %s, and keep its user_ids; %s",
			strings.Join(former, ", "), p.Label, strings.Join(former, ", "), p.Label, card, wanted.ReplacesNone, rest)})
	}
	return fmt.Errorf("a wanted file is refused, and nothing was written: %w", &wanted.Error{Path: root.File.Path, Msg: fmt.Sprintf(
		"key %s is revoked, and key %s is the published key now. Take every revoked key that was published (%s) out of keys. Give key %s role: published, card: %s, replaces: %s and overlap_until: %s, and keep its user_ids. Keep key %s with role: adopted and fingerprint: %s, %s",
		strings.Join(former, ", "), p.Label, strings.Join(former, ", "), p.Label, card, a.Label, overlap, a.Label, a.Fingerprint, rest)})
}

// bornKeysDiffer says whether the root file asks for another state of the published or the standby key than its certificate shows: other user IDs than
// those of its entry, another primary one, or a reason for which no revocation is kept. Neither has a wanted end. An entry of a key that is still to be
// born, and a standby entry of a revoked key, ask for no change of a key.
func bornKeysDiffer(s *wanted.Settings, root *wanted.Root, users *wanted.UserIDs, main []personalstate.MainKey) (bool, error) {
	for _, k := range root.Keys() {
		if k.Role != wanted.RolePublished && k.Role != wanted.RoleStandby {
			continue
		}
		i := slices.IndexFunc(main, func(m personalstate.MainKey) bool { return m.Label == k.Label })
		if i < 0 || k.Role == wanted.RoleStandby && main[i].Revoked {
			continue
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

// earlierWords names, in a refusal, the main key of the role, which is not the published one: the adopted key, or one that was published before.
func earlierWords(role personalstate.Role) string {
	if role == personalstate.RoleAdopted {
		return "the adopted key"
	}
	return "an earlier main key"
}

// refuseDayCard refuses a card that the published key must not write as a day-to-day card: an old card, or a root card. what says who names it.
func refuseDayCard(what string, card *wanted.Card, root *wanted.Root, cards []*wanted.Card, facts *personalstate.Facts, key *personalstate.State) error {
	serial, name := card.SerialKey(), jsonset.EscapeExact(card.Name)
	switch {
	case key.OldCard(serial):
		// a card of the adopted key and one of a former key are not told apart, so after a takeover, or with no key left, the words hold for both
		whose := earlierWords(personalstate.RoleAdopted)
		if p := key.Published(); p != nil && (p.Revoked || slices.ContainsFunc(key.MainKeys, func(m personalstate.MainKey) bool {
			return m.Role == personalstate.RoleFormer || m.Role == personalstate.RoleReplaced
		})) {
			whose = earlierWords(personalstate.RoleFormer)
		}
		return refused(ReasonOldCard, "%s names the card %s, which was written for a key of %s, and ritueel writes nothing more to it: add a new card with a card file of its own, and name new delegations for it; or take %s out", what, name, whose, what)
	case rootCardSerial(serial, root, cards, facts, key):
		return refused(ReasonRootCardAsDayCard, "%s names the card %s, whose serial is that of a root card: a root card is never a day-to-day card; name another card, or take the application openpgp out of the card file of the root card", what, name)
	}
	return nil
}

// refuseBoundName refuses a delegation whose name was bound under an earlier main key, not under the published one, and that names a card which is not
// old: the name is not used again (record 0008, rules 27 and 33).
func refuseBoundName(object string, card *wanted.Card, key *personalstate.State) error {
	p := key.Published()
	i := slices.IndexFunc(key.MainKeys, func(m personalstate.MainKey) bool { return slices.Contains(m.Delegations, object) })
	if i < 0 || slices.Contains(p.Delegations, object) || key.OldCard(card.SerialKey()) {
		return nil
	}
	return refused(ReasonNameBound, "the name of %s was bound under %s and is not used again, and its file now names the card %s: write a delegation with a new name", jsonset.EscapeExact(object), earlierWords(key.MainKeys[i].Role), jsonset.EscapeExact(card.Name))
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

// madeForEarlier names the earlier main key that the proof of a request names as its one primary, for a request that the published key refuses for its
// primary. It is "" when the request names none. A revoked key is read this way too, which no check of a request does.
func madeForEarlier(key *personalstate.State, req *handoff.Request) string {
	proof, err := handoff.ReadProof(req.Files[handoff.FileProof])
	if err != nil || len(proof.Primaries) != 1 {
		return ""
	}
	for _, m := range key.MainKeys {
		if (m.Role == personalstate.RoleAdopted || m.Role == personalstate.RoleFormer || m.Role == personalstate.RoleReplaced) && proof.Primaries[0] == m.Fingerprint {
			return earlierWords(m.Role)
		}
	}
	return ""
}
