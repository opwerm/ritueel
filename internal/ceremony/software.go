package ceremony

import (
	"bytes"
	"crypto"
	"fmt"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

// This file holds what a key for software differs in (see [wanted.SoftwareRoot]): its main key is born on two root cards as that of a person who had no
// key before (record 0027), with a user ID that names the release address and no person (record 0009, rule 2), and the trust set holds the keyring file
// of both public keys. A signing key below it is made on a day-to-day card, or in the cloud key service (cloud_signing.go).

// mainKeyExtension are the parameters that extend a main key fk on a root card at t to the end ends. The self-signature of a software key stays that of
// a release key, so that the keyring file stays one that its reader takes.
func mainKeyExtension(st *personalstate.State, fk *openpgp.ForeignKey, t, ends time.Time) (openpgp.AdoptionParams, error) {
	if SoftwareKey(st) {
		return openpgp.ReleaseExtension(fk, t, ends)
	}
	return openpgp.RenewalExtension(fk, t, ends)
}

// softwareBirth reports whether the birth of the plan is that of a key for software. The plan says it with for_software, and nothing else does: a
// person's user ID may look like that of a release key.
func softwareBirth(b *files.MainKeyBirthPlan) bool { return b.ForSoftware }

// SoftwareKey reports whether the key of the state is a key for software, as the record of its birth and its root files say with for_software.
func SoftwareKey(st *personalstate.State) bool {
	return publishedOf(st) != nil && st.ForSoftware
}

// releaseUserID is the one user ID of the main key when it is that of a release primary, else "".
func releaseUserID(k *personalstate.MainKey) string {
	if len(k.UserIDs) != 1 || !openpgp.IsReleaseUserID(k.UserIDs[0], k.Label) {
		return ""
	}
	return k.UserIDs[0]
}

// softwareUserID is the one user ID of the key k of a key for software.
func softwareUserID(s *wanted.Settings, root *wanted.Root, k *wanted.Key) (string, error) {
	id, err := openpgp.UserID(s.Name, k.Label, s.ReleaseAddress, root.Test)
	if err != nil {
		return "", fmt.Errorf("a wanted file is refused, and nothing was written: %w", &wanted.Error{Path: wanted.SettingsPath,
			Msg: "name and release_address do not make the user ID of a release key: " + jsonset.EscapeExact(err.Error())})
	}
	return id, nil
}

// refuseSigningKey refuses what a bundle of a key for software asks for below its main key and what is not built: a signing key that is neither on a
// card nor in the cloud key service, and a request for card secrets. Before the birth there is no key to bind a subkey under.
func refuseSigningKey(delegations []*wanted.Delegation, requests requestFolders, born bool) error {
	object, why := "", ""
	for _, d := range delegations {
		if d.Card == "" && d.Cloud == nil {
			object, why = d.File.Path, "asks for a signing key that is not on a card: name a day-to-day card, or take the file out and write a key in AWS KMS into signing_keys of ritueel.yaml"
		} else if !born {
			object, why = d.File.Path, "asks for a signing key below the main key, which is not born yet: take it out until the birth"
		}
		if why != "" {
			break
		}
	}
	switch {
	case why != "":
	case len(requests.cardSecrets) > 0:
		object, why = "requests/"+requests.cardSecrets[0], "is a request for card secrets, which is not built for a software key: take it out"
	case !born && len(requests.delegations) > 0:
		object, why = "requests/"+requests.delegations[0], "asks for a signing key below the main key, which is not born yet: take it out until the birth"
	default:
		return nil
	}
	return fmt.Errorf("%w: %s %s; nothing was written", ErrNotBuilt, jsonset.EscapeExact(object), why)
}

// findSoftware is Find for a key for software. Before its birth the root cards are adopted and the two keys are born. After it, the wanted files are
// held to the keys that were born, and a delegation is bound under the published key as under that of a person: the card is set up, makes the key and
// signs its cross-signature, and the root card binds it. A renewal that is due goes first, and the card of the standby extends its key in a visit.
func findSoftware(in FindInput, settings *wanted.Settings, rf rootFiles, pf personalFiles, insp *history.Inspection) (*Found, error) {
	st, root := insp.State, wanted.SoftwareRoot(settings, rf.roots)
	if err := refuseWhileOpenPersonal(in.FS, st); err != nil {
		return nil, err
	}
	facts, err := personalstate.ReadFacts(in.FS, st)
	if err != nil {
		return nil, factsError(err)
	}
	phase, key, err := bundleState(in.FS, insp, facts)
	if err != nil {
		return nil, err
	}
	requests, err := listRequests(in.FS)
	if err != nil {
		return nil, err
	}
	if err := refuseSigningKey(pf.delegations, requests, phase.HoldsKey()); err != nil {
		return nil, err
	}
	if phase.HoldsKey() {
		if err := checkSoftwareKey(settings, root, pf.cards, key); err != nil {
			return nil, err
		}
		found, err := findChange(in.FS, settings, rf, pf, facts, st.Chain, key, requests.delegations, in.Now)
		if err != nil {
			return nil, err
		}
		if in.With != "" { // the visit of the standby's card, as for the key of a person (record 0008, rule 39)
			err = planStandbyVisit(found, in.FS, st.Chain, pf, in.With)
		} else {
			err = planRenewal(found, in.FS, st.Chain, pf)
		}
		if err != nil {
			return nil, err
		}
		found.State = st
		return found, nil
	}
	if in.With != "" {
		return nil, &UsageError{Msg: standbyWords(true) + "; this bundle has no standby key yet"}
	}
	found := &Found{Settings: settings, State: st, Facts: facts, Root: root, now: in.Now}
	found.Wanted = []wanted.File{settings.File, root.File}
	if facts.Setups > 0 || facts.LoadCount > 0 || facts.Encryption.Held > 0 {
		return nil, refused(ReasonCeremonyKind, "the history holds a ceremony that a software key does not have: restore the bundle from a copy that holds its own")
	}
	if err := planRootCard(found, pf.cards, facts.RootCards); err != nil {
		return nil, err
	}
	return found, planSoftwareKeys(found, in, pf.cards)
}

// checkSoftwareKey holds the wanted files to the two keys that were born: their labels, roles and cards, the user ID with the name, the release
// address and the test mark, and the revocation reasons. Another key, such as a new standby, is not built.
func checkSoftwareKey(settings *wanted.Settings, root *wanted.Root, cardFiles []*wanted.Card, key *personalstate.State) error {
	if !SoftwareKey(key) {
		return fmt.Errorf("%w: the bundle holds the key of a person, and these wanted files ask for a software key; nothing was written", ErrNotBuilt)
	}
	if _, err := checkPublishedRoot(root, cardFiles, key); err != nil {
		return err
	}
	for _, k := range root.Keys() {
		i := slices.IndexFunc(key.MainKeys, func(m personalstate.MainKey) bool { return m.Label == k.Label })
		if i < 0 {
			return fmt.Errorf("%w: the key %s of the root file is not a key of the trust set; nothing was written", ErrNotBuilt, k.Label)
		}
		id, err := softwareUserID(settings, root, &k)
		if err != nil {
			return err
		}
		m := key.MainKeys[i]
		if id != releaseUserID(&m) {
			return fmt.Errorf("%w: the wanted files ask for the user ID %s for the key %s, and the key has %s: keep name, release_address and test as they were; nothing was written",
				ErrNotBuilt, jsonset.EscapeExact(id), k.Label, jsonset.EscapeExact(releaseUserID(&m)))
		}
		if slices.ContainsFunc(reasonWords(root.RevocationReasons()), func(r string) bool { _, have := m.Revocations[r]; return !have }) {
			return fmt.Errorf("%w: revocation_reasons asks for a revocation that was not made at the birth of the key %s, and making one later is not built; nothing was written",
				ErrNotBuilt, k.Label)
		}
	}
	return nil
}

// planSoftwareKeys turns found into the birth of the published key and the standby, once both root cards are adopted.
func planSoftwareKeys(found *Found, in FindInput, cardFiles []*wanted.Card) error {
	keys := found.Root.Keys()
	slices.SortFunc(keys, func(a, b wanted.Key) int {
		if a.Role == b.Role {
			return 0
		}
		if a.Role == wanted.RolePublished {
			return -1
		}
		return 1
	})
	sealed := found.Facts.RootCards
	cards := make([]*wanted.Card, len(keys))
	waits := false
	for i, k := range keys {
		j := slices.IndexFunc(cardFiles, func(c *wanted.Card) bool { return c.Name == k.Card })
		if j < 0 {
			return fmt.Errorf("the card file of %s was not read, so the birth is not planned; nothing was written", jsonset.EscapeExact(k.Card))
		}
		c := cardFiles[j]
		if s := sealed[c.SerialKey()].Current; s == nil || s.Card != c.Name || s.Generation != int64(c.AdminPINGeneration) {
			found.Notes = append(found.Notes, mainKeyNote+"waits: the root card "+jsonset.EscapeExact(c.Name)+" is not adopted")
			waits = true
		}
		cards[i] = c
	}
	switch {
	case waits:
		return nil
	case len(found.Applies) > 0:
		found.Notes = append(found.Notes, mainKeyNote+"waits: run apply again after this ceremony")
		return nil
	}
	due := &dueMainKeys{root: found.Root.Name, plan: files.MainKeyBirthPlan{NoEarlierKey: true, ForSoftware: true, Reasons: reasonWords(found.Root.RevocationReasons())}}
	for i := range keys {
		id, err := softwareUserID(found.Settings, found.Root, &keys[i])
		if err != nil {
			return err
		}
		if err := appendBornKey(found, due, &keys[i], cards[i], sealed[cards[i].SerialKey()].Current, []string{id}); err != nil {
			return err
		}
	}
	return finishBirth(found, in.FS, due)
}

// softwarePrimary is the certificate of a main key of a key for software, with the one self-signature of a release primary. The same certificate is
// what the keyring file holds.
func (m *mainMaker) softwarePrimary(pub crypto.Signer, k files.MainKeyPlan) (cert, selfSignature []byte, err error) {
	end, err := planTime(k.Expires)
	if err != nil {
		return nil, nil, ownErr(err, "the end of the key %s does not read", k.Label)
	}
	t, uid := m.in.Plan.Time, k.UserIDs[0]
	cert, err = openpgp.NewPrimary(nil, openpgp.PrimaryParams{Key: pub, CreationTime: t, CeremonyTime: t, ExpiresAt: end, UserID: uid})
	if err != nil {
		return nil, nil, err
	}
	_, packet, ok := bytes.Cut(cert, []byte(uid))
	if !ok {
		return nil, nil, ownf("the certificate of the key %s does not hold its user ID", k.Label)
	}
	return cert, packet, nil
}

// softwareKeyring is the keyring file of the set: the self-signed certificates of both keys, in the order of their labels.
func (m *mainMaker) softwareKeyring() ([]byte, error) {
	keys := slices.Clone(m.keys)
	slices.SortFunc(keys, func(a, b *mainKey) int { return strings.Compare(a.plan.Label, b.plan.Label) })
	var out []byte
	var entries []openpgp.KeyringEntry
	for _, k := range keys {
		out = append(out, k.cert...)
		entries = append(entries, openpgp.KeyringEntry{Label: k.plan.Label, Fingerprint: k.fingerprint})
	}
	if _, err := openpgp.ReadKeyring(out, entries); err != nil {
		return nil, ownErr(err, "the keyring file does not read back")
	}
	return out, nil
}
