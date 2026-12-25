package ceremony

import (
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the part of Find that asks whether a card of a personal bundle is to take the private half of the current encryption key.

// changeLoadEncryption is the change of the load of an encryption key. Its object is cards/<name>.
const changeLoadEncryption = files.ChangeLoadEncryptionKey

// loadLeftCard is the reason with which the plan of a load leaves out another card that waits for a load.
const loadLeftCard = "one ceremony loads one card: run apply again after it"

// Reason codes of a load that is refused before its plan is written (exit code 3).
const (
	// ReasonCardLoadsFull is a history that holds as many loads of cards as ritueel reads.
	ReasonCardLoadsFull = "card-loads-full"
	// ReasonKeyNotInCertificate is a backup whose key is not an encryption subkey of the newest certificate.
	ReasonKeyNotInCertificate = "key-not-in-certificate"
	// ReasonKeyExpired is a current encryption key whose end has passed: no card is loaded with it.
	ReasonKeyExpired = "key-expired"
)

// dueLoad is a card that is to be loaded.
type dueLoad struct {
	card *wanted.Card
	// generation is the generation of the set-up of the card, and touch the touch setting that the load sets.
	generation int64
	touch      string
	// key is the current encryption key, and replaces the older keys that the card may hold, the newest first, nil when there is none.
	key      files.LoadKey
	replaces []files.LoadKey
}

// LoadsCard reports whether the plan that this Found makes loads a card.
func (f *Found) LoadsCard() bool { return f != nil && f.load != nil }

// dueLoads are the cards that wait for a load, in the order of their names: a card of the kind that a set-up is for, whose set-up is complete and not
// due, and which was not loaded since that set-up with the current key and the wanted touch setting. A card whose set-up is due or stopped waits for it.
func dueLoads(cardFiles []*wanted.Card, facts *personalstate.Facts, test bool) ([]dueLoad, error) {
	current := facts.Encryption.Current
	if current == nil {
		return nil, nil
	}
	setups, err := dueCards(cardFiles, sealedOf(facts), test)
	if err != nil {
		return nil, err
	}
	kind := wanted.CardDayToDay
	if test {
		kind = wanted.CardRehearsal
	}
	key := files.LoadKey{Fingerprint: current.Fingerprint, Generation: current.Generation, Sealed: files.FileRef{Path: current.Path, SHA256: current.SHA256}}
	var due []dueLoad
	for _, c := range cardsByName(cardFiles) {
		if !eligible(c, kind) || slices.ContainsFunc(setups, func(d dueCard) bool { return d.card.Name == c.Name }) {
			continue
		}
		sealed := facts.SealedOf(c.Name, c.Serial)
		if sealed.Current == nil || len(sealed.Candidates) > 0 {
			continue
		}
		loaded, ok := facts.LoadedOf(c.Name, c.Serial)
		if ok && loaded.Key.Fingerprint == key.Fingerprint && loaded.SetupGeneration == sealed.Current.Generation && loaded.Touch == c.DecryptionTouch {
			continue
		}
		due = append(due, dueLoad{card: c, generation: sealed.Current.Generation, touch: c.DecryptionTouch, key: key, replaces: facts.OlderOf(c.Name, c.Serial)})
	}
	return due, nil
}

// planLoad turns found, which applies nothing, into the load of the first card by name that waits for one. The other cards that wait are left out.
func planLoad(found *Found, due []dueLoad) error {
	if found.Facts.LoadCount >= personalstate.MaxCardLoads {
		return refused(ReasonCardLoadsFull, "the history of the bundle holds %d loads of cards, and ritueel reads no more: no card is loaded; nothing was written", found.Facts.LoadCount)
	}
	chosen := due[0]
	name := chosen.card.Name
	var left []LeftOut
	for _, d := range due[1:] {
		left = append(left, LeftOut{Object: files.CardObjectPrefix + d.card.Name, Reason: loadLeftCard})
	}
	found.LeavesOut = append(left, found.LeavesOut...)
	found.Applies = []Change{{Change: changeLoadEncryption, Object: files.CardObjectPrefix + name}}
	found.load = &chosen
	found.Wanted = []wanted.File{found.Settings.File, chosen.card.File, found.Root.File}
	slices.SortFunc(found.Wanted, func(a, b wanted.File) int { return strings.Compare(a.Path, b.Path) })
	return nil
}

// heldPublic is the public key and the creation time of the encryption subkey of a backup, from the certificate of the newest trust set. A backup whose
// key is not such a subkey of it, bound and not revoked, is refused: who can write the bundle can list any file as the current key. A current key whose end
// is not after now is refused too ([ReasonKeyExpired]). With replaced it is an older key that a card may hold: that one may be revoked or expired, which is a
// reason to take it off the card.
func heldPublic(st *personalstate.State, key files.LoadKey, replaced bool, now time.Time) (point []byte, created time.Time, err error) {
	held, err := openpgp.ParseHeldDigest(st.CertificateSHA256)
	if err != nil {
		return nil, created, ownErr(err, "the digest of the newest certificate is not in its form; nothing was written")
	}
	point, created, ends, ok, err := openpgp.CertificateEncryptionKey(st.Certificate, held, key.Fingerprint, replaced)
	if err != nil {
		return nil, created, ownErr(err, "the certificate of the newest trust set cannot be read; nothing was written")
	}
	if !ok {
		return nil, created, refused(ReasonKeyNotInCertificate,
			"the backup %s is not the backup of an encryption subkey of the certificate of the newest trust set, so no card takes its key: "+
				"the bundle may have been changed by hand, or the subkey revoked; look at the history of the bundle's repository, "+
				"or raise encryption_generation in the root file to make a new key; nothing was written", key.Sealed.Path)
	}
	if !replaced && !ends.IsZero() && !now.Before(ends) {
		return nil, created, refused(ReasonKeyExpired,
			"the encryption key %s expired at %s, so no card is loaded with it: a sender no longer encrypts to it; "+
				"raise encryption_generation in the root file, and apply makes a new key; nothing was written", key.Fingerprint, timeText(ends.UTC()))
	}
	return point, created, nil
}
