package ceremony

import (
	"fmt"
	"slices"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the part of Find that asks whether the encryption key of a person is to be made: a new encryption subkey of the adopted key, with a
// backup of it sealed in the bundle.

// planEncryptionKeys is the switch of the make of an encryption key and of its load onto cards, which tests turn: with it off, Find plans neither and
// leaves the encryption of the root out.
var planEncryptionKeys = true

// encryptionBlockFits says whether the secret block of a key fits in its backup, and encryptionRoom whether the certificate has room for the
// subkey; a test turns them.
var (
	encryptionBlockFits = software.EncryptionKeyBlockFits
	encryptionRoom      = openpgp.PlanAdoptedEncryptionSubkey
)

// changeMakeEncryption is the change of the make of an encryption key. Its object is <root>/encryption.
const changeMakeEncryption = files.ChangeMakeEncryptionKey

// encryptionLater is the reason with which a plan of something else leaves out an encryption key that is to be made.
const encryptionLater = "the encryption key is made when no card set-up and no subkey is due: run apply again after this one"

// Reason codes of a make that is refused before its plan is written (exit code 3).
const (
	// ReasonEncryptionKeysFull is a history that holds as many encryption keys as ritueel reads.
	ReasonEncryptionKeysFull = "encryption-keys-full"
	// ReasonBackupTooLarge is a key whose secret block does not fit in a backup file.
	ReasonBackupTooLarge = "backup-too-large"
)

// dueEncryption is an encryption key that is to be made.
type dueEncryption struct {
	// generation is the wanted encryption_generation, and finishes the key of the stopped make whose backup this one finishes, nil for a new key.
	generation int64
	finishes   *personalstate.EncryptionKey
}

// MakesEncryptionKey reports whether the plan that this Found makes makes an encryption key.
func (f *Found) MakesEncryptionKey() bool { return f != nil && f.encryption != nil }

// encryptionDue says whether the root file asks for an encryption key that no completed make left: its generation is above the one of the current key,
// or there is no current key. A candidate of the wanted generation is finished, the newest of several. A generation below that of any key the history
// holds is refused: a later read of the history would refuse the make.
func encryptionDue(root *wanted.Root, keys personalstate.Encryption) (*dueEncryption, error) {
	want := int64(root.EncryptionGeneration())
	if want < 1 {
		return nil, nil
	}
	var highest int64
	for _, k := range slices.Concat([]*personalstate.EncryptionKey{keys.Current}, keys.Replaced, keys.Candidates) {
		if k != nil {
			highest = max(highest, k.Generation)
		}
	}
	if want < highest {
		return nil, fmt.Errorf("a wanted file is refused, and nothing was written: %w", &wanted.Error{Path: root.File.Path,
			Msg: fmt.Sprintf("encryption_generation is %d, and the bundle holds an encryption key of generation %d: write that number or a higher one", want, highest)})
	}
	if keys.Current != nil && keys.Current.Generation >= want {
		return nil, nil
	}
	due := &dueEncryption{generation: want}
	for _, k := range keys.Candidates { // oldest first
		if k.Generation == want {
			due.finishes = k
		}
	}
	return due, nil
}

// planMakeEncryption turns found, which applies nothing, into the make of the encryption key: the one change of its plan.
func planMakeEncryption(found *Found, due *dueEncryption) error {
	// a candidate was counted when it was listed, so finishing it adds no key
	if due.finishes == nil && found.Facts.Encryption.Held >= personalstate.MaxEncryptionKeys {
		return refused(ReasonEncryptionKeysFull, "the history of the bundle holds %d encryption keys, and ritueel reads no more: no new one is made; nothing was written", found.Facts.Encryption.Held)
	}
	object := found.Root.Name + files.EncryptionObjectSuffix
	found.LeavesOut = slices.DeleteFunc(found.LeavesOut, func(l LeftOut) bool { return l.Object == object })
	found.Applies = []Change{{Change: changeMakeEncryption, Object: object}}
	found.encryption = due
	return nil
}
