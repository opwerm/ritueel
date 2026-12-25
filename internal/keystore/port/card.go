package port

import (
	"slices"

	keyv1alpha1 "atoom.id/key/gen/atoom/key/v1alpha1"
	"atoom.id/key/purpose"
	"atoom.id/key/signer"
)

// cardStore is the name that atoom's driver for the PIV application of a YubiKey (key/yubikey) gives itself
// in Capabilities.
const cardStore = "yubikey-piv"

// PurposeOpenPGPPrimary is the one purpose of a key on a card that the table names: the OpenPGP primary of a
// bundle.
const PurposeOpenPGPPrimary = "openpgp-primary"

// primarySlots is the slot of the OpenPGP primary in each row of a bundle: the second column of rows 2 to 6
// (record 0003, rule 3).
var primarySlots = map[int]string{2: "83", 3: "87", 4: "8b", 5: "8f", 6: "93"}

// CardPurpose is the declaration of the OpenPGP primary in a row of a card, for the driver of the card: ES384,
// sign only, the slot of the row, PIN always and touch always (record 0003, rules 2 and 3). A row that holds
// no primary of a bundle is an [ErrCardPurpose].
func CardPurpose(row int) (purpose.Declaration, error) {
	slot, ok := primarySlots[row]
	if !ok {
		return purpose.Declaration{}, ErrCardPurpose
	}
	return purpose.Declaration{
		Name:        PurposeOpenPGPPrimary,
		Algorithm:   purpose.ES384,
		Operations:  []purpose.Operation{purpose.Sign},
		Slot:        slot,
		PINPolicy:   purpose.PolicyAlways,
		TouchPolicy: purpose.PolicyAlways,
	}, nil
}

// checkCardServed refuses a purpose of a card store that the table does not name, or that the store does not
// serve as the table says: ES384, sign only, with a touch. The port does not tell the slot or the PIN policy:
// those are in the declaration of [CardPurpose].
func checkCardServed(purposes []*keyv1alpha1.PurposeInfo, name string) error {
	if name != PurposeOpenPGPPrimary {
		return ErrCardPurpose
	}
	for _, p := range purposes {
		if p.GetName() != name {
			continue
		}
		if p.GetAlgorithm() != purpose.ES384 || !p.GetTouch() || !slices.Equal(p.GetOperations(), []string{string(purpose.Sign)}) {
			return ErrCardPurpose
		}
		return nil
	}
	return signer.ErrPurpose
}
