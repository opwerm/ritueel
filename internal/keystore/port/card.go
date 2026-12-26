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

// The purposes of a key on a card: the four columns of a row of a bundle, in the order of the columns (record
// 0003, rule 3). The fourth column holds the backup recovery key.
const (
	PurposeX509Root       = "x509-root"
	PurposeOpenPGPPrimary = "openpgp-primary"
	PurposeSSHBreakGlass  = "ssh-break-glass" // reserved: not built
	PurposeBackupRecovery = "backup-recovery"
)

// ErrCardNotBuilt marks a purpose that has a column in the rows and that nothing opens or makes yet. It is also
// an [ErrCardPurpose].
var ErrCardNotBuilt error = notBuilt{}

type notBuilt struct{}

func (notBuilt) Error() string {
	return "port: ritueel has a place on a card for the key of this purpose, and does not build it yet"
}

// Is makes the error an [ErrCardPurpose] too, without its text.
func (notBuilt) Is(target error) bool { return target == ErrCardPurpose }

// cardKind is what the key of one column is.
type cardKind struct {
	column    int // 0 to 3
	algorithm string
	operation purpose.Operation // the one operation of the key
}

// cardKinds are the purposes that are built. PIN and touch are always for all of them.
var cardKinds = map[string]cardKind{
	PurposeX509Root:       {0, purpose.ES384, purpose.Sign},
	PurposeOpenPGPPrimary: {1, purpose.ES384, purpose.Sign},
	PurposeBackupRecovery: {3, purpose.ECDHP384, purpose.Agree},
}

// rowSlots are the slots of each row of a bundle, by column (record 0003, rule 3).
var rowSlots = map[int][4]string{
	2: {"82", "83", "84", "85"},
	3: {"86", "87", "88", "89"},
	4: {"8a", "8b", "8c", "8d"},
	5: {"8e", "8f", "90", "91"},
	6: {"92", "93", "94", "95"},
}

// CardPurpose is [CardPurposeNamed] for the OpenPGP primary of a row.
func CardPurpose(row int) (purpose.Declaration, error) {
	return CardPurposeNamed(row, PurposeOpenPGPPrimary)
}

// CardPurposeNamed is the declaration of a key in a row of a card, for the driver of the card: the algorithm and
// the one operation of the purpose, its slot in the row, PIN always and touch always (record 0003, rules 2 and
// 3). [PurposeX509Root] and [PurposeOpenPGPPrimary] are ES384 keys that sign. [PurposeBackupRecovery] is an
// ECDH P-384 key that agrees: ritueel never signs with it. The declaration and the driver hold this, and the card
// itself does not enforce it. [PurposeSSHBreakGlass] is an [ErrCardNotBuilt]. A row that is not one of a bundle,
// and any other name, is an [ErrCardPurpose].
func CardPurposeNamed(row int, name string) (purpose.Declaration, error) {
	slots, ok := rowSlots[row]
	if !ok {
		return purpose.Declaration{}, ErrCardPurpose
	}
	if name == PurposeSSHBreakGlass {
		return purpose.Declaration{}, ErrCardNotBuilt
	}
	kind, ok := cardKinds[name]
	if !ok {
		return purpose.Declaration{}, ErrCardPurpose
	}
	return purpose.Declaration{
		Name:        name,
		Algorithm:   kind.algorithm,
		Operations:  []purpose.Operation{kind.operation},
		Slot:        slots[kind.column],
		PINPolicy:   purpose.PolicyAlways,
		TouchPolicy: purpose.PolicyAlways,
	}, nil
}

// checkCardServed refuses a purpose of a card store that the table does not name, or that the store does not
// serve as the table says: the algorithm and the one operation of the purpose, with a touch. The port does not
// tell the slot or the PIN policy: those are in the declaration of [CardPurposeNamed].
func checkCardServed(purposes []*keyv1alpha1.PurposeInfo, name string) error {
	kind, ok := cardKinds[name]
	if !ok {
		return ErrCardPurpose
	}
	for _, p := range purposes {
		if p.GetName() != name {
			continue
		}
		if p.GetAlgorithm() != kind.algorithm || !p.GetTouch() || !slices.Equal(p.GetOperations(), []string{string(kind.operation)}) {
			return ErrCardPurpose
		}
		return nil
	}
	return signer.ErrPurpose
}
