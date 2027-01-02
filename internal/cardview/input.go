package cardview

import (
	"time"

	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/wanted"
)

// Part is a part of a card that is reset alone.
type Part int

// The parts. The zero value is none of them; on a [Key] it means that the record does not say.
const (
	PartPIV Part = iota + 1
	PartOpenPGP
	PartPasskeys
)

// Tri is a fact of yes or no that may be unknown. The zero value is unknown.
type Tri int

// The values.
const (
	Unknown Tri = iota
	Yes
	No
	// NoCard is a value of [Key.HomesTold] only: the record itself says that the key lives on no card, as a key of a
	// cloud account or of a locked file does. Every other field that gets it is refused.
	NoCard
)

// Presence is what the card said of one key place. The zero value is that it did not say.
type Presence int

// The values.
const (
	PlaceNotSeen Presence = iota
	PlaceNoKey
	PlaceHasKey
)

// Place is one key place as the card gave it.
type Place struct {
	// ID is a PIV slot, "9a" to "95", or "signature", "decryption" or "authentication".
	ID       string
	Presence Presence
	// Algorithm is the name that the card gave, and "" when it gave none.
	Algorithm string
	// Public is the public key: a DER SubjectPublicKeyInfo, or the bytes of the OpenPGP application. Nil when the
	// card gave none.
	Public []byte
	// Fingerprint is the OpenPGP fingerprint that a program wrote into the place, nil when there is none.
	Fingerprint []byte
	// Origin is "generated" or "imported" as the card says it of a PIV key, and "" when it does not say.
	Origin string
	// Certificate is what a PIV slot holds as a certificate.
	Certificate rootcard.Certificate
}

// Card is one read of one card.
type Card struct {
	// Serial is the serial number, 0 for a key that has none.
	Serial uint32
	// Firmware is "5.7.4" or alike.
	Firmware string
	// Whole is true only when the read ran to its end. Busy, no permission, a pull or an error leave it false.
	Whole bool
	// PIV and OpenPGP are the key places. A place that is not here is not seen.
	PIV, OpenPGP []Place
	// Passkeys says that the passkey part is on.
	Passkeys Tri
	// The facts of the device information. Each must be [No] for a reset.
	PIVBlocked, OpenPGPBlocked, PasskeysBlocked Tri
	ConfigLocked, FIPS, BioMultiProtocol        Tri
}

// Role is what a key is for.
type Role int

// The roles. The zero value is none of them and is refused.
const (
	RoleRoot Role = iota + 1
	RoleMainKey
	RoleSigning
	RoleEncryption
	RoleAuthentication
	RoleBackupRecovery
	// RoleOther is a key of a record with none of the roles above.
	RoleOther
)

// KeyState is what the records say of a key. The zero value is none of them and is refused.
type KeyState int

// The states.
const (
	KeyInUse KeyState = iota + 1
	KeyEnded
	// KeyNeverUsed is a key of a step that did not finish, as these records say. In another copy of the folder the step can
	// have finished, so a card that shows the key needs the stronger yes.
	KeyNeverUsed
)

// Home is a card that the records name as a place of a key.
type Home struct {
	// Serial is the serial number as a card file writes it.
	Serial string
	// Name is the name of the card, "" when it has none.
	Name string
}

// Key is one key of a folder.
type Key struct {
	Role  Role
	State KeyState
	// OpensMail is true for a key that can have opened mail whatever its role is, or of which that is not known: an RSA
	// main key from before ritueel, or a subkey that an older binding gave for encryption. When it ended, a card is judged
	// by it as by an ended encryption key, and by its own role besides.
	OpensMail bool
	// RecordTest is true when the completed record says that it is a test key, WantedTest when the wanted file says
	// so. Only both together make a test key.
	RecordTest, WantedTest bool
	// Public is the public key in one of the forms of [Place.Public]. PublicSHA256 is the lower-case hexadecimal
	// SHA-256 of it, for a record that holds no more. Either matches.
	Public       []byte
	PublicSHA256 string
	// Fingerprint is the OpenPGP fingerprint, nil for a key that has none. It only adds a refusal.
	Fingerprint []byte
	// Part is where the record puts the key on a card, 0 when it does not say. It is never [PartPasskeys]. A main key
	// is in [PartPIV]; only subkeys are in [PartOpenPGP].
	Part Part
	// Homes are the cards that hold this very key, as the record of its birth or loading names them.
	Homes []Home
	// HomesTold is [Yes] only when Homes holds every such card, and [No] when nobody knows them, as of a subkey that
	// was made elsewhere. A key in use must say one of the two, and [Yes] with no home refuses. [No] refuses a card
	// that has a place that was not seen or shows no public key. [NoCard] goes with no home and stops no card by
	// itself; a card that shows the key is judged as for every key.
	HomesTold Tri
	// Partner says whether there is a card with the other key of the same root, and PartnerName its name, "" when it
	// has none. That card is no home of this key. [Unknown] says nothing of a second card.
	Partner     Tri
	PartnerName string
	// EndedOn is the day of the end, the zero time when it is not known.
	EndedOn time.Time
}

// CardRecord is a card file of a folder.
type CardRecord struct {
	Serial string
	Name   string
	Kind   wanted.CardKind
	// OldMail says that the card is an old day-to-day card that still opens old mail (record 0008, rules 19 and 26).
	// It must be [Yes] or [No]. [No] means only that no ceremony wrote the card under an earlier main key. It does not say
	// that the card opens no old mail, so it frees no card from an ended encryption key.
	OldMail Tri
	// RecordTest and WantedTest are the marks of the folder, as on a [Key]. With both, [Yes] in OldMail is test data and
	// stops no card of which everything that is known is test data.
	RecordTest, WantedTest bool
}

// Folder is one folder of the list, or one that the caller knows besides.
type Folder struct {
	// Owner is the name of the owner.
	Owner string
	// Readable is false for a folder that is missing or damaged.
	Readable bool
	Keys     []Key
	Cards    []CardRecord
}

// Stop is a stopped plan or an open ceremony.
type Stop struct {
	// CardsTold is [Yes] only when Serials and Names hold every card that it names. A name that the list, the card
	// files and the homes do not know as the name of another card refuses this one.
	CardsTold Tri
	Serials   []string
	Names     []string
}

// Input is all that [Of] judges.
type Input struct {
	Card Card
	// ListRead is true when the list of owners and cards was read and Folders holds every folder of it.
	ListRead bool
	// CardName is the name of the card in the list, "" when it has none.
	CardName string
	// ListCards are all the cards of the list that have a name, so that a name in a stopped plan can be resolved.
	ListCards []Home
	Folders   []Folder
	// PlansRead is true when Stops holds every stopped plan and open ceremony.
	PlansRead bool
	Stops     []Stop
}
