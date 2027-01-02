package cardfacts

import (
	"ritueel.id/ritueel/internal/cardview"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/keystore/port"
)

// changes are the changes that a completed record can hold, with what each does to the keys. A record with another word
// makes its folder not readable.
var changes = map[string]string{
	files.ChangeAdopt:             "a main key was taken over",
	files.ChangeIdentity:          "no key",
	files.ChangeBindSubkey:        "a subkey, in the requests",
	files.ChangeRevokeSubkey:      "subkeys end",
	files.ChangeAddSubkey:         "subkeys from a copy, in the certificate",
	files.ChangeSetCardSecret:     "no key",
	files.ChangeMakeEncryptionKey: "an encryption subkey, in the certificate",
	files.ChangeLoadEncryptionKey: "a card gets the encryption key",
	files.ChangeMakeMainKey:       "main keys on cards",
	files.ChangeRevokeMainKey:     "a main key ends",
	files.ChangeAdoptCard:         "no key",
	files.ChangeAnswerCardSecrets: "no key",
	files.ChangeRenew:             "no key",
	files.ChangeMakeCompanyKey:    "root keys on cards",
	files.ChangeAddCompanyKey:     "a root key on a card",
	files.ChangeMakeCloudKey:      "a root key in the cloud",
	files.ChangeRevokeCompanyKey:  "a root key ends",
	files.ChangeRetireCompanyKey:  "a root key ends",
	files.ChangeSignIntermediate:  "an intermediate, in the requests",
	changeMakeRoot:                "root keys in key files",
}

// place is where a key of a key store lives.
type place int

const (
	onCard place = iota + 1
	inCloud
	inFile
)

// stores are the key stores that a root file, a request or a journal of births can name.
var stores = map[string]place{
	files.StorePIV:                   onCard,
	string(handoff.StoreOpenPGPCard): onCard,
	files.StoreAWSKMS:                inCloud,
	files.StoreSoftware:              inFile,
}

// requestTypes are the types of a request that a completed record can hold.
var requestTypes = map[string]bool{files.RequestTypeOpenPGPSubkey: true, files.RequestTypeX509Intermediate: true}

// The words that have no exported constant elsewhere: the change that makes a root in key files, and the purpose of the
// birth of a sign-in subkey.
const (
	changeMakeRoot      = "create"
	purposeSign         = files.PurposeCloudSigning
	purposeAuthenticate = "openpgp-authenticate"
)

// purposes are the purposes that a line of a journal of births can have, with the role of the key. The role 0 is a line
// of no new key.
var purposes = map[string]cardview.Role{
	port.PurposeX509Root:         cardview.RoleRoot,
	port.PurposeOpenPGPPrimary:   cardview.RoleMainKey,
	port.PurposeBackupRecovery:   cardview.RoleBackupRecovery,
	purposeSign:                  cardview.RoleSigning,
	purposeAuthenticate:          cardview.RoleAuthentication,
	files.PurposeRecoveryProven:  0,
	files.PurposeHalfBornDeleted: 0,
}

// What the members of a plan that name a card hold. A member whose name has the word card or serial, and that is not
// here, makes the cards of the plan not told.
type cardMember int

const (
	// holdsName is the name of a card of this folder, and holdsPairName such a name whose serial number stands beside it.
	holdsName cardMember = iota + 1
	holdsPairName
	holdsSerial
	// holdsNone is no card: the serial number of a certificate, a list of steps, or an object whose members are looked at.
	holdsNone
)

var cardMembers = map[string]cardMember{
	"card":                holdsPairName,
	"for_card":            holdsPairName,
	"published_card":      holdsName,
	"serial":              holdsSerial,
	"card_serial":         holdsSerial,
	"certificate_serial":  holdsNone,
	"cross_serial":        holdsNone,
	"card_steps":          holdsNone,
	"root_card":           holdsNone,
	"card_setup":          holdsNone,
	"card_load":           holdsNone,
	"card_adoption":       holdsNone,
	"card_secrets_answer": holdsNone,
	"card_revocation":     holdsNone,
}

// notOfCards are the members of a plan that are not looked into for cards. What they say of a card another member says
// too, and a member serial in them is that of a certificate.
var notOfCards = map[string]bool{"signatures": true, "arguments": true, "ritueel": true}
