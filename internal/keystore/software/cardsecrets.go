package software

import (
	"crypto/subtle"
	"fmt"
	"io"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/wanted"
)

// The words of the sealed content of a card's secrets.
const (
	// CardSecretsVersion is the version of the content that holds the secrets of the OpenPGP
	// application: a day-to-day or rehearsal card.
	CardSecretsVersion = 1
	// CardSecretsVersionPIV is the version of the content that holds the secrets of the PIV
	// application: a root card.
	CardSecretsVersionPIV = 2
	// ApplicationOpenPGP is the OpenPGP application of a card.
	ApplicationOpenPGP = "openpgp"
	// ApplicationPIV is the PIV application of a card.
	ApplicationPIV = "piv"
	// SecretAdminPIN is the name of an Admin PIN.
	SecretAdminPIN = "admin-pin"
	// SecretPUK is the name of a PUK.
	SecretPUK = "puk"
	// SecretManagementKey is the name of a PIV management key. Its value is the key in hex digits.
	SecretManagementKey = "management-key"
	// cardSecretsType is the member type of the content.
	cardSecretsType = "card-secrets"
)

// The limits of a sealed file.
const (
	// MaxCardSecretsFileSize is the most bytes of a sealed file. A longer one is refused before
	// anything of it is read.
	MaxCardSecretsFileSize = 16 << 10
	// maxCardSecretsContent is the most bytes of the content inside it.
	maxCardSecretsContent = 4 << 10
)

// CardSecret is one secret of a card. Its value is held by a function, which the formatter prints
// as an address: no verb shows the value, also not where the secret sits in an unexported field of
// another type.
type CardSecret struct {
	Application string
	Name        string
	value       func() []byte
}

// NewCardSecret makes a secret. It takes over value: [CardSecret.Wipe] clears that slice.
func NewCardSecret(application, name string, value []byte) CardSecret {
	return CardSecret{Application: application, Name: name, value: held(value)}
}

// Value is the slice of the secret, not a copy of it. It is nil for the zero value.
func (s CardSecret) Value() []byte {
	if s.value == nil {
		return nil
	}
	return s.value()
}

// Wipe clears the bytes of the value.
func (s CardSecret) Wipe() { clear(s.Value()) }

// Format prints fixed words for every verb of the formatter.
func (CardSecret) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "software.CardSecret") }

// CardSecrets is the content of the sealed file of one card. The caller wipes it.
type CardSecrets struct {
	// Card is the name of the card file, and Serial the serial of the card.
	Card   string
	Serial string
	// Generation is the number of the set-up that the file was written for, from 1. For a
	// day-to-day card it is the admin_pin_generation.
	Generation int
	// Ceremony is the name of the ceremony that wrote the file.
	Ceremony string
	// Secrets are all the secrets of one application, in the order of [cardContents].
	Secrets []CardSecret
}

// Secret is the value of the secret of an application and a name, and false when there is none.
// The slice is the one of the content, not a copy.
func (c CardSecrets) Secret(application, name string) ([]byte, bool) {
	for _, s := range c.Secrets {
		if s.Application == application && s.Name == name {
			return s.Value(), true
		}
	}
	return nil, false
}

// Wipe clears the values of all secrets. It does nothing on a nil pointer.
func (c *CardSecrets) Wipe() {
	if c == nil {
		return
	}
	for _, s := range c.Secrets {
		s.Wipe()
	}
}

// Format prints fixed words for every verb of the formatter.
func (CardSecrets) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "software.CardSecrets") }

// secretForm is the name of a secret and the form of its value.
type secretForm struct {
	name string
	form func([]byte) bool
}

// cardContent is what the content of one application holds: its version and its secrets, each once,
// in this order.
type cardContent struct {
	version int
	secrets []secretForm
}

// cardContents are the contents that are known, by application.
var cardContents = map[string]cardContent{
	ApplicationOpenPGP: {CardSecretsVersion, []secretForm{{SecretAdminPIN, isAdminPIN}}},
	ApplicationPIV:     {CardSecretsVersionPIV, []secretForm{{SecretPUK, isPUK}, {SecretManagementKey, isManagementKey}}},
}

// application is the application of the first secret, and "" when there is none.
func (c *CardSecrets) application() string {
	if len(c.Secrets) == 0 {
		return ""
	}
	return c.Secrets[0].Application
}

// check holds the content to the rules of the content of an application. The errors hold fixed
// words only.
func (c *CardSecrets) check(application string) error {
	content, known := cardContents[application]
	switch {
	case wanted.ValidName(c.Card) != nil:
		return refuse(ErrSealedFile, "the card is not the name of a card file")
	case wanted.SerialKey(c.Serial) == "":
		return refuse(ErrSealedFile, "the serial is not a serial of a card")
	case c.Generation < 1:
		return refuse(ErrSealedFile, "the generation is not a whole number from 1")
	case fsx.CheckName(c.Ceremony) != nil:
		return refuse(ErrSealedFile, "the ceremony is not a name of a ceremony folder")
	case len(c.Secrets) == 0:
		return refuse(ErrSealedFile, "there is no secret")
	case !known:
		return refuse(ErrSealedFile, "the application of a secret is not known")
	case len(c.Secrets) != len(content.secrets):
		return refuse(ErrSealedFile, "the secrets are not all those of the application, each once")
	}
	for i, s := range c.Secrets {
		want := content.secrets[i]
		switch {
		case s.Application != application:
			return refuse(ErrSealedFile, "a secret is of another application")
		case s.Name != want.name:
			return refuse(ErrSealedFile, "a secret has a name that is not known, or does not stand in its place")
		case !want.form(s.Value()):
			return refuse(ErrSealedFile, "the value of a secret is empty or not of its form")
		}
	}
	return nil
}

// The JSON form of the content. A string cannot be cleared: the values that pass through these
// types, and through the buffers of the JSON packages, are copies that stay in memory.
type cardSecretsJSON struct {
	Version    int              `json:"version"`
	Type       string           `json:"type"`
	Card       string           `json:"card"`
	Serial     string           `json:"serial"`
	Generation int              `json:"generation"`
	Ceremony   string           `json:"ceremony"`
	Secrets    []cardSecretJSON `json:"secrets"`
}

type cardSecretJSON struct {
	Application string `json:"application"`
	Name        string `json:"name"`
	Value       string `json:"value"`
}

// encode checks the content and writes its canonical JSON, in the version of the application of its
// secrets. The caller clears the result.
func (c *CardSecrets) encode() ([]byte, error) {
	application := c.application()
	if err := c.check(application); err != nil {
		return nil, err
	}
	j := cardSecretsJSON{Version: cardContents[application].version, Type: cardSecretsType, Card: c.Card, Serial: c.Serial,
		Generation: c.Generation, Ceremony: c.Ceremony}
	for _, s := range c.Secrets {
		j.Secrets = append(j.Secrets, cardSecretJSON{Application: s.Application, Name: s.Name, Value: string(s.Value())})
	}
	data, err := canonjson.Marshal(&j)
	if err != nil {
		// The text of the JSON package is not repeated: it can name a text of the content.
		return nil, refuse(ErrSealedFile, "the content cannot be written")
	}
	return data, nil
}

// parseCardSecrets reads the content of an application strictly: canonical JSON of its version with
// every member, no other member, and the secrets of [CardSecrets.check]. A content of another
// application is refused.
func parseCardSecrets(application string, data []byte) (*CardSecrets, error) {
	var j cardSecretsJSON
	version := int64(cardContents[application].version)
	if err := parseSealed(ErrSealedFile, data, version, maxCardSecretsContent, &j); err != nil {
		return nil, err
	}
	if j.Type != cardSecretsType {
		return nil, refuse(ErrSealedFile, "the content is not of the type card-secrets")
	}
	c := &CardSecrets{Card: j.Card, Serial: j.Serial, Generation: j.Generation, Ceremony: j.Ceremony}
	for _, s := range j.Secrets {
		c.Secrets = append(c.Secrets, NewCardSecret(s.Application, s.Name, []byte(s.Value)))
	}
	if err := c.check(application); err != nil {
		c.Wipe()
		return nil, err
	}
	return c, nil
}

// CheckCardSecretsFile looks at the size and the header of a sealed file, as for a key file,
// before a passphrase is asked. No scrypt runs.
func CheckCardSecretsFile(file []byte) error {
	return checkSealedFile(ErrSealedFile, file, MaxCardSecretsFileSize)
}

// SealCardSecrets returns the bytes of the sealed file of c: an age file, binary, with one scrypt
// stanza, as a key file has. The passphrase is held to [CheckPassphrase]. It writes no file. The
// caller writes the bytes, reads them back and opens them before it changes a card.
func SealCardSecrets(pass []byte, c *CardSecrets) ([]byte, error) {
	if c == nil {
		return nil, refuse(ErrParams, "there is no content to seal")
	}
	if err := CheckPassphrase(pass); err != nil {
		return nil, err
	}
	data, err := c.encode()
	if err != nil {
		return nil, err
	}
	defer clear(data)
	file, err := sealScrypt(pass, data)
	if err != nil {
		return nil, asSealed(ErrSealedFile, err)
	}
	return file, nil
}

// OpenCardSecrets opens a sealed file of the secrets of the OpenPGP application and returns its
// content, which the caller wipes. check says whether the content is the one that the caller
// expects, for example [SecretsOfCard]; it may not be nil. When check refuses, the content is wiped
// and its error is returned. A passphrase that does not open the file is an [ErrWrongPassphrase];
// everything else that is wrong with the file is an [ErrSealedFile], also a content of another
// application. Opening spends no try of a card.
func OpenCardSecrets(pass, file []byte, check func(*CardSecrets) error) (*CardSecrets, error) {
	return openCardSecrets(ApplicationOpenPGP, pass, file, check)
}

// OpenPIVCardSecrets is [OpenCardSecrets] for the secrets of the PIV application of a root card.
func OpenPIVCardSecrets(pass, file []byte, check func(*CardSecrets) error) (*CardSecrets, error) {
	return openCardSecrets(ApplicationPIV, pass, file, check)
}

// openCardSecrets opens a sealed file that must hold the content of the application.
func openCardSecrets(application string, pass, file []byte, check func(*CardSecrets) error) (*CardSecrets, error) {
	if check == nil {
		return nil, refuse(ErrParams, "there is no check of the content")
	}
	if err := CheckCardSecretsFile(file); err != nil {
		return nil, err
	}
	data, err := openSealed(ErrSealedFile, pass, file, maxCardSecretsContent)
	if err != nil {
		return nil, err
	}
	defer clear(data[:cap(data)])
	// The reader of the content refuses one that is longer than maxCardSecretsContent.
	c, err := parseCardSecrets(application, data)
	if err != nil {
		return nil, err
	}
	if err := check(c); err != nil {
		c.Wipe()
		return nil, err
	}
	return c, nil
}

// SameCardSecrets reports whether a and b are equal in every member, the values and the order of
// the secrets among them. It is the check of a file that was read back, before a card is changed.
// The values are compared in constant time. A nil content is equal to nothing.
func SameCardSecrets(a, b *CardSecrets) bool {
	if a == nil || b == nil || a.Card != b.Card || a.Serial != b.Serial || a.Generation != b.Generation ||
		a.Ceremony != b.Ceremony || len(a.Secrets) != len(b.Secrets) {
		return false
	}
	same := true
	for i, s := range a.Secrets {
		t := b.Secrets[i]
		values := subtle.ConstantTimeCompare(s.Value(), t.Value()) == 1
		same = same && values && s.Application == t.Application && s.Name == t.Name
	}
	return same
}

// SecretsOfCard is the check of [OpenCardSecrets] and [OpenPIVCardSecrets] for the card file of a
// name, a serial and a generation of its set-up: the content names that card, a serial of the same
// number and that generation. The files of earlier set-ups stay in the bundle, and their secrets
// would cost a try.
func SecretsOfCard(card, serial string, generation int) func(*CardSecrets) error {
	return func(c *CardSecrets) error {
		if c.Card != card {
			return refuse(ErrSealedFile, "the file holds the secrets of another card file")
		}
		if key := wanted.SerialKey(serial); key == "" || wanted.SerialKey(c.Serial) != key {
			return refuse(ErrSealedFile, "the file holds the secrets of another serial")
		}
		if generation < 1 || c.Generation != generation {
			return refuse(ErrSealedFile, "the file is of another set-up of the card")
		}
		return nil
	}
}
