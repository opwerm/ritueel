package software

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/strictjson"
	"ritueel.id/ritueel/internal/wanted"
)

// The words of the sealed content of a card's secrets.
const (
	// CardSecretsVersion is the one version of the content.
	CardSecretsVersion = 1
	// ApplicationOpenPGP is the OpenPGP application of a card.
	ApplicationOpenPGP = "openpgp"
	// SecretAdminPIN is the name of an Admin PIN.
	SecretAdminPIN = "admin-pin"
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
	return CardSecret{Application: application, Name: name, value: func() []byte { return value }}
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
	// Generation is the admin_pin_generation that the file was written for, from 1.
	Generation int
	// Ceremony is the name of the ceremony that wrote the file.
	Ceremony string
	// Secrets are the secrets of the card, no two of one application and name.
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

// secretForms are the secrets that version 1 knows, each with the form of its value.
var secretForms = map[[2]string]func([]byte) bool{
	{ApplicationOpenPGP, SecretAdminPIN}: isAdminPIN,
}

// check holds the content to the rules of the version. The errors hold fixed words only.
func (c *CardSecrets) check() error {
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
	}
	seen := map[[2]string]bool{}
	for _, s := range c.Secrets {
		id := [2]string{s.Application, s.Name}
		form, ok := secretForms[id]
		switch {
		case !ok:
			return refuse(ErrSealedFile, "a secret has an application and a name that are not known")
		case seen[id]:
			return refuse(ErrSealedFile, "a secret stands twice")
		case !form(s.Value()):
			return refuse(ErrSealedFile, "the value of a secret is empty or not of its form")
		}
		seen[id] = true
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

// encode checks the content and writes its canonical JSON. The caller clears the result.
func (c *CardSecrets) encode() ([]byte, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	j := cardSecretsJSON{Version: CardSecretsVersion, Type: cardSecretsType, Card: c.Card, Serial: c.Serial,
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

// parseCardSecrets reads the content strictly: canonical JSON of version 1 with every member, no
// other member, and the values of the forms of [CardSecrets.check].
func parseCardSecrets(data []byte) (*CardSecrets, error) {
	// No text of the JSON packages is repeated: it can quote the content.
	n, ok, err := strictjson.PeekInt(data, "version", maxCardSecretsContent)
	switch {
	case err != nil:
		return nil, refuse(ErrSealedFile, "the content is not the JSON of the page")
	case !ok:
		return nil, refuse(ErrSealedFile, "the content has no version")
	case n != CardSecretsVersion:
		return nil, refuse(ErrSealedFile, "the content is of another version")
	}
	var j cardSecretsJSON
	if err := strictjson.Unmarshal(data, &j, strictjson.Options{MaxBytes: maxCardSecretsContent}); err != nil {
		return nil, refuse(ErrSealedFile, "the content has an unknown or a repeated member, or a wrong type")
	}
	canonical, err := canonjson.Canonicalize(data)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, data) {
		return nil, refuse(ErrSealedFile, "the content is not canonical JSON")
	}
	if j.Type != cardSecretsType {
		return nil, refuse(ErrSealedFile, "the content is not of the type card-secrets")
	}
	c := &CardSecrets{Card: j.Card, Serial: j.Serial, Generation: j.Generation, Ceremony: j.Ceremony}
	for _, s := range j.Secrets {
		c.Secrets = append(c.Secrets, NewCardSecret(s.Application, s.Name, []byte(s.Value)))
	}
	if err := c.check(); err != nil {
		c.Wipe()
		return nil, err
	}
	return c, nil
}

// sealedPassphrase is the error of a sealed file that did not open: it is an
// [ErrWrongPassphrase] with words of its own, which do not speak of a key file.
type sealedPassphrase struct{}

func (sealedPassphrase) Error() string {
	return "software: the sealed file did not open with this passphrase"
}

func (sealedPassphrase) Is(target error) bool { return target == ErrWrongPassphrase }

// asSealed gives a refusal of the age reader of key files the words of a sealed file.
func asSealed(err error) error {
	switch {
	case errors.Is(err, ErrWrongPassphrase):
		return sealedPassphrase{}
	case errors.Is(err, ErrKeyFile):
		return refuse(ErrSealedFile, "the file is damaged, or its header is not exactly one scrypt stanza of the page")
	}
	return err
}

// CheckCardSecretsFile looks at the size and the header of a sealed file, as for a key file,
// before a passphrase is asked. No scrypt runs.
func CheckCardSecretsFile(file []byte) error {
	if len(file) > MaxCardSecretsFileSize {
		return refuse(ErrSealedFile, "the file is longer than %d bytes", MaxCardSecretsFileSize)
	}
	if err := inspectHeader(file); err != nil {
		return asSealed(err)
	}
	return nil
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
		return nil, asSealed(err)
	}
	return file, nil
}

// OpenCardSecrets opens a sealed file and returns its content, which the caller wipes. check says
// whether the content is the one that the caller expects, for example [SecretsOfCard]; it may not
// be nil. When check refuses, the content is wiped and its error is returned. A passphrase that
// does not open the file is an [ErrWrongPassphrase]; everything else that is wrong with the file
// is an [ErrSealedFile]. Opening spends no try of a card.
func OpenCardSecrets(pass, file []byte, check func(*CardSecrets) error) (*CardSecrets, error) {
	if check == nil {
		return nil, refuse(ErrParams, "there is no check of the content")
	}
	if err := CheckCardSecretsFile(file); err != nil {
		return nil, err
	}
	if err := CheckPassphrase(pass); err != nil {
		return nil, err
	}
	r, err := openScrypt(pass, file)
	if err != nil {
		return nil, asSealed(err)
	}
	buf := make([]byte, maxCardSecretsContent+1)
	defer clear(buf)
	n, err := readPayload(r, buf)
	if err != nil {
		return nil, asSealed(err)
	}
	// The reader of the content refuses one that is longer than maxCardSecretsContent.
	c, err := parseCardSecrets(buf[:n])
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

// SecretsOfCard is the check of [OpenCardSecrets] for the card file of a name, a serial and a
// generation of its Admin PIN: the content names that card, a serial of the same number and that
// generation. The files of earlier set-ups stay in the bundle, and their PIN would cost a try.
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
