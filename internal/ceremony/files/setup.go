package files

import (
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/strictjson"
	"ritueel.id/ritueel/internal/wanted"
)

// The set-up of a card: the one change of an apply that seals a new secret of a card in the bundle and
// sets it on the card. Its plan and its record sign nothing and write no trust set.

const (
	// ChangeSetCardSecret is the change of the set-up of a card. Its object is cards/<name>, and it is
	// the only change of its plan and of its record.
	ChangeSetCardSecret = "set-card-secret"
	// SecretOpenPGPAdminPIN is the secret that a set-up sets: the Admin PIN of the OpenPGP application.
	SecretOpenPGPAdminPIN = "openpgp-admin-pin"
	// CardObjectPrefix starts the object of the change of a set-up: cards/<name>.
	CardObjectPrefix = "cards/"
	// SealedCardsDir is the folder of the sealed secrets of cards in a bundle.
	SealedCardsDir = "sealed/cards"
	// MaxGeneration is the highest generation of a card secret: nine digits, as a card file holds.
	MaxGeneration = 999_999_999
)

const sealedSuffix = ".age"

// CardSetup is the member card_setup of the plan of a set-up.
type CardSetup struct {
	// Card is the name of the card file, without ".yaml".
	Card string `json:"card"`
	// Serial is the serial of the card, 1 to 10 digits.
	Serial string `json:"serial"`
	// Generation is the generation of the secrets that the set-up sets, from 1.
	Generation int64 `json:"generation"`
	// Secrets are the secrets that the set-up sets: [SecretOpenPGPAdminPIN] alone.
	Secrets []string `json:"secrets"`
	// Finishes is the sealed file of a stopped set-up that this one finishes, and nil when the set-up
	// seals a new file.
	Finishes *FileRef `json:"finishes,omitempty"`
	// Published is the label of the published key when it is the active main key, and empty otherwise.
	Published string `json:"published,omitempty"`
	// PublishedCard is the name of the card file of the root card that holds the published key; it stands with Published.
	PublishedCard string `json:"published_card,omitempty"`
}

// SealedCardPath is the path of the sealed file of the card name whose bytes have the digest:
// sealed/cards/<name>-<first 8 characters of the digest>.age. A digest of fewer than 8 characters
// gives "".
func SealedCardPath(name, digest string) string {
	if len(digest) < 8 {
		return ""
	}
	return SealedCardsDir + "/" + name + "-" + digest[:8] + sealedSuffix
}

// ParseSealedCardPath reads a path of the form of [SealedCardPath]: the name of the card and the eight
// characters of the digest. ok is false for any other path.
func ParseSealedCardPath(path string) (name, eight string, ok bool) {
	rest, ok := strings.CutPrefix(path, SealedCardsDir+"/")
	if !ok {
		return "", "", false
	}
	rest, ok = strings.CutSuffix(rest, sealedSuffix)
	i := strings.LastIndexByte(rest, '-')
	if !ok || i < 0 {
		return "", "", false
	}
	name, eight = rest[:i], rest[i+1:]
	if wanted.ValidName(name) != nil || len(eight) != 8 || strings.Trim(eight, "0123456789abcdef") != "" {
		return "", "", false
	}
	return name, eight, true
}

// SealedCardFits reports whether f is the sealed file of the card name: its path is the one that the
// name and the digest of f give.
func SealedCardFits(f FileRef, name string) bool {
	return IsDigest(f.SHA256) && wanted.ValidName(name) == nil && f.Path == SealedCardPath(name, f.SHA256)
}

// holdsSetup reports whether an entry of a list of changes is a set-up.
func holdsSetup(changes []any) bool { return holdsChange(changes, ChangeSetCardSecret) }

// setupObject reads the one change of a set-up and returns the name of its card. ok is false when the
// list is not exactly one set-up of a card with a good name.
func setupObject(changes []any) (name string, ok bool) {
	if len(changes) != 1 {
		return "", false
	}
	m, ok := changes[0].(map[string]any)
	if !ok || len(m) != 2 || m["change"] != ChangeSetCardSecret {
		return "", false
	}
	object, _ := m["object"].(string)
	name, ok = strings.CutPrefix(object, CardObjectPrefix)
	return name, ok && wanted.ValidName(name) == nil
}

// SetupCard is the name of the card of the record of a set-up, and ok is false for every other record.
// [ReadRecord] refuses a record that holds a set-up and is not exactly one.
func (r *Record) SetupCard() (name string, ok bool) {
	if !holdsSetup(r.Applied) {
		return "", false
	}
	return setupObject(r.Applied)
}

// CheckSetupAttempt refuses an attempt of a set-up that names a root: a set-up uses none.
func CheckSetupAttempt(a *Attempt) error {
	if a.Root != "" {
		return formatError("attempt", "root", "is absent in the attempt of a set-up of a card")
	}
	return nil
}

// refuseMembers refuses each of the members that the document has, whatever its value.
func (c checker) refuseMembers(data []byte, why string, names ...string) error {
	root, err := strictjson.Parse(data, strictjson.DefaultMaxBytes)
	if err != nil {
		return err
	}
	for _, m := range root.Members {
		if slices.Contains(names, m.Name) {
			return formatError(c.what, m.Name, "%s", why)
		}
	}
	return nil
}

// setupRecord checks a record that holds a set-up in applied.
func (c checker) setupRecord(data []byte, r *Record) error {
	if _, ok := setupObject(r.Applied); !ok {
		return formatError(c.what, "applied", "a set-up of a card is the one change of its record, and its object is cards/<name>")
	}
	return c.refuseMembers(data, "is absent in the record of a set-up of a card",
		"root", "root_reason", "trust_sequence", "births_sha256", "signatures_sha256", "signatures", "requests", "revocations")
}

// setupPlan checks the plan of a set-up.
func (c checker) setupPlan(data []byte, p *Plan) error {
	s := p.CardSetup
	if s == nil {
		return c.missing("card_setup")
	}
	if name, ok := setupObject(p.Applies); !ok || name != s.Card {
		return formatError(c.what, "applies", "a plan with card_setup applies the one change %s of the card it names, and no other", ChangeSetCardSecret)
	}
	if err := c.refuseMembers(data, "is absent in the plan of a set-up of a card",
		"trust_sequence", "base_sequence", "root", "root_reason", "signatures", "births", "touches", "requests", "adoption", "bindings", "encryption_key", "card_load", "card_adoption"); err != nil {
		return err
	}
	switch {
	case wanted.SerialKey(s.Serial) == "":
		return formatError(c.what, "card_setup.serial", "is not a serial of 1 to %d digits", wanted.MaxSerialDigits)
	case s.Generation < 1 || s.Generation > MaxGeneration:
		return formatError(c.what, "card_setup.generation", "is not a whole number from 1 to %d", MaxGeneration)
	case !slices.Equal(s.Secrets, []string{SecretOpenPGPAdminPIN}):
		return formatError(c.what, "card_setup.secrets", "is not the one secret %s", SecretOpenPGPAdminPIN)
	}
	if f := s.Finishes; f != nil {
		if err := c.digest("card_setup.finishes.sha256", f.SHA256, true); err != nil {
			return err
		}
		if !SealedCardFits(*f, s.Card) {
			return formatError(c.what, "card_setup.finishes.path", "is not the sealed file of the card with that digest")
		}
	}
	return nil
}
