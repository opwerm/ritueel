package files

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/strictjson"
	"ritueel.id/ritueel/internal/wanted"
)

// The encryption key of a person has two changes of an apply. The make makes the key, signs its binding,
// seals a backup of it in the bundle and writes a trust set. It uses no card. The load puts the key of a
// backup on one card. It uses no key of a root, signs nothing and writes no file.

const (
	// ChangeMakeEncryptionKey is the change that makes the encryption key. Its object is <root>/encryption,
	// and it is the only change of its plan and of its record.
	ChangeMakeEncryptionKey = "make-encryption-key"
	// ChangeLoadEncryptionKey is the change that loads the encryption key on a card. Its object is
	// cards/<name>, and it is the only change of its plan and of its record.
	ChangeLoadEncryptionKey = "load-encryption-key"
	// EncryptionObjectSuffix ends the object of the change of a make: <root>/encryption.
	EncryptionObjectSuffix = "/encryption"
	// SealedEncryptionDir is the folder of the backups of encryption keys in a bundle.
	SealedEncryptionDir = "sealed/encryption"
	// EncryptionAlgorithm and EncryptionKDF are the one algorithm of an encryption key and its key derivation.
	EncryptionAlgorithm = "ECDH Curve25519"
	// EncryptionKDF is the key derivation of that algorithm.
	EncryptionKDF = "SHA-256 AES-128"
	// MaxMakeSignatures is the most signatures that the plan of a make holds: the self-signatures that extend
	// the key, one for each user ID and one direct, and the binding.
	MaxMakeSignatures = 64
	// MaxMakeWrites is the most names that the member writes of the plan of a make holds.
	MaxMakeWrites = 8
)

// EncryptionKey is the member encryption_key of the plan of a make.
type EncryptionKey struct {
	// Label and Fingerprint are the label of the root and the fingerprint of the primary.
	Label       string `json:"label"`
	Fingerprint string `json:"fingerprint"`
	// CertificateSHA256 is the digest of the certificate that the subkey is added to.
	CertificateSHA256 string `json:"certificate_sha256"`
	// RootCard is the root card that signs, when the published key is the active main key.
	RootCard *RootSigner `json:"root_card,omitempty"`
	// Generation is the encryption_generation that the key is made for, from 1.
	Generation int64 `json:"generation"`
	// Algorithm is [EncryptionAlgorithm] and KDF is [EncryptionKDF].
	Algorithm string `json:"algorithm"`
	KDF       string `json:"kdf"`
	// Created and Ends are the times of the subkey.
	Created string `json:"created"`
	Ends    string `json:"ends"`
	// Extension is the extension of the primary that is signed first, read as it is and not looked into here, as
	// the member bindings of another plan is.
	Extension strictjson.Raw `json:"extension,omitempty"`
	// Writes are the names of the files that a run writes beside the ceremony folder.
	Writes []string `json:"writes"`
	// Finishes is the backup of a stopped make that this one finishes, and nil when the make makes a new key.
	Finishes *FileRef `json:"finishes,omitempty"`
}

// CardLoad is the member card_load of the plan of a load.
type CardLoad struct {
	// Card is the name of the card file, without ".yaml", and Serial the serial of the card.
	Card   string `json:"card"`
	Serial string `json:"serial"`
	// Generation is the generation of the set-up of the card.
	Generation int64 `json:"generation"`
	// Touch is the touch setting of the decryption key: on or cached.
	Touch string `json:"touch"`
	// Key is the key that is loaded.
	Key LoadKey `json:"key"`
	// Replaces are the older keys that the card may hold, the newest first, and nil when there is none. The load overwrites the one that the card holds.
	// They are the keys that the completed and the stopped loads of this card name.
	Replaces []LoadKey `json:"replaces,omitempty"`
	// Published is the label of the published key when it is the active main key, and empty otherwise.
	Published string `json:"published,omitempty"`
	// PublishedCard is the name of the card file of the root card that holds the published key; it stands with Published.
	PublishedCard string `json:"published_card,omitempty"`
}

// RootSigner is the member root_card of a plan that the published key signs: the root card that holds that key.
type RootSigner struct {
	// Card is the name of the card file, without ".yaml", and Serial the serial of the card.
	Card   string `json:"card"`
	Serial string `json:"serial"`
	// Row is the row of the slot map, and Slot the PIV slot of the key.
	Row  int64  `json:"row"`
	Slot string `json:"slot"`
}

// MaxReplacedKeys is the most keys that the plan of a load names to be replaced: as many as a history holds backups.
const MaxReplacedKeys = 64

// LoadKey names an encryption key and its backup.
type LoadKey struct {
	// Fingerprint is the fingerprint of the subkey.
	Fingerprint string `json:"fingerprint"`
	// Generation is the encryption_generation that the key was made for. It is not the generation of a set-up.
	Generation int64 `json:"generation"`
	// Sealed is the backup.
	Sealed FileRef `json:"sealed"`
}

// EncryptionKeyPath is the path of the backup of the subkey with the fingerprint whose bytes have the digest:
// sealed/encryption/<fingerprint>-<first 8 characters of the digest>.age. A fingerprint that is not 40
// lower-case hexadecimal characters, or a digest of fewer than 8 characters, gives "".
func EncryptionKeyPath(fingerprint, digest string) string {
	if !isHex(fingerprint, 40) || len(digest) < 8 {
		return ""
	}
	return SealedEncryptionDir + "/" + fingerprint + "-" + digest[:8] + sealedSuffix
}

// ParseEncryptionKeyPath reads a path of the form of [EncryptionKeyPath]: the fingerprint and the eight
// characters of the digest. ok is false for any other path.
func ParseEncryptionKeyPath(path string) (fingerprint, eight string, ok bool) {
	rest, ok := strings.CutPrefix(path, SealedEncryptionDir+"/")
	if !ok {
		return "", "", false
	}
	rest, ok = strings.CutSuffix(rest, sealedSuffix)
	if !ok {
		return "", "", false
	}
	fingerprint, eight, ok = strings.Cut(rest, "-")
	if !ok || !isHex(fingerprint, 40) || !isHex(eight, 8) {
		return "", "", false
	}
	return fingerprint, eight, true
}

// EncryptionKeyFits reports whether f is a backup: its path is the one that the fingerprint in it and the
// digest of f give.
func EncryptionKeyFits(f FileRef) bool {
	fingerprint, _, ok := ParseEncryptionKeyPath(f.Path)
	return ok && IsDigest(f.SHA256) && f.Path == EncryptionKeyPath(fingerprint, f.SHA256)
}

// holdsChange reports whether an entry of a list of changes has the word.
func holdsChange(changes []any, word string) bool {
	return slices.ContainsFunc(changes, func(e any) bool {
		m, ok := e.(map[string]any)
		return ok && m["change"] == word
	})
}

// oneChange reads a list that is exactly one change of the word, and returns its object.
func oneChange(changes []any, word string) (object string, ok bool) {
	if len(changes) != 1 {
		return "", false
	}
	m, ok := changes[0].(map[string]any)
	if !ok || len(m) != 2 || m["change"] != word {
		return "", false
	}
	object, ok = m["object"].(string)
	return object, ok
}

// makeObject reports whether the list is exactly one make, of a root with a good name.
func makeObject(changes []any) bool {
	object, ok := oneChange(changes, ChangeMakeEncryptionKey)
	root, found := strings.CutSuffix(object, EncryptionObjectSuffix)
	return ok && found && wanted.ValidName(root) == nil
}

// loadObject reads the one change of a load and returns the name of its card.
func loadObject(changes []any) (name string, ok bool) {
	object, ok := oneChange(changes, ChangeLoadEncryptionKey)
	name, found := strings.CutPrefix(object, CardObjectPrefix)
	return name, ok && found && wanted.ValidName(name) == nil
}

// MakesEncryptionKey reports whether the record is of a make. [ReadRecord] refuses a record that holds a make
// and is not exactly one.
func (r *Record) MakesEncryptionKey() bool { return r != nil && makeObject(r.Applied) }

// LoadCard is the name of the card of the record of a load, and ok is false for every other record.
// [ReadRecord] refuses a record that holds a load and is not exactly one.
func (r *Record) LoadCard() (name string, ok bool) {
	if r == nil {
		return "", false
	}
	return loadObject(r.Applied)
}

// CheckMakeAttempt refuses an attempt of a make that does not name the root of its plan.
func CheckMakeAttempt(a *Attempt, p *Plan) error {
	if p.Root == nil || a.Root == "" || a.Root != p.Root.Label {
		return formatError("attempt", "root", "is the label of the root of the plan of a make of an encryption key")
	}
	return nil
}

// CheckLoadAttempt refuses an attempt of a load that names a root: a load uses none.
func CheckLoadAttempt(a *Attempt) error {
	if a.Root != "" {
		return formatError("attempt", "root", "is absent in the attempt of a load of an encryption key")
	}
	return nil
}

const inMakeRecord = "is absent in the record of a ceremony that makes an encryption key"

// makeRecord checks a record that holds a make in applied.
func (c checker) makeRecord(data []byte, r *Record) error {
	if !makeObject(r.Applied) {
		return formatError(c.what, "applied", "the make of an encryption key is the one change of its record, and its object is <root>/encryption")
	}
	if err := c.refuseMembers(data, inMakeRecord, "root_reason", "requests", "revocations"); err != nil {
		return err
	}
	if r.Command == CommandApply && r.Outcome == OutcomeCompleted {
		switch {
		case r.Root == nil || r.Root.Label == "":
			return c.missing("root")
		case r.TrustSequence < 1:
			return c.missing("trust_sequence")
		}
	}
	return nil
}

// loadRecord checks a record that holds a load in applied.
func (c checker) loadRecord(data []byte, r *Record) error {
	if _, ok := loadObject(r.Applied); !ok {
		return formatError(c.what, "applied", "the load of an encryption key is the one change of its record, and its object is cards/<name>")
	}
	if len(r.Artifacts) != 0 {
		return formatError(c.what, "artifacts", "is an empty list in the record of a load of an encryption key")
	}
	return c.refuseMembers(data, "is absent in the record of a load of an encryption key",
		"root", "root_reason", "trust_sequence", "births_sha256", "signatures_sha256", "signatures", "requests", "revocations")
}

// makePlan checks the plan of a make.
func (c checker) makePlan(data []byte, p *Plan) error {
	k := p.EncryptionKey
	if k == nil {
		return c.missing("encryption_key")
	}
	if !makeObject(p.Applies) {
		return formatError(c.what, "applies", "a plan with encryption_key applies the one change %s of <root>/encryption, and no other", ChangeMakeEncryptionKey)
	}
	if err := c.refuseMembers(data, "is absent in the plan of a ceremony that makes an encryption key",
		"births", "touches", "requests", "adoption", "bindings", "card_setup", "card_load", "card_adoption"); err != nil {
		return err
	}
	switch {
	case p.Root == nil || p.Root.Label == "":
		return c.missing("root")
	case p.TrustSequence == nil:
		return c.missing("trust_sequence")
	case p.BaseSequence < 1:
		return c.missing("base_sequence")
	case *p.TrustSequence <= p.BaseSequence:
		return formatError(c.what, "trust_sequence", "is higher than base_sequence")
	case k.Label != p.Root.Label:
		return formatError(c.what, "encryption_key.label", "is the label of the root of the plan")
	case !isHex(k.Fingerprint, 40) || k.Fingerprint != p.Root.OpenPGP:
		return formatError(c.what, "encryption_key.fingerprint", "is the OpenPGP fingerprint of the root of the plan")
	case k.Generation < 1 || k.Generation > MaxGeneration:
		return formatError(c.what, "encryption_key.generation", "is not a whole number from 1 to %d", MaxGeneration)
	case k.Algorithm != EncryptionAlgorithm:
		return formatError(c.what, "encryption_key.algorithm", "is not %s", EncryptionAlgorithm)
	case k.KDF != EncryptionKDF:
		return formatError(c.what, "encryption_key.kdf", "is not %s", EncryptionKDF)
	}
	for _, err := range []error{
		c.digest("encryption_key.certificate_sha256", k.CertificateSHA256, true),
		c.time("encryption_key.created", k.Created, true),
		c.time("encryption_key.ends", k.Ends, true),
		c.makeWrites(k.Writes),
		c.makeSignatures(p.Signatures, len(k.Extension) != 0),
	} {
		if err != nil {
			return err
		}
	}
	created, _ := time.Parse(time.RFC3339, k.Created)
	ends, _ := time.Parse(time.RFC3339, k.Ends)
	if !ends.After(created) {
		return formatError(c.what, "encryption_key.ends", "is after encryption_key.created")
	}
	if f := k.Finishes; f != nil && !EncryptionKeyFits(*f) {
		return formatError(c.what, "encryption_key.finishes", "is not a backup of an encryption key with its digest")
	}
	return nil
}

// makeWrites checks the names that the plan of a make says a run writes.
func (c checker) makeWrites(writes []string) error {
	if len(writes) < 1 || len(writes) > MaxMakeWrites {
		return formatError(c.what, "encryption_key.writes", "holds 1 to %d names", MaxMakeWrites)
	}
	for i, w := range writes {
		if w == "" || slices.Contains(writes[:i], w) {
			return formatError(c.what, "encryption_key.writes", "holds an empty name, or a name twice")
		}
	}
	return nil
}

// makeSignatures checks the signatures of the plan of a make: the self-signatures of an extension, when there
// is one, and then the one binding, which covers a key that the run makes.
func (c checker) makeSignatures(sigs []any, extended bool) error {
	if len(sigs) < 1 || len(sigs) > MaxMakeSignatures {
		return formatError(c.what, "signatures", "holds 1 to %d entries", MaxMakeSignatures)
	}
	if extended == (len(sigs) == 1) {
		return formatError(c.what, "signatures", "holds the self-signatures of an extension exactly when encryption_key has one")
	}
	for i, e := range sigs {
		m, _ := e.(map[string]any)
		at := fmt.Sprintf("signatures[%d]", i)
		if i < len(sigs)-1 {
			if m["kind"] != KindPrimarySelfSignature {
				return formatError(c.what, at, "is a %s", KindPrimarySelfSignature)
			}
			continue
		}
		if _, tbs := m["tbs_sha256"]; m["kind"] != KindSubkeyBinding || m["derived"] != true || tbs {
			return formatError(c.what, at, "is the %s, with derived true and no tbs_sha256", KindSubkeyBinding)
		}
	}
	return nil
}

// loadPlan checks the plan of a load.
func (c checker) loadPlan(data []byte, p *Plan) error {
	l := p.CardLoad
	if l == nil {
		return c.missing("card_load")
	}
	if name, ok := loadObject(p.Applies); !ok || name != l.Card {
		return formatError(c.what, "applies", "a plan with card_load applies the one change %s of the card it names, and no other", ChangeLoadEncryptionKey)
	}
	if err := c.refuseMembers(data, "is absent in the plan of a load of an encryption key",
		"trust_sequence", "base_sequence", "root", "root_reason", "signatures", "births", "touches", "requests", "adoption", "bindings", "card_setup", "encryption_key", "card_adoption"); err != nil {
		return err
	}
	switch {
	case wanted.SerialKey(l.Serial) == "":
		return formatError(c.what, "card_load.serial", "is not a serial of 1 to %d digits", wanted.MaxSerialDigits)
	case l.Generation < 1 || l.Generation > MaxGeneration:
		return formatError(c.what, "card_load.generation", "is not a whole number from 1 to %d", MaxGeneration)
	case l.Touch != wanted.TouchOn && l.Touch != wanted.TouchCached:
		return formatError(c.what, "card_load.touch", "is not %s or %s", wanted.TouchOn, wanted.TouchCached)
	}
	if err := c.loadKey("card_load.key", l.Key); err != nil {
		return err
	}
	return c.replacedKeys(l)
}

// replacedKeys checks the list of the keys that a load may replace: the newest first, so no generation is above the one before it and none above that of the
// key that is loaded; each key once; and not the key that is loaded. An empty list is left out, not written.
func (c checker) replacedKeys(l *CardLoad) error {
	const at = "card_load.replaces"
	if l.Replaces == nil {
		return nil
	}
	if len(l.Replaces) < 1 || len(l.Replaces) > MaxReplacedKeys {
		return formatError(c.what, at, "holds 1 to %d keys, or is absent", MaxReplacedKeys)
	}
	seen, newest := map[string]bool{l.Key.Fingerprint: true}, l.Key.Generation
	for i, k := range l.Replaces {
		entry := fmt.Sprintf("%s[%d]", at, i)
		if err := c.loadKey(entry, k); err != nil {
			return err
		}
		switch {
		case seen[k.Fingerprint]:
			return formatError(c.what, entry, "is another key than the one that is loaded and than those before it")
		case k.Generation > newest:
			return formatError(c.what, entry, "has a higher generation than the key before it: the newest key stands first")
		}
		seen[k.Fingerprint], newest = true, k.Generation
	}
	return nil
}

// loadKey checks one key of the plan of a load.
func (c checker) loadKey(at string, k LoadKey) error {
	switch {
	case !isHex(k.Fingerprint, 40):
		return formatError(c.what, at+".fingerprint", "is not a fingerprint of 40 lower-case hexadecimal digits")
	case k.Generation < 1 || k.Generation > MaxGeneration:
		return formatError(c.what, at+".generation", "is not a whole number from 1 to %d", MaxGeneration)
	case !EncryptionKeyFits(k.Sealed) || k.Sealed.Path != EncryptionKeyPath(k.Fingerprint, k.Sealed.SHA256):
		return formatError(c.what, at+".sealed", "is not the backup of that fingerprint with that digest")
	}
	return nil
}
