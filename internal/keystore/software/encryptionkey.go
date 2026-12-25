package software

import (
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"time"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
)

// The backup file of the encryption subkey of a person: an age file as the sealed file of a card's secrets, with the
// private half in two forms. One is the scalar, which a card takes. The other is the block that GnuPG imports.

// The words of the content of a backup file.
const (
	// EncryptionKeyVersion is the one version of the content.
	EncryptionKeyVersion = 1
	// encryptionKeyType is the member type of the content.
	encryptionKeyType = "openpgp-encryption-key"
	// encryptionKeyAlgorithm and encryptionKeyKDF are the one algorithm and the one KDF of version 1.
	encryptionKeyAlgorithm = "cv25519"
	encryptionKeyKDF       = "sha256-aes128"
	// EncryptionKeyDir is the folder of the backup files in a bundle.
	EncryptionKeyDir = "sealed/encryption"
)

// The limits of a backup file.
const (
	// MaxEncryptionKeyFileSize is the most bytes of a backup file. A longer one is refused before anything of it is
	// read.
	MaxEncryptionKeyFileSize = 16 << 10
	// maxEncryptionKeyContent is the most bytes of the content inside it. The block of an RSA-4096 primary with the
	// longest user ID is under half of it, and the header and tags of age fit in the rest of the file.
	maxEncryptionKeyContent = 12 << 10
)

// encryptionKeyFrame is more than the bytes of the content beside the block: the other members and their values.
const encryptionKeyFrame = 512

// EncryptionKeyBlockFits reports whether a secret block of n bytes fits in the content of a backup file: the block,
// one byte more for each of its line ends, which the content writes as two, and the other members.
func EncryptionKeyBlockFits(n int) bool {
	return n >= 0 && n <= maxEncryptionKeyContent && n+n/64+8+encryptionKeyFrame <= maxEncryptionKeyContent
}

// KeySecret is one secret of a backup file. Its value is held by a function, as for a [CardSecret], so that no verb of
// the formatter shows it.
type KeySecret struct{ value func() []byte }

// NewKeySecret makes a secret. It takes over value: [KeySecret.Wipe] clears that slice.
func NewKeySecret(value []byte) KeySecret { return KeySecret{value: held(value)} }

// Value is the slice of the secret, not a copy of it. It is nil for the zero value.
func (s KeySecret) Value() []byte {
	if s.value == nil {
		return nil
	}
	return s.value()
}

// Wipe clears the bytes of the value.
func (s KeySecret) Wipe() { clear(s.Value()) }

// Format prints fixed words for every verb of the formatter.
func (KeySecret) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "software.KeySecret") }

// EncryptionKey is the content of a backup file. The caller wipes it.
type EncryptionKey struct {
	// Primary is the fingerprint of the primary and Fingerprint the one of the subkey, each 40 lower-case
	// hexadecimal digits.
	Primary     string
	Fingerprint string
	// Created is the creation time of the subkey, in whole seconds.
	Created time.Time
	// Generation is the encryption_generation that the key was made for, from 1.
	Generation int
	// Ceremony is the name of the ceremony that wrote the file.
	Ceremony string
	// SecretKey is the scalar: 32 bytes, clamped, in the form of RFC 7748.
	SecretKey KeySecret
	// OpenPGP is the block of [openpgp.EncryptionSecretBlock], which holds the same scalar.
	OpenPGP KeySecret
}

// Wipe clears both secrets. It does nothing on a nil pointer.
func (k *EncryptionKey) Wipe() {
	if k == nil {
		return
	}
	k.SecretKey.Wipe()
	k.OpenPGP.Wipe()
}

// Format prints fixed words for every verb of the formatter.
func (EncryptionKey) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "software.EncryptionKey") }

// check holds the content to the rules of the version: the scalar with the creation time gives the fingerprint, and the
// block holds the same scalar, subkey and primary. The errors hold fixed words only. The reading of the key keeps a copy
// of the scalar inside crypto/ecdh, which cannot be cleared.
func (k *EncryptionKey) check() error {
	switch {
	case k.Generation < 1:
		return refuse(ErrBackupFile, "the generation is not a whole number from 1")
	case fsx.CheckName(k.Ceremony) != nil:
		return refuse(ErrBackupFile, "the ceremony is not a name of a ceremony folder")
	}
	sub, err := openpgp.NewEncryptionSubkey(k.SecretKey.Value(), k.Created)
	if err != nil {
		return refuse(ErrBackupFile, "the secret key or the creation time is not one of an encryption subkey")
	}
	if sub.Fingerprint() != k.Fingerprint {
		return refuse(ErrBackupFile, "the fingerprint is not the one of the secret key and the creation time")
	}
	scalar, inBlock, primary, err := openpgp.ParseEncryptionSecretBlock(k.OpenPGP.Value())
	defer clear(scalar)
	switch {
	case err != nil:
		return refuse(ErrBackupFile, "the block for GnuPG is not the secret block of an encryption subkey")
	case subtle.ConstantTimeCompare(scalar, k.SecretKey.Value()) != 1:
		return refuse(ErrBackupFile, "the block for GnuPG holds another secret key")
	case inBlock.Fingerprint() != k.Fingerprint:
		return refuse(ErrBackupFile, "the block for GnuPG holds the subkey with another creation time")
	case primary != k.Primary:
		return refuse(ErrBackupFile, "the block for GnuPG is of another primary")
	}
	return nil
}

// The JSON form of the content. The scalar arrives as a slice, which is cleared. The block is a string, which cannot be.
// Both also pass through strings and buffers of the JSON packages: those copies stay in memory.
type encryptionKeyJSON struct {
	Version     int    `json:"version"`
	Type        string `json:"type"`
	Primary     string `json:"primary"`
	Fingerprint string `json:"fingerprint"`
	Algorithm   string `json:"algorithm"`
	KDF         string `json:"kdf"`
	Created     string `json:"created"`
	Generation  int    `json:"generation"`
	Ceremony    string `json:"ceremony"`
	SecretKey   []byte `json:"secret_key"`
	OpenPGP     string `json:"openpgp"`
}

// encode writes the canonical JSON of the content, holds it to the size limit and checks it. The caller clears the
// result.
func (k *EncryptionKey) encode() ([]byte, error) {
	j := encryptionKeyJSON{Version: EncryptionKeyVersion, Type: encryptionKeyType, Primary: k.Primary,
		Fingerprint: k.Fingerprint, Algorithm: encryptionKeyAlgorithm, KDF: encryptionKeyKDF,
		Created: k.Created.UTC().Format(time.RFC3339), Generation: k.Generation, Ceremony: k.Ceremony,
		SecretKey: k.SecretKey.Value(), OpenPGP: string(k.OpenPGP.Value())}
	data, err := canonjson.Marshal(&j)
	if err != nil {
		// The text of the JSON package is not repeated: it can name a text of the content.
		return nil, refuse(ErrBackupFile, "the content cannot be written")
	}
	if len(data) > maxEncryptionKeyContent {
		clear(data)
		return nil, refuse(ErrBackupFile, "the content is longer than %d bytes: the user ID or a signature of the key is too large",
			maxEncryptionKeyContent)
	}
	if err := k.check(); err != nil {
		clear(data)
		return nil, err
	}
	return data, nil
}

// parseEncryptionKey reads the content strictly: canonical JSON of version 1 with every member, no other member, and the
// values that [EncryptionKey.check] takes.
func parseEncryptionKey(data []byte) (*EncryptionKey, error) {
	var j encryptionKeyJSON
	// Once the reader has handed the scalar over, every refusal clears it. Copies inside the reader stay.
	if err := parseSealed(ErrBackupFile, data, EncryptionKeyVersion, maxEncryptionKeyContent, &j); err != nil {
		clear(j.SecretKey)
		return nil, err
	}
	k := &EncryptionKey{Primary: j.Primary, Fingerprint: j.Fingerprint, Generation: j.Generation, Ceremony: j.Ceremony,
		SecretKey: NewKeySecret(j.SecretKey), OpenPGP: NewKeySecret([]byte(j.OpenPGP))}
	refused := func(err error) (*EncryptionKey, error) {
		k.Wipe()
		return nil, err
	}
	switch {
	case j.Type != encryptionKeyType:
		return refused(refuse(ErrBackupFile, "the content is not of the type openpgp-encryption-key"))
	case j.Algorithm != encryptionKeyAlgorithm:
		return refused(refuse(ErrBackupFile, "the algorithm is not cv25519"))
	case j.KDF != encryptionKeyKDF:
		return refused(refuse(ErrBackupFile, "the KDF is not sha256-aes128"))
	}
	created, err := time.Parse(time.RFC3339, j.Created)
	if err != nil || created.UTC().Format(time.RFC3339) != j.Created {
		return refused(refuse(ErrBackupFile, "the creation time is not a time in UTC to the second"))
	}
	k.Created = created.UTC()
	if err := k.check(); err != nil {
		return refused(err)
	}
	return k, nil
}

// CheckEncryptionKeyFile looks at the size and the header of a backup file, before a passphrase is asked. No scrypt
// runs.
func CheckEncryptionKeyFile(file []byte) error {
	return checkSealedFile(ErrBackupFile, file, MaxEncryptionKeyFileSize)
}

// SealEncryptionKey returns the bytes of the backup file of k: an age file, binary, with one scrypt stanza, as a key
// file has. The passphrase is held to [CheckPassphrase]. It refuses a content that [OpenEncryptionKey] would refuse, a
// content that is too long among them. It writes no file. The caller writes the bytes, reads them back, opens them and
// compares with [SameEncryptionKey].
func SealEncryptionKey(pass []byte, k *EncryptionKey) ([]byte, error) {
	if k == nil {
		return nil, refuse(ErrParams, "there is no content to seal")
	}
	if err := CheckPassphrase(pass); err != nil {
		return nil, err
	}
	data, err := k.encode()
	if err != nil {
		return nil, err
	}
	defer clear(data)
	file, err := sealScrypt(pass, data)
	if err != nil {
		return nil, asSealed(ErrBackupFile, err)
	}
	return file, nil
}

// OpenEncryptionKey opens a backup file and returns its content, which the caller wipes. check says whether the content
// is the one that the caller expects, for example [EncryptionKeyOf], and whether the certificate of the bundle holds the
// subkey; it may not be nil. When check refuses, the content is wiped and its error is returned. A passphrase that does
// not open the file is an [ErrWrongPassphrase]; everything else that is wrong with the file is an [ErrBackupFile].
//
// It is given no path: the caller holds the name to the bytes with [CheckEncryptionKeyPath] first. [EncryptionKeyOf] does
// not look at the certificate, so a check of the caller adds that, except when a stopped run is finished.
func OpenEncryptionKey(pass, file []byte, check func(*EncryptionKey) error) (*EncryptionKey, error) {
	if check == nil {
		return nil, refuse(ErrParams, "there is no check of the content")
	}
	if err := CheckEncryptionKeyFile(file); err != nil {
		return nil, err
	}
	data, err := openSealed(ErrBackupFile, pass, file, maxEncryptionKeyContent)
	if err != nil {
		return nil, err
	}
	defer clear(data[:cap(data)])
	k, err := parseEncryptionKey(data)
	if err != nil {
		return nil, err
	}
	if err := check(k); err != nil {
		k.Wipe()
		return nil, err
	}
	return k, nil
}

// SameEncryptionKey reports whether a and b are equal in every member. It is the check of a file that was read back.
// The secrets are compared in constant time. A nil content is equal to nothing.
func SameEncryptionKey(a, b *EncryptionKey) bool {
	if a == nil || b == nil {
		return false
	}
	scalar := subtle.ConstantTimeCompare(a.SecretKey.Value(), b.SecretKey.Value()) == 1
	block := subtle.ConstantTimeCompare(a.OpenPGP.Value(), b.OpenPGP.Value()) == 1
	return scalar && block && a.Primary == b.Primary && a.Fingerprint == b.Fingerprint && a.Created.Equal(b.Created) &&
		a.Generation == b.Generation && a.Ceremony == b.Ceremony
}

// EncryptionKeyOf is the check of [OpenEncryptionKey] for the primary of the bundle, the fingerprint of the name of the
// file (from [CheckEncryptionKeyPath]) and the generation of the plan.
func EncryptionKeyOf(primary, fingerprint string, generation int) func(*EncryptionKey) error {
	return func(k *EncryptionKey) error {
		switch {
		case k.Primary != primary:
			return refuse(ErrBackupFile, "the file holds a key of another primary")
		case k.Fingerprint != fingerprint:
			return refuse(ErrBackupFile, "the file holds another subkey")
		case k.Generation != generation:
			return refuse(ErrBackupFile, "the file holds a key of another generation")
		}
		return nil
	}
}

// EncryptionKeyPath is the path in the bundle of a backup file:
// sealed/encryption/<fingerprint>-<first 8 hex of the SHA-256 of the file>.age, with "/" as the separator.
func EncryptionKeyPath(fingerprint string, file []byte) (string, error) {
	if !isFingerprint(fingerprint) {
		return "", refuse(ErrParams, "the fingerprint is not 40 lower-case hexadecimal digits")
	}
	return sealedPath(ErrBackupFile, EncryptionKeyDir, fingerprint, file, MaxEncryptionKeyFileSize)
}

// CheckEncryptionKeyPath checks that path is the name of a backup file that fits the bytes of the file, and returns the
// fingerprint of its subkey.
func CheckEncryptionKeyPath(path string, file []byte) (string, error) {
	fingerprint, ok := sealedName(path, EncryptionKeyDir)
	if !ok || !isFingerprint(fingerprint) {
		return "", refuse(ErrBackupFile, "the name is not the name of a backup file")
	}
	want, err := EncryptionKeyPath(fingerprint, file)
	if err != nil {
		return "", err
	}
	if path != want {
		return "", refuse(ErrBackupFile, "the name does not fit the bytes of the file")
	}
	return fingerprint, nil
}

// isFingerprint reports whether s is 40 lower-case hexadecimal digits.
func isFingerprint(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 20 && hex.EncodeToString(b) == s
}
