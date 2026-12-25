package software

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/strictjson"
)

// What the two sealed files of a bundle have in common: the secrets of a card and the backup of an encryption key. kind is
// the error that a refusal of the file wraps.

const (
	// sealedExt ends the name of a sealed file.
	sealedExt = ".age"
	// sealedDigestChars is how many characters of the digest the name holds.
	sealedDigestChars = 8
)

// held puts a secret behind a function, which the formatter prints as an address.
func held(value []byte) func() []byte { return func() []byte { return value } }

// sealedPassphrase is the error of a sealed file that did not open: it is an
// [ErrWrongPassphrase] with words of its own, which do not speak of a key file.
type sealedPassphrase struct{}

func (sealedPassphrase) Error() string {
	return "software: the sealed file did not open with this passphrase"
}

func (sealedPassphrase) Is(target error) bool { return target == ErrWrongPassphrase }

// asSealed gives a refusal of the age reader of key files the words of a sealed file.
func asSealed(kind, err error) error {
	switch {
	case errors.Is(err, ErrWrongPassphrase):
		return sealedPassphrase{}
	case errors.Is(err, ErrKeyFile):
		return refuse(kind, "the file is damaged, or its header is not exactly one scrypt stanza of the page")
	}
	return err
}

// checkSealedFile looks at the size and the header of a sealed file, before a passphrase is asked.
func checkSealedFile(kind error, file []byte, maxSize int) error {
	if len(file) > maxSize {
		return refuse(kind, "the file is longer than %d bytes", maxSize)
	}
	if err := inspectHeader(file); err != nil {
		return asSealed(kind, err)
	}
	return nil
}

// openSealed decrypts a sealed file that [checkSealedFile] took. It returns the content, at most
// maxContent bytes and one more, which shows a longer one. The caller clears the whole of the slice
// up to its capacity.
func openSealed(kind error, pass, file []byte, maxContent int) ([]byte, error) {
	if err := CheckPassphrase(pass); err != nil {
		return nil, err
	}
	r, err := openScrypt(pass, file)
	if err != nil {
		return nil, asSealed(kind, err)
	}
	buf := make([]byte, maxContent+1)
	n, err := readPayload(r, buf)
	if err != nil {
		clear(buf)
		return nil, asSealed(kind, err)
	}
	return buf[:n], nil
}

// parseSealed reads the content of a sealed file into v: canonical JSON of the version, with no
// unknown and no repeated member. It does not look at which members are there.
func parseSealed(kind error, data []byte, version int64, maxContent int, v any) error {
	// No text of the JSON packages is repeated: it can quote the content.
	n, ok, err := strictjson.PeekInt(data, "version", maxContent)
	switch {
	case err != nil:
		return refuse(kind, "the content is not the JSON of the page")
	case !ok:
		return refuse(kind, "the content has no version")
	case n != version:
		return refuse(kind, "the content is of another version")
	}
	if err := strictjson.Unmarshal(data, v, strictjson.Options{MaxBytes: maxContent}); err != nil {
		return refuse(kind, "the content has an unknown or a repeated member, or a wrong type")
	}
	canonical, err := canonjson.Canonicalize(data)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, data) {
		return refuse(kind, "the content is not canonical JSON")
	}
	return nil
}

// sealedPath is <dir>/<name>-<first 8 hex of the SHA-256 of the file>.age. The name is the caller's
// to check.
func sealedPath(kind error, dir, name string, file []byte, maxSize int) (string, error) {
	if len(file) == 0 || len(file) > maxSize {
		return "", refuse(kind, "the file is empty or longer than %d bytes", maxSize)
	}
	sum := sha256.Sum256(file)
	return fmt.Sprintf("%s/%s-%s%s", dir, name, hex.EncodeToString(sum[:])[:sealedDigestChars], sealedExt), nil
}

// sealedName is the part of a path of [sealedPath] before the digest. It is false where the path
// is not of that folder, does not end in .age or is too short. The digest is not looked at: the
// caller computes the whole path again and compares.
func sealedName(path, dir string) (string, bool) {
	rest, inDir := strings.CutPrefix(path, dir+"/")
	rest, ext := strings.CutSuffix(rest, sealedExt)
	cut := len(rest) - sealedDigestChars - 1
	if !inDir || !ext || cut < 1 {
		return "", false
	}
	return rest[:cut], true
}
