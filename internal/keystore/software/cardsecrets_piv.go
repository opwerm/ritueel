package software

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
)

// The sizes of the secrets of the PIV application that this package makes.
const (
	// PUKLength is the number of characters of a PUK that [GeneratePUK] makes. It is the most that
	// the PIV application takes.
	PUKLength = 8
	// ManagementKeyLength is the number of bytes of the AES-192 management key that
	// [GenerateManagementKey] makes. The sealed content holds it as twice as many hex digits.
	ManagementKeyLength = 24
)

// factoryManagementKey is the management key of a card from the maker: 01 to 08, three times.
var factoryManagementKey = bytes.Repeat([]byte{1, 2, 3, 4, 5, 6, 7, 8}, 3)

// GeneratePUK makes a random PUK of [PUKLength] characters of the alphabet of an Admin PIN, 40
// bits. The card blocks a PUK after a few wrong tries. The alphabet has no digit 1, so the result is
// never the factory PUK 12345678. A source that gives one repeated character is refused. random is
// the source of the bytes; nil is crypto/rand. The caller wipes the result.
func GeneratePUK(random io.Reader) ([]byte, error) {
	if random == nil {
		random = rand.Reader
	}
	puk := make([]byte, PUKLength)
	if _, err := io.ReadFull(random, puk); err != nil {
		clear(puk)
		return nil, fmt.Errorf("software: there is no randomness for a PUK: %w", err)
	}
	// The alphabet has 32 characters, so the remainder has no bias.
	for i, b := range puk {
		puk[i] = pinAlphabet[int(b)%len(pinAlphabet)]
	}
	if repeats(puk) {
		clear(puk)
		return nil, refuse(ErrParams, "the source of randomness gave a PUK that is not safe to set")
	}
	return puk, nil
}

// isPUK reports whether p has the form of a PUK that [GeneratePUK] makes.
func isPUK(p []byte) bool {
	if len(p) != PUKLength || repeats(p) {
		return false
	}
	for _, b := range p {
		if strings.IndexByte(pinAlphabet, b) < 0 {
			return false
		}
	}
	return true
}

// GenerateManagementKey makes a random management key of [ManagementKeyLength] bytes, 192 bits, and
// returns it as lower-case hex digits, the form of the sealed content. A source that gives the
// factory key or a key of one repeated byte is refused. random is the source of the bytes; nil is
// crypto/rand. The caller wipes the result.
func GenerateManagementKey(random io.Reader) ([]byte, error) {
	if random == nil {
		random = rand.Reader
	}
	key := make([]byte, ManagementKeyLength)
	defer clear(key)
	if _, err := io.ReadFull(random, key); err != nil {
		return nil, fmt.Errorf("software: there is no randomness for a management key: %w", err)
	}
	if weakManagementKey(key) {
		return nil, refuse(ErrParams, "the source of randomness gave a management key that is not safe to set")
	}
	text := make([]byte, hex.EncodedLen(len(key)))
	hex.Encode(text, key)
	return text, nil
}

// weakManagementKey reports whether a key of [ManagementKeyLength] bytes is the factory key or one
// repeated byte.
func weakManagementKey(key []byte) bool {
	return bytes.Equal(key, factoryManagementKey) || repeats(key)
}

// repeats reports whether b, which is not empty, is one byte repeated.
func repeats(b []byte) bool { return bytes.Count(b, b[:1]) == len(b) }

// isManagementKey reports whether t has the form of a management key that [GenerateManagementKey]
// makes.
func isManagementKey(t []byte) bool {
	if len(t) != hex.EncodedLen(ManagementKeyLength) {
		return false
	}
	for _, b := range t {
		if strings.IndexByte("0123456789abcdef", b) < 0 {
			return false
		}
	}
	key := make([]byte, ManagementKeyLength)
	defer clear(key)
	_, err := hex.Decode(key, t)
	return err == nil && !weakManagementKey(key)
}

// ManagementKey returns the [ManagementKeyLength] bytes of the management key of the content: the
// form that a card takes. The value of the secret itself is the same key in hex digits. A content
// without a management key is an [ErrParams]. The result is a copy, which the caller wipes.
func (c *CardSecrets) ManagementKey() ([]byte, error) {
	text, ok := c.Secret(ApplicationPIV, SecretManagementKey)
	if !ok || !isManagementKey(text) {
		return nil, refuse(ErrParams, "the content holds no management key")
	}
	key := make([]byte, ManagementKeyLength)
	if _, err := hex.Decode(key, text); err != nil {
		clear(key)
		return nil, refuse(ErrParams, "the content holds no management key")
	}
	return key, nil
}
