package software

import (
	"crypto/rand"
	"fmt"
	"io"
	"strings"
)

// AdminPINLength is the number of characters of an Admin PIN that [GenerateAdminPIN] makes.
const AdminPINLength = 24

// pinAlphabet is the lower-case letters without l and o, and the digits without 0 and 1. It has 32
// characters, so five bits of a random byte pick one, each as often as any other.
const pinAlphabet = "abcdefghijkmnpqrstuvwxyz23456789"

// GenerateAdminPIN makes a random Admin PIN of [AdminPINLength] characters, 120 bits. random is
// the source of the bytes; nil is crypto/rand. The caller wipes the result.
func GenerateAdminPIN(random io.Reader) ([]byte, error) {
	if random == nil {
		random = rand.Reader
	}
	pin := make([]byte, AdminPINLength)
	if _, err := io.ReadFull(random, pin); err != nil {
		clear(pin)
		return nil, fmt.Errorf("software: there is no randomness for a PIN: %w", err)
	}
	for i, b := range pin {
		pin[i] = pinAlphabet[int(b)%len(pinAlphabet)]
	}
	return pin, nil
}

// isAdminPIN reports whether p has the form of an Admin PIN that [GenerateAdminPIN] makes.
func isAdminPIN(p []byte) bool {
	if len(p) != AdminPINLength {
		return false
	}
	for _, b := range p {
		if strings.IndexByte(pinAlphabet, b) < 0 {
			return false
		}
	}
	return true
}
