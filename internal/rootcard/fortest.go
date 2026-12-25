package rootcard

import (
	"testing"
	"time"

	"atoom.id/key/yubikey"

	"ritueel.id/ritueel/internal/handoff/evidence/attest"
)

// ForTest returns the options with a simulated card in the place of the devices of the machine. start gives the
// driver. chain gives, for the attestation of a new key, the chain that is verified and the set it is verified
// against. now is the clock (nil: the clock of the machine).
//
// It is for tests, and package rootcardtest is its one caller. It panics in a program that is not a test binary.
func ForTest(t testing.TB, o Options, start func(yubikey.Options) (*yubikey.Service, error),
	chain func(leaf, signer []byte) ([]byte, []byte, *attest.Bundle, error), now func() time.Time) Options {
	if !testing.Testing() {
		panic("rootcard: ForTest is called in a program that is not a test binary")
	}
	t.Helper()
	o.start, o.attest, o.now, o.placeholder = start, chain, now, placeholderForTest
	return o
}

// placeholderForTest makes a placeholder whose later pieces do not begin with the octet 5C. A certificate is sent in
// pieces of 255 octets, after 13 octets that name the object, and the simulated card of atoom v0.30.0 reads a later
// piece that begins so as the write of another object. That is one placeholder in 256.
func placeholderForTest(slot string, now time.Time) ([]byte, error) {
	const piece, head, objectList = 255, 13, 0x5C
	for {
		der, err := placeholder(slot, now)
		if err != nil {
			return nil, err
		}
		misread := false
		for i := piece - head; i < len(der); i += piece {
			misread = misread || der[i] == objectList
		}
		if !misread {
			return der, nil
		}
	}
}
