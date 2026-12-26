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
	o.start, o.attest, o.now = start, chain, now
	return o
}
