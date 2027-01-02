package cardreset

import "testing"

// ForTest returns the options with simulated cards in the place of those of this computer. It is for tests: no program names
// it, and it panics in a program that is not a test binary.
func ForTest(t testing.TB, o Options, d Doubles) Options {
	if !testing.Testing() {
		panic("cardreset: ForTest is called in a program that is not a test binary")
	}
	t.Helper()
	o.doubles = d
	return o
}
