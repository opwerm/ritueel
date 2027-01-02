package pivread

import (
	"testing"

	"ritueel.id/ritueel/internal/cardview"
)

// ForTest is a reading that no card gave, for the tests of the packages that use one. It is taken as it is, so it can also
// be one that [Read] never gives. It panics in a program that is not a test binary.
func ForTest(t testing.TB, serial uint32, places []cardview.Place) Reading {
	if !testing.Testing() {
		panic("pivread: ForTest is called in a program that is not a test binary")
	}
	t.Helper()
	return Reading{is: &content{serial: &serial, places: places}}
}
