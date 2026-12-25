package rootcardtest

import "testing"

// init stops a program that is not a test binary: this package is a card that is not one, with a maker that nobody
// may trust. A test walks the module for an import of it (package rootcard, guard_test.go).
func init() {
	if !testing.Testing() {
		panic("rootcardtest: this package is test support and is linked into a program that is not a test binary")
	}
}
