package mgmtcardtest

import "testing"

// init stops a program that is not a test binary: this package is a card that is not one, and shipped code
// must never link it. A test walks the module for an import of it (guard_test.go).
func init() {
	if !testing.Testing() {
		panic("mgmtcardtest: this package is test support and is linked into a program that is not a test binary")
	}
}
