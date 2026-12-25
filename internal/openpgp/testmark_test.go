package openpgp_test

import (
	"testing"

	"ritueel.id/ritueel/internal/openpgp"
)

func TestTheTestMarkStandsAtTheEndOfTheName(t *testing.T) {
	t.Parallel()
	for userID, want := range map[string]bool{
		"Example Person (TEST ONLY) <person@example.org>":    true,
		"Example Person (TEST ONLY)":                         true,
		"Example Person <person@example.org>":                false,
		"Example Person <person@example.org> (TEST ONLY)":    false,
		"Example (TEST ONLY) Person <person@example.org>":    false,
		"Example Person (test only) <person@example.org>":    false,
		"Example Person (TEST ONLY)  <person@example.org>":   false,
		"Example Person<x> (TEST ONLY) <person@example.org>": false,
		"Example Person(TEST ONLY) <person@example.org>":     false,
		"(TEST ONLY)": false,
		"":            false,
	} {
		if got := openpgp.HasTestMark(userID); got != want {
			t.Errorf("%q: %v, want %v", userID, got, want)
		}
	}
}
