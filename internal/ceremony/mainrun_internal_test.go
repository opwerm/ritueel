package ceremony

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/rootcard"
)

// A try that only may have been used, as with a card that was pulled, says nothing about the PIN.
func TestRootPINRefusalWordsOfATryThatMayBeUsed(t *testing.T) {
	got := rootPINRefusal("root-a", &rootcard.Error{TryMayBeSpent: true, TriesLeft: -1}, "nothing").Error()
	for _, want := range []string{"a try of the PIN may have been used, and it is not known whether the PIN is right", "does not say how many tries"} {
		if !strings.Contains(got, want) {
			t.Errorf("the words miss %q: %s", want, got)
		}
	}
	if strings.Contains(got, "did not take") || strings.Contains(got, "one try") {
		t.Errorf("the words say what is not known: %s", got)
	}
}

// ReplaceRevocationFolderForTest replaces the calls on the folder for the revocation files of a birth, and returns
// what puts them back. A nil one stays as it is.
func ReplaceRevocationFolderForTest(open func(string) (*fsx.Writer, error), remove func(string) error) (restore func()) {
	wasOpen, wasRemove := openRevocations, removeProbe
	if open != nil {
		openRevocations = open
	}
	if remove != nil {
		removeProbe = remove
	}
	return func() { openRevocations, removeProbe = wasOpen, wasRemove }
}
