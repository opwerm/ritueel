package cli

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/status"
)

// status names the ceremony of one new standby for what it is, and that of the first birth as before.
func TestAOneKeyBirthIsNamedInStatus(t *testing.T) {
	text := statusText(&status.Result{Key: &status.Key{Ceremonies: []personalstate.Set{
		{Folder: "one", Kind: personalstate.KindBirth}, {Folder: "two", Kind: personalstate.KindBirth, Standby: true},
	}}})
	for _, want := range []string{"ceremony one: the birth of new main keys,", "ceremony two: the birth of a new standby main key,"} {
		if !strings.Contains(text, want) {
			t.Errorf("the text misses %q:\n%s", want, text)
		}
	}
}
