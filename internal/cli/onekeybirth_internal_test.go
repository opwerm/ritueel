package cli

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// apply of the plan of a birth of one key is refused before a flag is read or a card is looked for.
func TestAOneKeyBirthIsNotAppliedFromTheCommandLine(t *testing.T) {
	err := birthRunIn(&Call{}, nil, &files.MainKeyBirthPlan{Keys: []files.MainKeyPlan{{Label: "D"}}}, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), files.OneKeyBirthNotBuilt) {
		t.Errorf("%v", err)
	}
}
