package cli

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/status"
)

func TestTheWordsOfARevokedPublishedKeyAndOfTheOtherKeys(t *testing.T) {
	text := statusText(&status.Result{MainKeys: []personalstate.MainKey{{Label: "B", Role: personalstate.RolePublished, Revoked: true}}})
	if !strings.Contains(text, "the published key B is revoked: nothing can be bound under it\n") {
		t.Errorf("%s", text)
	}
	for _, name := range []string{
		status.NameAdoptedKeyEnded, status.NameAdoptedKeyEnds, status.NameAdoptedKeyNoEnd, status.NameAdoptedKeyRevoked,
		status.NameStandbyKeyEnded, status.NameStandbyKeyEnds, status.NameStandbyKeyNoEnd, status.NameStandbyKeyRevoked,
		status.NameFormerKeyRevoked,
	} {
		role, _, _ := strings.Cut(name, "-")
		// the published mark is that of the findings of the active key, and these are of others
		words := findingWords(status.Finding{Kind: status.KindRoot, Name: name})
		if !strings.Contains(words, role+" key") {
			t.Errorf("%s: %q", name, words)
		}
	}
}
