package cli

import (
	"strings"
	"testing"
	"time"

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
	for _, name := range []string{status.NameReplacedKeyEnded, status.NameReplacedKeyEnds, status.NameReplacedKeyNoEnd} {
		if words := findingWords(status.Finding{Kind: status.KindRoot, Name: name}); !strings.Contains(words, "the main key that your new main keys replace") {
			t.Errorf("%s: %q", name, words)
		}
	}
}

// The day of the overlap is over: status names the command that ends the replaced key with its own revocation file, and after that
// it asks for the end of the standby that stood behind it (record 0035).
func TestTheWordsOfTheEndOfAReplacedKeyAndOfItsStandby(t *testing.T) {
	overlap := time.Date(2026, 8, 31, 0, 0, 0, 0, time.UTC)
	keys := []personalstate.MainKey{
		{Label: "B", Role: personalstate.RoleReplaced},
		{Label: "C", Role: personalstate.RoleStandby, VouchedBy: "B"},
		{Label: "D", Role: personalstate.RolePublished, Replaces: "B"},
		{Label: "E", Role: personalstate.RoleStandby, VouchedBy: "D"},
	}
	endB, endC := "ritueel revoke B --reason superseded --material FILE ends it", "ritueel revoke C --reason superseded --material FILE ends it"
	r := &status.Result{MainKeys: keys, Retirement: &personalstate.Retirement{Label: "B", OverlapEnds: overlap}}
	if text := statusText(r); strings.Contains(text, endB) || strings.Contains(text, endC) || !strings.Contains(text, "retirement of key B: the overlap ends 2026-08-31") {
		t.Errorf("before the day: %s", text)
	}
	r.Retirement.Over = true
	if text := statusText(r); !strings.Contains(text, endB) || strings.Contains(text, "--key-dir") || strings.Contains(text, endC) {
		t.Errorf("after the day: %s", text)
	}
	r.Retirement.Missing = []string{"sign"}
	if text := statusText(r); strings.Contains(text, endB) {
		t.Errorf("with a missing key: %s", text)
	}
	keys[0].Role, keys[0].Revoked, r.Retirement = personalstate.RoleFormer, true, nil
	if text := statusText(r); strings.Contains(text, endB) || !strings.Contains(text, endC) || !strings.Contains(text, "key C stood behind key B, which is ended") || strings.Contains(text, "revoke E") {
		t.Errorf("after the end of B: %s", text)
	}
	keys[1].Revoked = true
	if text := statusText(r); strings.Contains(text, endC) {
		t.Errorf("after the end of C: %s", text)
	}
}
