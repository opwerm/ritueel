package cli

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/status"
)

// What is said of a card is read from the history alone: it says what is recorded, and promises nothing of the next apply.
func TestStatusSaysOfACardOnlyWhatTheHistoryRecords(t *testing.T) {
	text := statusText(&status.Result{Cards: []status.CardKey{{Card: "daily", Serial: "123", Waits: true}}})
	if !strings.Contains(text, "card daily, serial 123, has no load of the current encryption key on this set-up recorded\n") ||
		strings.Contains(text, "apply plans it") {
		t.Errorf("status says:\n%s", text)
	}
	// a card that waits for the key is something to do, so status does not say that nothing is due
	if strings.Contains(text, nothingDueLine) {
		t.Errorf("status says that nothing is due beside a card that waits:\n%s", text)
	}
	if done := statusText(&status.Result{Cards: []status.CardKey{{Card: "daily", Serial: "123"}}}); !strings.Contains(done, nothingDueLine+"\n") {
		t.Errorf("status of a card that has the key says:\n%s", done)
	}
}

// The line says what status judged, and names what compares the rest.
func TestStatusNothingDueLine(t *testing.T) {
	if nothingDueLine != "nothing is due in the history; ritueel apply --plan-only compares the wanted files with it" {
		t.Errorf("the line: %s", nothingDueLine)
	}
}

// Two former keys are two lines that differ: each names its key.
func TestStatusNamesTheKeyOfAFormerKeyLine(t *testing.T) {
	r := &status.Result{Findings: []status.Finding{
		{Level: status.Critical, Kind: status.KindRoot, Name: status.NameFormerKeyRevoked, Key: "B"},
		{Level: status.Critical, Kind: status.KindRoot, Name: status.NameFormerKeyRevoked, Key: "C"},
	}}
	res := statusResult(r)
	for _, label := range []string{"B", "C"} {
		want := "critical: root former-key-revoked: the certificate of the former key " + label + ", which was published, is revoked"
		if !strings.Contains(res.Text, want) {
			t.Errorf("no %q in:\n%s", want, res.Text)
		}
	}
	if f := *res.Findings; len(f) != 2 || f[0].Key != "B" || f[1].Key != "C" {
		t.Errorf("the findings: %+v", f)
	}
}
