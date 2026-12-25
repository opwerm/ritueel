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
}
