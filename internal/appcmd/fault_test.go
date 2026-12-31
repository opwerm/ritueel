//go:build linux

package appcmd

import (
	"errors"
	"testing"

	"ritueel.id/ritueel/internal/app"
)

// The terminal keeps the text of a fault to itself, except for an error that the window has no words for.
func TestTheTerminalShowsTheCauseThatTheWindowHasNoWordsFor(t *testing.T) {
	err := errors.New("write history: permission denied\x1b[2J")
	if got := faultLine(err); got != "something did not work. The window says what to do" {
		t.Errorf("a fault: %q", got)
	}
	if got := faultLine(&app.Unworded{Err: err}); got != `a step did not finish: write history: permission denied\u001b[2J` {
		t.Errorf("a fault without words: %q", got)
	}
}
