//go:build linux

package cli

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"ritueel.id/ritueel/internal/status"
)

// The line of a closed birth that is not settled is said once, in these words.
func TestStatusSaysWhatAClosedBirthLeavesToDo(t *testing.T) {
	const line = "a root card may hold a key of a stopped birth of new main keys; a later birth on that card deletes it first\n"
	due := status.Closed{Ceremony: "20261127T000000Z-apply", Birth: true, Due: true}
	if text := statusText(&status.Result{Closed: []status.Closed{due, due}}); strings.Count(text, line) != 1 {
		t.Errorf("no single line %q in:\n%s", line, text)
	}
	due.Due = false
	if text := statusText(&status.Result{Closed: []status.Closed{due}}); strings.Contains(text, "a root card may hold") {
		t.Errorf("a settled birth has the line:\n%s", text)
	}
}

// status prints a bounded number of closed attempts, each with a bounded reason.
func TestStatusBoundsWhatItPrintsOfTheClosedAttempts(t *testing.T) {
	long := strings.Repeat("é", 150) // 300 bytes
	if got := cutReason(long); len(got) > maxReasonBytes+len(" (cut)") || !strings.HasSuffix(got, " (cut)") || !utf8.ValidString(got) || !strings.HasPrefix(long, strings.TrimSuffix(got, " (cut)")) {
		t.Errorf("the cut reason: %q", got)
	}
	if got := cutReason("short"); got != "short" {
		t.Errorf("%q", got)
	}
	exact := strings.Repeat("a", maxReasonBytes)
	if got := cutReason(exact); got != exact {
		t.Errorf("a reason of exactly the limit is cut: %q", got)
	}
	if got := cutReason(exact + "b"); got != exact+" (cut)" {
		t.Errorf("a reason one byte over: %q", got)
	}
	r := &status.Result{}
	for i := 0; i < 20; i++ {
		r.Closed = append(r.Closed, status.Closed{Ceremony: fmt.Sprintf("2026112%dT000000Z-apply", i%10), Reason: long})
	}
	text := statusText(r)
	if n := strings.Count(text, "closed attempt: "); n != 16 || !strings.Contains(text, "and 4 more closed attempts\n") {
		t.Errorf("%d lines:\n%s", n, text)
	}
	if !strings.Contains(text, "(cut)") || len(text) > 16*(maxReasonBytes*6+80)+200 {
		t.Errorf("the text is not bounded: %d bytes", len(text))
	}
	if few := statusText(&status.Result{Closed: r.Closed[:16]}); strings.Contains(few, " more closed attempts") {
		t.Errorf("16 attempts say more:\n%s", few)
	}
}
