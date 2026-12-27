package ceremony_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cli"
)

// status prints a bounded number of closed attempts with a bounded reason, also when the closing records were made by hand.

// qwHandClose adds to the bundle one ceremony with an attempt and its closing record, chained to prev, and returns the digest of the record.
func qwHandClose(t *testing.T, bundle string, k int, prev, reason string) string {
	t.Helper()
	ceremony := fmt.Sprintf("202612%02dT000000Z-apply", k)
	closing := fmt.Sprintf("202612%02dT000000Z-close-", k)
	attempt := &files.Attempt{Version: 1, Ceremony: ceremony, PlanSHA256: files.Digest([]byte(fmt.Sprintf("plan %d", k))), Root: "A"}
	ab, err := attempt.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(bundle, "history", ceremony), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "history", ceremony, "attempt.json"), ab, 0o644); err != nil {
		t.Fatal(err)
	}
	closing += files.Digest(ab)[:8]
	transcript := []byte("made by hand\n")
	rec := &files.Record{
		Version: 1, Ceremony: closing, Command: "close", Outcome: "closed", PrevRecordSHA256: prev, FinishedAt: "2026-12-01T00:00:00Z", RanOn: "workstation",
		Confirmation: &files.Confirmation{By: "flag", At: "2026-12-01T00:00:00Z"}, Artifacts: []files.FileRef{}, TranscriptSHA256: files.Digest(transcript),
		Closes: &files.Closes{Ceremony: ceremony, AttemptSHA256: files.Digest(ab), Reason: reason},
	}
	rb, err := rec.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(bundle, "history", closing), 0o755); err != nil {
		t.Fatal(err)
	}
	for n, b := range map[string][]byte{"record.json": rb, "transcript.txt": transcript} {
		if err := os.WriteFile(filepath.Join(bundle, "history", closing, n), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return files.Digest(rb)
}

func TestQwStatusCutsALongReasonOfAClosingRecordMadeByHandAndPrintsAtMostSixteenClosedAttempts(t *testing.T) {
	s := qwPick(t, "open, signatures", 5)
	build := func(t *testing.T, n int, reason func(k int) string) *qwWorld {
		w := qwNewWorld(t, s.tree)
		if got, res := qwOutcome(t, w, s.name, s.plan); got != "ok" {
			t.Fatalf("%s %s", got, res.stderr)
		}
		prev := qwDigestOf(qwRead(t, filepath.Join(w.bundle(), "history", qwClosings(t, w.bundle())[0], "record.json")))
		for k := 1; k < n; k++ {
			prev = qwHandClose(t, w.bundle(), 10+k, prev, reason(k))
		}
		if h := qwCLI(t, qwCall{}, "--dir", w.bundle(), "check", "history"); h.code != cli.ExitOK || !strings.Contains(h.stdout, fmt.Sprintf("history: %d ceremony records", n)) {
			t.Fatalf("check history of the bundle with the records made by hand: (%d) %s %s", h.code, h.stdout, h.stderr)
		}
		return w
	}
	closedLines := func(text string) int { return strings.Count(text, "closed attempt: ") }
	t.Run("a reason of 300 bytes is cut at a character boundary with the mark", func(t *testing.T) {
		long := strings.Repeat(qwU(0xe9), 150)
		w := build(t, 2, func(int) string { return long })
		st := qwCLI(t, qwCall{}, "--dir", w.bundle(), "status")
		want := "closed attempt: 20261211T000000Z-apply, reason: " + qwShown(strings.Repeat(qwU(0xe9), 100)) + " (cut)\n"
		if !strings.Contains(st.stdout, want) {
			t.Errorf("status:\n%s\nwant a line\n%s", st.stdout, want)
		}
	})
	t.Run("a reason is cut at a character boundary, not inside a character", func(t *testing.T) {
		long := strings.Repeat(qwU(0x20ac), 67) // 201 bytes: the limit falls inside the 67th character
		w := build(t, 2, func(int) string { return long })
		st := qwCLI(t, qwCall{}, "--dir", w.bundle(), "status")
		want := "closed attempt: 20261211T000000Z-apply, reason: " + qwShown(strings.Repeat(qwU(0x20ac), 66)) + " (cut)\n"
		if !strings.Contains(st.stdout, want) || !qwPrintable(st.stdout) {
			t.Errorf("status:\n%s\nwant a line\n%s", st.stdout, want)
		}
	})
	t.Run("a reason of 201 bytes is cut and one of 200 is not", func(t *testing.T) {
		w := build(t, 3, func(k int) string { return strings.Repeat("a", 199+k) })
		st := qwCLI(t, qwCall{}, "--dir", w.bundle(), "status")
		if !strings.Contains(st.stdout, strings.Repeat("a", 200)+"\n") || !strings.Contains(st.stdout, strings.Repeat("a", 200)+" (cut)\n") || strings.Contains(st.stdout, strings.Repeat("a", 201)) {
			t.Errorf("status:\n%s", st.stdout)
		}
	})
	for _, n := range []int{16, 17, 21} {
		t.Run(fmt.Sprintf("%d closed attempts", n), func(t *testing.T) {
			w := build(t, n, func(k int) string { return fmt.Sprintf("reason %d", k) })
			st := qwCLI(t, qwCall{}, "--dir", w.bundle(), "status")
			if st.code != cli.ExitOK {
				t.Fatalf("(%d) %s", st.code, st.stdout)
			}
			want := n
			if n > 16 {
				want = 16
			}
			if closedLines(st.stdout) != want {
				t.Errorf("%d lines for %d closed attempts:\n%s", closedLines(st.stdout), n, st.stdout)
			}
			more := fmt.Sprintf("and %d more closed attempts\n", n-16)
			if got := strings.Contains(st.stdout, more); got != (n > 16) || n <= 16 && strings.Contains(st.stdout, "more closed attempts") {
				t.Errorf("the line of the rest (%q) is there: %v\n%s", more, got, st.stdout)
			}
			// the lines come in the order of the chain, and the line of the rest comes after them
			if n > 16 && !strings.HasSuffix(strings.SplitAfter(st.stdout, more)[0], more) {
				t.Errorf("the order:\n%s", st.stdout)
			}
		})
	}
}
