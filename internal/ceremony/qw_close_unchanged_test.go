package ceremony_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// I. The other commands, on a bundle that holds no closing record, say what they said before close was built.

// A temporary folder that a cut close left in history/ changes nothing that the commands say of a bundle, but the notice of the check of the history.
func TestQwATemporaryFolderOfACutCloseChangesNothingThatTheCommandsSayOfACompletedBundle(t *testing.T) {
	qwAllStops(t)
	w := qwNewWorld(t, qwKept.whole.tree)
	keys := filepath.Join(w.root, "keys")
	cmds := [][]string{{"check", "history"}, {"status"}, {"check", "restore", "--key-dir", keys}, {"apply", "--plan-only"}, {"check", "request", "nothing"}}
	run := func() []qwOut {
		var out []qwOut
		for _, a := range cmds {
			out = append(out, qwCLI(t, qwCall{}, append([]string{"--dir", w.bundle()}, a...)...))
		}
		return out
	}
	before := run()
	leftover := filepath.Join(w.bundle(), "history", ".rt-0123456789a")
	if err := os.MkdirAll(leftover, 0o755); err != nil {
		t.Fatal(err)
	}
	for n, b := range map[string]string{"record.json": "{}", "transcript.txt": "x\n"} {
		if err := os.WriteFile(filepath.Join(leftover, n), []byte(b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	after := run()
	for i, a := range cmds {
		if i == 1 {
			// status says that the check of the history has a notice, in one line of its information, and nothing else of it changes
			const line = "  check history has 1 notice: run it to see it\n"
			if !strings.Contains(after[1].stdout, line) || strings.Replace(after[1].stdout, line, "", 1) != before[1].stdout || before[1].code != after[1].code || after[1].stderr != before[1].stderr+"ritueel: warning: history-notices\n" {
				t.Errorf("status with a leftover:\n%q\nbefore\n%q", after[1].stdout, before[1].stdout)
			}
			continue
		}
		if before[i].code != after[i].code || before[i].stdout != after[i].stdout {
			t.Errorf("%v: (%d) %q, with a leftover (%d) %q", a, before[i].code, before[i].stdout, after[i].code, after[i].stdout)
		}
		want := before[i].stderr
		if i == 0 {
			want = "unexpected-file history/.rt-0123456789a: a leftover temporary name; it is skipped (record 0006, rule 45)\nritueel: warning: unexpected-file\n"
		}
		if after[i].stderr != want {
			t.Errorf("%v: standard error %q, want %q", a, after[i].stderr, want)
		}
	}
	// status says the same, and its notice (if any) is not about the leftover
	if strings.Contains(after[1].stderr, "rt-") || strings.Contains(after[1].stdout, "rt-") {
		t.Errorf("status names the leftover: %q %q", after[1].stdout, after[1].stderr)
	}
}
