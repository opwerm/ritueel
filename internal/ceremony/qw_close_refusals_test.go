package ceremony_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/cli"
)

// B. What close is asked to hide, or to damage: names that are not the ceremony, files of the attempt that were changed, a root that stands.

// qwPick returns the first stop of a kind with the number of lines of signatures (any with a negative number).
func qwPick(t *testing.T, kind string, sigs int) *qwStop {
	t.Helper()
	for _, s := range qwAllStops(t) {
		if qwKind(s) == kind && (sigs < 0 || s.disk.sigs == sigs) {
			return s
		}
	}
	t.Fatalf("the kit reached no stop %q with %d lines of signatures", kind, sigs)
	return nil
}

// qwOutcome runs close with --output json and says what came of it: ok, refused:<reasons>, or the exit code.
func qwOutcome(t testing.TB, w *qwWorld, name, plan string, extra ...string) (string, qwOut) {
	t.Helper()
	res := qwClose(t, w.root, name, plan, "the stick was lost", append([]string{"--output", "json"}, extra...)...)
	switch res.code {
	case cli.ExitOK:
		return "ok", res
	case cli.ExitRefused:
		return "refused:" + fmt.Sprint(qwDecode(t, res.stdout)["reasons"]), res
	}
	return fmt.Sprintf("exit %d", res.code), res
}

// qwPrintable says that a text is printable ASCII and line feeds only.
func qwPrintable(s string) bool {
	for _, c := range []byte(s) {
		if c != '\n' && (c < 0x20 || c > 0x7e) {
			return false
		}
	}
	return true
}

func TestQwCloseRefusesWhatIsNotAnOpenAttemptWhateverNameItIsGiven(t *testing.T) {
	s := qwPick(t, "open, signatures", 5)
	whole := qwKept.whole
	if whole == nil {
		t.Fatal("the whole run did not finish")
	}
	t.Run("a completed ceremony cannot be closed", func(t *testing.T) {
		w := qwNewWorld(t, whole.tree)
		before := w.list()
		got, res := qwOutcome(t, w, whole.name, whole.plan)
		if got != "refused:[already-resolved]" {
			t.Errorf("%s: %s", got, res.stderr)
		}
		qwSame(t, "a completed ceremony", before, w.list())
	})
	names := map[string]string{
		"empty":                       "",
		"dot":                         ".",
		"two dots":                    "..",
		"three dots":                  "...",
		"a slash":                     "/",
		"the name with a slash":       s.name + "/",
		"the name and a dot":          s.name + "/.",
		"the name after a dot":        "./" + s.name,
		"the folder and the name":     "history/" + s.name,
		"up and down":                 "../ca/history/" + s.name,
		"an absolute path":            "/ca/history/" + s.name,
		"the name with a back slash":  s.name + `\`,
		"a temporary name":            ".rt-0123456789a",
		"the prefix of the temporary": ".rt-",
		"the history folder":          "history",
		"a name that is not there":    "20260101T000000Z-apply",
		"the name in upper case":      strings.ToUpper(s.name),
		"the name and a space":        s.name + " ",
		"the name and a line feed":    s.name + "\n",
		"an escape sequence":          "\x1b[31m" + s.name,
		"a bidirectional control":     qwU(0x202e) + s.name,
		"a null byte":                 s.name + "\x00",
		"a name that is not UTF-8":    "\xff\xfe",
		"a very long name":            strings.Repeat("a", 5000),
		"the plan file":               s.name + "/plan.json",
	}
	for what, name := range names {
		t.Run(what, func(t *testing.T) {
			w := qwNewWorld(t, s.tree)
			// a temporary folder of a cut writer that holds a copy of the files, which every reader of the history skips
			if err := os.MkdirAll(filepath.Join(w.bundle(), "history", ".rt-0123456789a"), 0o755); err != nil {
				t.Fatal(err)
			}
			for _, f := range []string{"attempt.json", "plan.json", "births.jsonl", "signatures.jsonl"} {
				if err := os.WriteFile(filepath.Join(w.bundle(), "history", ".rt-0123456789a", f), qwRead(t, filepath.Join(w.bundle(), "history", s.name, f)), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			before := w.list()
			got, res := qwOutcome(t, w, name, s.plan)
			if got != "refused:[no-attempt]" {
				t.Errorf("%s: %s", got, res.stderr)
			}
			if !qwPrintable(res.stderr) || !qwPrintable(res.stdout) {
				t.Errorf("the output is not printable ASCII: %q", res.stderr)
			}
			qwSame(t, "a name that is not the ceremony", before, w.list())
			if st := qwCLI(t, qwCall{}, "--dir", w.bundle(), "status"); st.code != cli.ExitCritical || !strings.Contains(st.stdout, "critical: attempt "+s.name+": ") {
				t.Errorf("status after the refusal: (%d) %s", st.code, st.stdout)
			}
		})
	}
	t.Run("the folder of a closing record is not an attempt", func(t *testing.T) {
		w := qwNewWorld(t, s.tree)
		if got, res := qwOutcome(t, w, s.name, s.plan); got != "ok" {
			t.Fatalf("%s: %s", got, res.stderr)
		}
		folder := qwClosings(t, w.bundle())[0]
		before := w.list()
		got, res := qwOutcome(t, w, folder, s.plan)
		if got != "refused:[no-attempt]" || !strings.Contains(res.stderr, "holds no attempt") {
			t.Errorf("%s: %s", got, res.stderr)
		}
		qwSame(t, "the name of a closing folder", before, w.list())
	})
}
