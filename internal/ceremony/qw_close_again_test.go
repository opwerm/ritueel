package ceremony_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/cli"
)

// H, one step more: where the words of a stop and of close promise "run ritueel apply again in this bundle with a fresh key directory", it is done.

// qwPipe gives lines to a descriptor and returns its number; the command closes the file.
func qwPipe(t testing.TB, lines ...string) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteString(strings.Join(lines, "\n") + "\n"); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	t.Cleanup(func() { _ = r.Close() })
	return strconv.Itoa(int(r.Fd()))
}

// qwNewPlan makes the plan of the bundle of the world, in the form of --output json, and returns its path in the bundle and its digest.
func qwNewPlan(t *testing.T, w *qwWorld) (string, string) {
	t.Helper()
	res := qwCLI(t, qwCall{}, "--dir", w.bundle(), "--output", "json", "apply", "--plan-only", "--import", filepath.Join(w.root, "export", "key.asc"))
	if res.code != cli.ExitOK {
		t.Fatalf("a new plan after the close: (%d) %s", res.code, res.stderr)
	}
	p, _ := qwDecode(t, res.stdout)["plan"].(map[string]any)
	path, _ := p["path"].(string)
	sha, _ := p["sha256"].(string)
	if path == "" || len(sha) != 64 {
		t.Fatalf("the plan: %v", p)
	}
	return path, sha
}

// A new plan is made after the close of a stop whose words promise it, for the stops of every kind that the kit reaches; only the plan, which writes
// the plan folder and nothing else.
func TestQwAWholeNewPlanIsMadeInThisBundleAfterTheCloseOfEveryStopWhoseWordsPromiseIt(t *testing.T) {
	made := 0
	for _, s := range qwAllStops(t) {
		if !s.attempt || s.set || !strings.Contains(s.text, "run ritueel apply again in this bundle with a fresh key directory") {
			continue
		}
		t.Run(s.what, func(t *testing.T) {
			w := qwNewWorld(t, s.tree)
			if got, res := qwOutcome(t, w, s.name, s.plan); got != "ok" || !qwHasLine(res.stderr, qwWordsAgainHere) {
				t.Fatalf("%s\n%s", got, res.stderr)
			}
			before := w.list()
			path, _ := qwNewPlan(t, w)
			added := qwAdded(before, w.list())
			if len(added) == 0 || !strings.HasPrefix(added[0], "run/ca/history/") || !strings.Contains(path, "history/") {
				t.Errorf("the plan added %v", added)
			}
			for _, a := range added {
				if !strings.HasPrefix(a, "run/ca/history/") {
					t.Errorf("a new plan wrote %s", a)
				}
			}
			if h := qwCLI(t, qwCall{}, "--dir", w.bundle(), "check", "history"); h.code != cli.ExitOK {
				t.Errorf("check history after the new plan: (%d) %s", h.code, h.stderr)
			}
			made++
		})
	}
	if made < 10 {
		t.Errorf("only %d stops promised a new apply", made)
	}
}

// The whole of it for a stop that left key files in the key directory: after the close, a new plan, and apply with a fresh key directory goes through,
// while apply with the key directory of the stopped run is refused and writes nothing.
func TestQwAfterTheCloseApplyIsRunAgainWithAFreshKeyDirectoryAndNotWithTheOldOne(t *testing.T) {
	base := qsBaselineOf(t, true)
	at := 0
	for i, d := range base.writes {
		if strings.HasPrefix(d, "create history/") && strings.Contains(d, "/.rt-") && i > 15 {
			at = i + 1
			break
		}
	}
	if at == 0 {
		t.Fatalf("no write of the temporary file of the transcript in %v", base.writes)
	}
	w := qsWNew(t, true, true, true)
	w.fsst.kind, w.fsst.at, w.fsst.err = "write", at, errors.New("test: the write was cut")
	if _, err := w.run(); err == nil {
		t.Fatal("the run was not stopped")
	}
	s := qwTake(w, "the run with the real store, cut before the transcript", errors.New("stop"))
	if !s.attempt || s.set {
		t.Fatalf("the stop: %+v", s.disk)
	}
	world := qwNewWorld(t, s.tree)
	oldKeys := filepath.Join(world.root, "keys")
	if ents, err := os.ReadDir(oldKeys); err != nil || len(ents) == 0 {
		t.Fatalf("the key directory of the stopped run holds nothing: %v %v", ents, err)
	}
	if res := qwClose(t, world.root, s.name, s.plan, "the test"); res.code != cli.ExitOK || !qwHasLine(res.stderr, qwWordsAgainHere) {
		t.Fatalf("close: (%d) %s", res.code, res.stderr)
	}
	path, sha := qwNewPlan(t, world)
	export := filepath.Join(world.root, "export", "key.asc")
	apply := func(keys string) qwOut {
		return qwCLI(t, qwCall{}, "--dir", world.bundle(), "--output", "json", "apply", path, "--import", export, "--key-dir", keys, "--confirm", sha, "--passphrase-fd", qwPipe(t, mgExportPass, mgNewPass))
	}
	// the key directory of the stopped run: refused, and nothing is written anywhere
	before := qwList(t, world.base)
	res := apply(oldKeys)
	if res.code == cli.ExitOK {
		t.Fatalf("apply went through with the key directory of the stopped run: %s", res.stderr)
	}
	if o := qwDecode(t, res.stdout); res.code != cli.ExitBackend || fmt.Sprint(o["reasons"]) != "[key-exists]" || !strings.HasSuffix(strings.TrimSpace(res.stderr), "nothing was written") {
		t.Errorf("apply with the key directory of the stopped run: (%d) %v %s", res.code, o["reasons"], res.stderr)
	}
	qwSame(t, "apply with the old key directory", before, qwList(t, world.base))
	// a fresh key directory: it goes through
	fresh := filepath.Join(world.base, "fresh-keys")
	if err := os.Mkdir(fresh, 0o700); err != nil {
		t.Fatal(err)
	}
	res = apply(fresh)
	if res.code != cli.ExitOK {
		t.Fatalf("apply with a fresh key directory: (%d) %s", res.code, res.stderr)
	}
	if h := qwCLI(t, qwCall{}, "--dir", world.bundle(), "check", "history"); h.code != cli.ExitOK || !strings.HasPrefix(h.stdout, "history: 2 ceremony records") || h.stderr != "" {
		t.Errorf("check history: (%d) %s %s", h.code, h.stdout, h.stderr)
	}
	if st := qwCLI(t, qwCall{}, "--dir", world.bundle(), "status"); st.code != cli.ExitOK || strings.Contains(st.stdout, "critical") || !strings.Contains(st.stdout, "closed attempt: "+s.name) || !strings.Contains(st.stdout, "key A: software key") {
		t.Errorf("status after the second adoption: (%d) %s", st.code, st.stdout)
	}
}
