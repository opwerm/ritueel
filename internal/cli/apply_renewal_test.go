package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// With nothing else to apply, a due renewal is planned by apply --plan-only and run by nothing: apply and apply PLAN
// stop before anything is written or asked. With another change, --plan-only plans that change as before.
func TestADueRenewalThroughTheCommandIsPlannedAndNotRun(t *testing.T) {
	m, k := pkNew(t)
	c := m.k.c
	// nothing is due but the certification of the standby, which was made at the birth and ends 13 months later
	c.now = c.now.AddDate(0, 11, 0).Truncate(time.Second)
	folders := func() int {
		t.Helper()
		ents, err := os.ReadDir(filepath.Join(c.bundle, "history"))
		if err != nil {
			t.Fatal(err)
		}
		return len(ents)
	}
	// the delegation of pkNew is due too: the plan is the plan of its subkey, as before
	path, _ := pkPlan(c, k)
	plan, err := os.ReadFile(filepath.Join(c.bundle, path))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(plan), `"renewal"`) {
		t.Fatalf("a renewal took the place of another change: %s", plan)
	}
	if err := os.Remove(filepath.Join(c.bundle, "want", "delegations", "daily.yaml")); err != nil {
		t.Fatal(err)
	}
	before, opens := folders(), k.opens
	term := crTerm()
	r := crDo(c, k, term, m.root, "apply")
	if r.code != ExitRefused || !strings.Contains(r.stderr, "cannot run it yet") {
		t.Fatalf("apply: (%d, %q)", int(r.code), r.stderr)
	}
	if term.asked != 0 || k.opens != opens || folders() != before {
		t.Errorf("the stop asked %d times, opened %d cards, left %d folders of %d", term.asked, k.opens-opens, folders(), before)
	}

	c.now = c.now.Add(time.Second)
	path, digest := pkPlan(c, k)
	plan, err = os.ReadFile(filepath.Join(c.bundle, path))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(plan), `"renewal"`) {
		t.Fatalf("not the plan of a renewal: %s", plan)
	}
	r = crDo(c, k, term, m.root, "apply", path, "--confirm", digest)
	if r.code != ExitRefused || !strings.Contains(r.stderr, "cannot run a renewal yet") {
		t.Fatalf("apply of the plan: (%d, %q)", int(r.code), r.stderr)
	}
	for _, name := range []string{files.AttemptFile, files.RecordFile} {
		if _, err := os.Stat(filepath.Join(c.bundle, filepath.Dir(path), name)); err == nil {
			t.Errorf("the refused run wrote %s", name)
		}
	}
	if term.asked != 0 || k.opens != opens {
		t.Errorf("asked %d times, opened %d cards", term.asked, k.opens-opens)
	}
}
