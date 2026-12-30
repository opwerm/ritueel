//go:build linux

package cli

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// One command that writes works in a bundle at a time. The names hold BundleInUse, the helpers start with bk.

// bkRun runs a command on the bundle at a terminal that gives no line, and returns how often the terminal was asked.
func bkRun(c *acCase, args ...string) (result, int) {
	c.t.Helper()
	c.now = c.now.Add(time.Second)
	term := crTerm()
	r := adRun(c.t, func(e *Env) {
		e.Now = func() time.Time { return c.now }
		e.Terminal = term
	}, append([]string{"--dir", c.bundle, "--output", "json"}, args...)...)
	return r, term.asked
}

// bkHold holds the bundle as another program does, until the returned function is called.
func bkHold(c *acCase) (letGo func()) {
	c.t.Helper()
	w, err := next.OpenToWrite(c.bundle)
	if err != nil {
		c.t.Fatal(err)
	}
	c.t.Cleanup(func() { _ = w.Close() })
	return func() {
		if err := w.Close(); err != nil {
			c.t.Fatal(err)
		}
	}
}

func TestABundleInUseRefusesEveryCommandThatWrites(t *testing.T) {
	c := acNew(t, acAdopt(t, exporttest.P384))
	bkHold(c)
	digest := strings.Repeat("0", 64)
	material := rvFile(t, []byte("not read before the bundle is held\n"))
	for name, args := range map[string][]string{
		"apply":             {"apply", "--key-dir", c.keys},
		"apply, no key dir": {"apply"},
		"a saved plan":      {"apply", c.fx.plan, "--key-dir", c.keys, "--confirm", digest},
		"apply --plan-only": {"apply", "--plan-only"},
		"close":             {"close", filepath.Base(filepath.Dir(c.fx.plan)), "--reason", "it stopped", "--confirm", digest},
		"revoke KEY":        {"revoke", "B", "--reason", "compromised", "--material", material},
		"revoke --card":     {"revoke", "--card", "day", "--reason", "compromised", "--key-dir", c.keys},
		"check restore":     {"check", "restore", "--key-dir", c.keys, "--passphrase-fd", adPipe(t, adNewPass)},
	} {
		t.Run(name, func(t *testing.T) {
			bundle, keys := hbTree(t, c.bundle), hbTree(t, c.keys)
			r, asked := bkRun(c, args...)
			if r.code != ExitRefused || !strings.Contains(r.stderr, "another ritueel works in this bundle") || !strings.Contains(r.stderr, "nothing was changed") {
				t.Errorf("(%d, %q)", int(r.code), r.stderr)
			}
			reasons, _ := apObject(t, r.stdout)["reasons"].([]any)
			if !slices.Equal(reasons, []any{next.ReasonBundleInUse}) {
				t.Errorf("the reasons: %v", reasons)
			}
			if asked != 0 {
				t.Errorf("%d questions were asked", asked)
			}
			if name == "check restore" && !strings.Contains(r.stderr, keepOriginal) {
				t.Errorf("the advice of a check that did not run is missing: %q", r.stderr)
			}
			hbSameTree(t, bundle, hbTree(t, c.bundle))
			hbSameTree(t, keys, hbTree(t, c.keys))
		})
	}
}

func TestABundleInUseIsReadAsBefore(t *testing.T) {
	c := acNew(t, acAdopt(t, exporttest.P384))
	letGo := bkHold(c)
	for _, args := range [][]string{{"status"}, {"check", "history"}} {
		held, _ := bkRun(c, args...)
		if held.code == ExitRefused || held.code == ExitUsage || strings.Contains(held.stderr, "another ritueel") {
			t.Errorf("%v: (%d, %q)", args, int(held.code), held.stderr)
		}
	}
	before := hbTree(t, c.bundle)
	// the lock is no file of the bundle, held or not
	letGo()
	hbSameTree(t, before, hbTree(t, c.bundle))
	if r, _ := bkRun(c, "check", "restore", "--key-dir", c.keys, "--passphrase-fd", adPipe(t, adNewPass)); !strings.Contains(r.stderr, "nothing wrong was found") {
		t.Errorf("after the other program ended: (%d, %q)", int(r.code), r.stderr)
	}
	if r, _ := bkRun(c, "apply", "--plan-only"); r.code != ExitOK {
		t.Errorf("a command after a command: (%d, %q)", int(r.code), r.stderr)
	}
}
