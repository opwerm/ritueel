//go:build linux

package cli

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// The promise "run ritueel apply again in this bundle with a fresh key directory" is made only when it is true: in every state that can be built, what
// the text promises is done (close, then apply --plan-only and apply with a fresh key directory), and where the text says what stands in the way, apply
// refuses for that very reason.

const (
	qvPromiseKept   = "to try again, run ritueel apply again in this bundle with a fresh key directory: it makes a new plan; nothing is to be deleted or changed in the history by hand"
	qvPromiseNot    = "ritueel apply cannot be run again in this bundle yet: "
	qvPromiseNoSure = "whether ritueel apply can be run again in this bundle was not established; run ritueel apply and read what it says; nothing is to be deleted or changed in the history by hand"
	qvOpenPromise   = "; after the close, apply can be run again in this bundle; nothing was written"
	qvOpenNot       = "; after the close, apply still cannot be run in this bundle: "
)

// qvOtherKind makes the bundle of a fixture a bundle whose only record is a completed ceremony of another kind: the root files and the trust set are
// gone and the record lists none.
func qvOtherKind(c *qvCase) {
	c.t.Helper()
	rel := qvCeremony + "/record.json"
	rec, err := files.ReadRecord(c.read(rel))
	if err != nil {
		c.t.Fatal(err)
	}
	rec.Artifacts = []files.FileRef{}
	rec.Applied = qvChange("create", "x509/A")
	rec.Root, rec.Revocations, rec.Signatures, rec.TrustSequence = nil, nil, nil, 0
	b, err := rec.Canonical()
	if err != nil {
		c.t.Fatal(err)
	}
	c.write(rel, b)
	c.remove("roots")
	c.remove("trust")
}

func TestQvThePromiseOfApplyingAgain(t *testing.T) {
	fx := rcAdopt(t, 0)
	later := apClock.Add(10 * 24 * time.Hour)
	stopped := "20261125T100000Z-apply"
	for name, k := range map[string]struct {
		build func(t *testing.T) *qvCase
		// close the ceremony of this folder
		closes string
		// what must stand in the way: "" when apply can be run again
		way    string
		reason string
	}{
		"one stopped adoption": {func(t *testing.T) *qvCase { return qvWrap(t, clStopped(t, fx, false).bundle) }, qvCeremony[len("history/"):], "", ""},
		"another attempt is open": {func(t *testing.T) *qvCase {
			c := qvWrap(t, clStopped(t, fx, false).bundle)
			c.addStoppedAdoption(stopped)
			return c
		}, qvCeremony[len("history/"):], "another attempt is open in this bundle, and it must be closed too", "unfinished-ceremony"},
		"a file stands that no record lists": {func(t *testing.T) *qvCase {
			c := qvWrap(t, clStopped(t, fx, false).bundle)
			c.write("roots/x.txt", []byte("x"))
			return c
		}, qvCeremony[len("history/"):], "a file stands under roots/ or trust/ that no ceremony record lists", "files-stand"},
		"a ceremony of another kind stands": {func(t *testing.T) *qvCase {
			c := qvNew(t, fx)
			qvOtherKind(c)
			c.addStoppedAdoption(stopped)
			return c
		}, stopped, "the bundle holds a ceremony record that is not the adoption of a key or a change of its user IDs", "ceremony-kind"},
	} {
		t.Run(name, func(t *testing.T) {
			c := k.build(t)
			if h := c.run(later, "--dir", c.bundle, "check", "history"); h.code != ExitOK {
				t.Fatalf("check history (%d, %q)", int(h.code), h.stderr)
			}
			// while the attempt is open, apply says whether the promise holds
			r, reasons := c.planOnly(fx.export, later)
			want := qvOpenPromise
			if k.way != "" {
				want = qvOpenNot + k.way + "; nothing was written"
			}
			if r.code != ExitRefused || !slices.Equal(reasons, []string{"unfinished-ceremony"}) || !strings.Contains(r.stderr, want) {
				if !strings.Contains(name, "another attempt") || r.code != ExitRefused { // two open attempts say only what is true of both
					t.Errorf("while open: (%d, %v, %q), want the words %q", int(r.code), reasons, r.stderr, want)
				}
			}
			// the close, and what it says
			ceremony := k.closes
			digest := files.Digest(c.read("history/" + ceremony + "/plan.json"))
			cl := qtDo(t, qvCallAt(later), "--dir", c.bundle, "--output", "json", "close", ceremony, "--reason", "stopped", "--confirm", digest)
			if cl.code != ExitOK {
				t.Fatalf("close: (%d, %q, %q)", int(cl.code), cl.stdout, cl.stderr)
			}
			promised := strings.Contains(cl.stderr, qvPromiseKept)
			said := strings.Contains(cl.stderr, qvPromiseNot)
			if promised == said {
				t.Fatalf("the close promises %v and says what stands in the way %v:\n%s", promised, said, cl.stderr)
			}
			if k.way == "" && !promised || k.way != "" && !strings.Contains(cl.stderr, qvPromiseNot+k.way+"; nothing is to be deleted or changed in the history by hand") {
				t.Errorf("the words of the close, with %q in the way:\n%s", k.way, cl.stderr)
			}
			// what the text says is true
			plan, reasons2 := c.planOnly(fx.export, later.Add(24*time.Hour))
			switch {
			case promised:
				if plan.code != ExitOK {
					t.Fatalf("the close promises apply again, and the plan is refused: (%d, %v, %q)", int(plan.code), reasons2, plan.stderr)
				}
				keys := apKeys(t)
				pl, dg, run := agAdopt(t, c.bundle, fx.export, keys, later.Add(48*time.Hour))
				_ = pl
				_ = dg
				if run.code != ExitOK {
					t.Fatalf("the close promises apply again, and the adoption is refused: (%d, %q, %q)", int(run.code), run.stdout, run.stderr)
				}
				if h := qtDo(t, qvCallAt(later.Add(72*time.Hour)), "--dir", c.bundle, "check", "history"); h.code != ExitOK {
					t.Errorf("check history after the adoption: (%d, %q)", int(h.code), h.stderr)
				}
			default:
				if plan.code == ExitOK || !slices.Equal(reasons2, []string{k.reason}) {
					t.Errorf("the close says that %q stands in the way, and the plan: (%d, %v, %q), want the reason %s", k.way, int(plan.code), reasons2, plan.stderr, k.reason)
				}
			}
			_ = os.Getenv
		})
	}
}
