//go:build linux

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The reverse: a healthy bundle that must not be refused for good. After a close, with each kind of leftover that a stopped run really leaves, an
// adoption goes through; the key directory of the stopped run is refused, a fresh one is accepted, and one inside the bundle is refused as before.

func TestQvAHealthyBundleIsNotRefusedForGood(t *testing.T) {
	fx := rcAdopt(t, 0)
	leftovers := map[string]func(c *qvCase){
		"empty folders of the root and of the trust sets": func(c *qvCase) {
			for _, d := range []string{"roots/A", "trust"} {
				if err := os.MkdirAll(c.path(d), 0o755); err != nil {
					t.Fatal(err)
				}
			}
		},
		"temporary names of the writer": func(c *qvCase) {
			c.write("roots/A/.rt-root.json-1234", []byte("half"))
			c.write("trust/.rt-1-abcd1234/x.pgp", []byte("half"))
			c.write("roots/.rt-A", []byte("half"))
		},
		"a folder of the root of another label, empty": func(c *qvCase) {
			if err := os.MkdirAll(c.path("roots/B"), 0o755); err != nil {
				t.Fatal(err)
			}
		},
		"a folder of another label with only temporary names": func(c *qvCase) { c.write("roots/B/.rt-root.json-1", []byte("half")) },
		"nothing but the old plan folder":                     func(c *qvCase) {},
	}
	for name, leave := range leftovers {
		t.Run(name, func(t *testing.T) {
			rc := clStopped(t, fx, false)
			ceremony := clName(t, rc)
			c := qvWrap(t, rc.bundle)
			leave(c)
			if cl := qtDo(t, qvCallAt(apClock.Add(48*time.Hour)), "--dir", c.bundle, "--output", "json", "close", ceremony, "--reason", "the run was stopped", "--confirm", fx.planDigest); cl.code != ExitOK {
				t.Fatalf("close: (%d, %q)", int(cl.code), cl.stderr)
			}
			now := apClock.Add(72 * time.Hour)
			p := apPlanOnly(t, now, c.bundle, "--import", fx.export, "--output", "json")
			if p.code != ExitOK {
				t.Fatalf("the plan after the close: (%d, %q)", int(p.code), p.stderr)
			}
			po := apObject(t, p.stdout)["plan"].(map[string]any)
			plan, digest := po["path"].(string), po["sha256"].(string)
			// the key directory of the stopped run (it holds the files of a run) is refused, and nothing is written
			l := &qvLife{t: t, bundle: c.bundle, pass: adNewPass}
			before := rcBundleListing(t, c.bundle)
			usedKeys := rcCopyDir(t, fx.keys)
			used := adRun(t, func(e *Env) { e.Now = func() time.Time { return now } }, "--dir", c.bundle, "--output", "json", "apply", plan, "--import", fx.export,
				"--key-dir", usedKeys, "--confirm", digest, "--passphrase-fd", adPipe(t, "", adNewPass))
			if used.code != ExitBackend || !strings.Contains(used.stdout, "key-exists") {
				t.Errorf("the key directory of the stopped run: (%d, %q)", int(used.code), used.stdout)
			}
			crqSame(t, "a used key directory writes nothing", before, rcBundleListing(t, c.bundle))
			// a key directory inside the bundle is refused, as it was before this cut
			inside := filepath.Join(c.bundle, "keys-inside")
			if err := os.Mkdir(inside, 0o700); err != nil {
				t.Fatal(err)
			}
			in := adRun(t, func(e *Env) { e.Now = func() time.Time { return now } }, "--dir", c.bundle, "--output", "json", "apply", plan, "--import", fx.export,
				"--key-dir", inside, "--confirm", digest, "--passphrase-fd", adPipe(t, "", adNewPass))
			if in.code == ExitOK {
				t.Errorf("a key directory inside the bundle was accepted: (%d, %q)", int(in.code), in.stdout)
			}
			t.Logf("a key directory inside the bundle: (%d) %.300s", int(in.code), in.stderr)
			if err := os.Remove(inside); err != nil {
				t.Fatal(err)
			}
			// a fresh key directory: the adoption goes through, and everything that is checked after an adoption holds
			fresh := apKeys(t)
			run := adRun(t, func(e *Env) { e.Now = func() time.Time { return now } }, "--dir", c.bundle, "--output", "json", "apply", plan, "--import", fx.export,
				"--key-dir", fresh, "--confirm", digest, "--passphrase-fd", adPipe(t, "", adNewPass))
			qvVerifyAdopted(t, l, run, fresh, now, 1, fx.fingerprint)
		})
	}
}

// rcCopyDir copies a folder into a new one under the test's temporary folder and returns it.
func rcCopyDir(t *testing.T, src string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "copy")
	rcCopyTree(t, src, dst)
	return dst
}

// A stopped adoption under one label, closed, the wanted label changed, and an adoption again with a fresh key directory: the empty folder of the old label
// is no file of the bundle, so everything is clean; a file put into it makes the state of the key not verified.
func TestQvTheLabelChangesAfterAStopAndTheOldFolderIsHarmless(t *testing.T) {
	fx := rcAdopt(t, 0)
	rc := clStopped(t, fx, false)
	ceremony := clName(t, rc)
	c := qvWrap(t, rc.bundle)
	if err := os.MkdirAll(c.path("roots/A"), 0o755); err != nil { // the stopped run made the folder and wrote no file
		t.Fatal(err)
	}
	if cl := qtDo(t, qvCallAt(apClock.Add(48*time.Hour)), "--dir", c.bundle, "--output", "json", "close", ceremony, "--reason", "the run was stopped", "--confirm", fx.planDigest); cl.code != ExitOK {
		t.Fatalf("close: (%d, %q)", int(cl.code), cl.stderr)
	}
	wanted := c.read("want/roots/openpgp.yaml")
	changed := strings.Replace(string(wanted), "label: A", "label: B", 1)
	if changed == string(wanted) {
		t.Fatal("the wanted file has no label A")
	}
	c.write("want/roots/openpgp.yaml", []byte(changed))
	now := apClock.Add(72 * time.Hour)
	fresh := apKeys(t)
	_, _, run := agAdopt(t, c.bundle, fx.export, fresh, now)
	l := &qvLife{t: t, bundle: c.bundle, pass: adNewPass}
	// the adoption is of the label B, and what is checked after an adoption holds
	if run.code != ExitOK {
		t.Fatalf("the adoption: (%d, %q, %q)", int(run.code), run.stdout, run.stderr)
	}
	if _, err := os.Stat(c.path("roots/B/root.json")); err != nil {
		t.Fatalf("no root file of the label B: %v", err)
	}
	// the adoption's own check of the history ran in the run; the checks of a person follow, with the restore check of a copy
	qvVerifyAdoptedLabel(t, l, run, fresh, now, 1, fx.fingerprint, "B")
	// a file in the folder of the old label: the state of the key is not verified
	c.write("roots/A/note.txt", []byte("x"))
	s := c.status(now.Add(24 * time.Hour))
	if s.Code != 12 || strings.Join(s.names(), "|") != "critical root key-state-not-verified" || s.showsKey(fx.fingerprint) {
		t.Errorf("status (%d) %v", s.Code, s.names())
	}
}
