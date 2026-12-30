//go:build linux

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A certificate root through the command: its plan, its birth at a terminal, status in words and as a JSON object, and its renewal with two
// touches. Nothing on the way speaks of an OpenPGP key.
func TestACertificateRootThroughTheCommandLives(t *testing.T) {
	k := coNew(t)
	coEdit(t, k.dir, "ritueel.yaml", "release_address: release@example.org\n", "certificate_only: true\n")
	if err := os.Remove(filepath.Join(k.dir, "want", "roots", "openpgp.yaml")); err != nil {
		t.Fatal(err)
	}
	says := func(what, text string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(text, w) {
				t.Errorf("%s has no %q:\n%s", what, w, text)
			}
		}
		for _, w := range []string{"OpenPGP", "keyring.gpg", "revocation file"} {
			if strings.Contains(text, w) {
				t.Errorf("%s says %q:\n%s", what, w, text)
			}
		}
	}

	path, digest := k.plan()
	r, shown := k.atTerminal("apply", path, "--confirm", digest, "--revocation-dir", k.revDir)
	if r.code != ExitOK {
		t.Fatalf("the birth: (%d, %q, %q)", int(r.code), shown, r.stdout)
	}
	says("the birth", shown+r.stdout, "a certificate root only", "you compare the SHA-256 of the public keys", "removal authorisations")
	k.m.k.c.now = k.m.k.c.now.AddDate(0, 1, 0)
	st := k.do(nil, "status")
	if st.code != ExitOK {
		t.Fatalf("status: (%d, %q)", int(st.code), st.stderr)
	}
	says("status", st.stdout+st.stderr, "a certificate root only: it has no GPG release key", "root key A, on the card root-a: X.509 pin ", "  certificate ends ", nothingDueLine)
	roots, _ := apObject(t, k.do(nil, "--output", "json", "status").stdout)["roots"].([]any)
	if len(roots) != 2 {
		t.Fatalf("%v", roots)
	}
	for _, root := range roots {
		if _, ok := root.(map[string]any)["openpgp_fingerprint"]; ok {
			t.Errorf("%v", root)
		}
	}

	k.m.k.c.now = k.m.k.c.now.AddDate(0, 9, 0)
	path, digest = k.plan()
	renewed := k.do(crTerm(rcaPIN), "apply", path, "--confirm", digest)
	if renewed.code != ExitOK {
		t.Fatalf("the renewal: (%d, %q, %q)", int(renewed.code), renewed.stdout, renewed.stderr)
	}
	says("the renewal", renewed.stdout+renewed.stderr, "touch 2 of 2")
	if h := k.do(nil, "check", "history"); h.code != ExitOK {
		t.Errorf("check history: (%d, %q)", int(h.code), h.stderr)
	}
}
