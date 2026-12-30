//go:build linux

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/requesttest"
)

// A plain request through the command: the words of the plan name what the person compares, and a proof that comes after the plan stops the run
// before a touch.
func TestACompanyRootThroughTheCommandSignsAPlainRequest(t *testing.T) {
	k := coNew(t)
	path, digest := k.plan()
	if r, shown := k.atTerminal("apply", path, "--confirm", digest, "--revocation-dir", k.revDir); r.code != ExitOK {
		t.Fatalf("the birth: (%d, %q, %q)", int(r.code), shown, r.stdout)
	}
	k.m.k.c.now = k.m.k.c.now.AddDate(0, 3, 0)
	requesttest.NewPlain(t, "mesh").Write(t, k.dir, "x509", "mesh.example.org")

	coEdit(t, k.dir, "want/delegations/mesh.yaml", "plain_request: true\ncertificates_for: both\n", "")
	if r := k.do(nil, "apply", "--plan-only"); r.code != ExitRefused || !strings.Contains(r.stderr, "plain_request: true") {
		t.Errorf("a request without a proof that nobody allowed: (%d, %q)", int(r.code), r.stderr)
	}
	coEdit(t, k.dir, "want/delegations/mesh.yaml", "root: x509\n", "root: x509\nplain_request: true\ncertificates_for: servers\n")

	saved, sum := k.plan()
	proof := filepath.Join(k.dir, "requests/mesh/mesh.proof.json")
	if err := os.WriteFile(proof, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := k.do(crTerm(rcaPIN), "apply", saved, "--confirm", sum); r.code == ExitOK || strings.Contains(r.stderr, "touch 1 of") {
		t.Errorf("a proof that came after the plan: (%d, %q)", int(r.code), r.stderr)
	}
	if err := os.Remove(proof); err != nil {
		t.Fatal(err)
	}
	r := k.do(crTerm(rcaPIN), "apply", saved, "--confirm", sum)
	if r.code != ExitOK {
		t.Fatalf("the intermediate: (%d, %q, %q)", int(r.code), r.stdout, r.stderr)
	}
	for _, want := range []string{"ritueel cannot check where this key lives.", "which some programs show as subject_key_id: ", "its certificates are for servers", "touch 5 of 5", "requests/mesh/mesh.cert.pem"} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("no %q in %q", want, r.stderr)
		}
	}
	k.m.k.c.now = k.m.k.c.now.Add(1e9)
	if h := k.do(nil, "check", "history"); h.code != ExitOK {
		t.Errorf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	if h := k.do(nil, "status"); h.code != ExitOK || h.stdout == "" {
		t.Errorf("status: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	if h := k.do(nil, "apply"); h.code != ExitOK || !strings.Contains(h.stdout, "nothing to apply") {
		t.Errorf("after the intermediate: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
}

// An intermediate from a request with a proof through the command, after the birth of the root through the command.
func TestACompanyRootThroughTheCommandSignsAnIntermediate(t *testing.T) {
	k := coNew(t)
	path, digest := k.plan()
	if r, shown := k.atTerminal("apply", path, "--confirm", digest, "--revocation-dir", k.revDir); r.code != ExitOK {
		t.Fatalf("the birth: (%d, %q, %q)", int(r.code), shown, r.stdout)
	}
	k.m.k.c.now = k.m.k.c.now.AddDate(0, 3, 0)
	coEdit(t, k.dir, "ritueel.yaml", "stores: [piv,", "stores: [software, piv,")
	requesttest.New(t, "mesh", "mesh.example.org").Write(t, k.dir, "x509", "mesh.example.org")

	for _, flag := range []string{"--key-dir", "--import"} {
		if r := k.do(nil, "apply", "--plan-only", flag, t.TempDir()); r.code != ExitUsage {
			t.Errorf("%s: (%d, %q)", flag, int(r.code), r.stderr)
		}
	}
	saved, sum := k.plan()
	csr := filepath.Join(k.dir, "requests/mesh/mesh.csr.pem")
	asked, err := os.ReadFile(csr)
	if err != nil {
		t.Fatal(err)
	}
	put := func(data []byte) {
		if err := os.WriteFile(csr, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put(append([]byte("\n"), asked...))
	if r := k.do(crTerm(rcaPIN), "apply", saved, "--confirm", sum); r.code == ExitOK || strings.Contains(r.stderr, "touch 1 of") {
		t.Errorf("a request that changed after the plan: (%d, %q)", int(r.code), r.stderr)
	}
	put(asked)

	r := k.do(crTerm(rcaPIN), "apply", saved, "--confirm", sum)
	if r.code != ExitOK {
		t.Fatalf("the intermediate: (%d, %q, %q)", int(r.code), r.stdout, r.stderr)
	}
	for _, want := range []string{"touch 5 of 5", "ceremony " + filepath.Base(filepath.Dir(saved)) + " is recorded", "requests/mesh/mesh.cert.pem"} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("no %q in %q", want, r.stderr)
		}
	}
	if strings.Contains(r.stderr, rcaPIN) || strings.Contains(r.stdout, rcaPIN) {
		t.Error("the PIN was shown")
	}
	k.m.k.c.now = k.m.k.c.now.Add(1e9)
	if h := k.do(nil, "check", "history"); h.code != ExitOK {
		t.Errorf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	if h := k.do(nil, "status"); strings.Contains(h.stderr, "panic") || h.stdout == "" {
		t.Errorf("status: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
	if h := k.do(nil, "apply"); h.code != ExitOK || !strings.Contains(h.stdout, "nothing to apply") {
		t.Errorf("after the intermediate: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
}
