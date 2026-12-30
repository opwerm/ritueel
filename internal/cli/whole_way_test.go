//go:build linux

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestTheWholeWayOfAnIntermediate is the middle of a run with the real programs (tools/plainrequests/whole.sh): it signs the plain requests
// that another program made, with a company's root on two simulated root cards and test keys, and leaves the answers for that program to install.
// It does nothing unless the script names the folder.
//
// The folder holds requests/NAME.csr.pem. The test writes answers/NAME.cert.pem, root.pem and ritueel.log beside it.
func TestTheWholeWayOfAnIntermediate(t *testing.T) {
	dir := os.Getenv("RITUEEL_WHOLE_WAY")
	if dir == "" {
		t.Skip("only tools/plainrequests/whole.sh runs this")
	}
	found, err := filepath.Glob(filepath.Join(dir, "requests", "*.csr.pem"))
	if err != nil || len(found) == 0 {
		t.Fatalf("no request in %s: %v", dir, err)
	}
	read := func(path string) []byte {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	write := func(path string, data []byte) {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	k := coNew(t)
	path, digest := k.plan()
	if r, shown := k.atTerminal("apply", path, "--confirm", digest, "--revocation-dir", k.revDir); r.code != ExitOK {
		t.Fatalf("the birth: (%d, %q, %q)", int(r.code), shown, r.stdout)
	}
	// The other program uses the clock of this computer, so the root signs at that time.
	if now := time.Now().UTC(); now.After(k.m.k.c.now) {
		k.m.k.c.now = now.Add(-time.Minute)
	}

	log := &strings.Builder{}
	for _, request := range found {
		name := strings.TrimSuffix(filepath.Base(request), ".csr.pem")
		write(filepath.Join(k.dir, "requests", name, name+".csr.pem"), read(request))
		coEdit(t, k.dir, "want/delegations/"+name+".yaml", "",
			"version: 1\ntype: x509-intermediate\nroot: x509\nplain_request: true\ncertificates_for: servers\npermitted_dns_names: [example.org]\n")
		saved, sum := k.plan()
		// The two roots sign in turns, and each simulated card has its own PIN. The plan says which card signs.
		words := read(filepath.Join(k.dir, filepath.FromSlash(saved)))
		pin := rcaPIN
		if strings.Contains(string(words), `"card": "root-b"`) || strings.Contains(string(words), `"card":"root-b"`) {
			pin = mkbPIN
		}
		r := k.do(crTerm(pin), "apply", saved, "--confirm", sum)
		log.WriteString("== " + name + ": ritueel apply\n" + r.stderr + r.stdout)
		write(filepath.Join(dir, "ritueel.log"), []byte(log.String()))
		if r.code != ExitOK {
			t.Fatalf("%s: (%d, %q, %q)", name, int(r.code), r.stdout, r.stderr)
		}
		write(filepath.Join(dir, "answers", name+".cert.pem"), read(filepath.Join(k.dir, "requests", name, name+".cert.pem")))
		k.m.k.c.now = k.m.k.c.now.Add(time.Second)
	}

	roots, err := filepath.Glob(filepath.Join(k.dir, "trust", "*", "*.pem"))
	if err != nil || len(roots) == 0 {
		t.Fatalf("no certificate in the trust sets: %v", err)
	}
	log.WriteString("== files of the trust sets\n")
	for _, p := range roots {
		rel, _ := filepath.Rel(k.dir, p)
		log.WriteString(rel + "\n")
		write(filepath.Join(dir, "trust", strings.ReplaceAll(rel, "/", "_")), read(p))
	}
	h := k.do(nil, "check", "history")
	log.WriteString("== ritueel check history\n" + h.stdout + h.stderr)
	write(filepath.Join(dir, "ritueel.log"), []byte(log.String()))
	if h.code != ExitOK {
		t.Fatalf("check history: (%d, %q, %q)", int(h.code), h.stdout, h.stderr)
	}
}
