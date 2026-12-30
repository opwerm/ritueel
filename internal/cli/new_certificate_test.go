//go:build linux || darwin

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// "new --certificate-only DIR": the starter of a company's certificate root (record 0019).

func TestNewMakesTheStarterOfACertificateRoot(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "acme")
	r := run(t, "new", "--certificate-only", dir)
	if r.code != ExitOK {
		t.Fatalf("%d %s", r.code, r.stderr)
	}
	for _, want := range []string{"edit name in ritueel.yaml", "want/cards/root-a.yaml", "want/cards/root-b.yaml"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("the output misses %q: %s", want, r.stdout)
		}
	}
	if strings.Contains(r.stdout, "release_address") {
		t.Errorf("the output asks for an address: %s", r.stdout)
	}
	if _, err := os.Stat(filepath.Join(dir, "want", "roots", "openpgp.yaml")); !os.IsNotExist(err) {
		t.Errorf("an OpenPGP root: %v", err)
	}
	settings, err := os.ReadFile(filepath.Join(dir, "ritueel.yaml"))
	if err != nil || !strings.Contains(string(settings), "certificate_only: true") {
		t.Errorf("%v: %s", err, settings)
	}
}

func TestNewRefusesACertificateRootOfAPersonAndAFlagGivenTwice(t *testing.T) {
	for name, args := range map[string][]string{
		"with a template":      {"new", "--certificate-only", "--template", "personal"},
		"with a software key":  {"new", "--certificate-only", "--template", "software"},
		"the flag given twice": {"new", "--certificate-only", "--certificate-only"},
		"with a recovery pair": {"new", "--certificate-only", "--out", t.TempDir(), "recovery-pair"},
	} {
		dir := filepath.Join(t.TempDir(), "acme")
		if name != "with a recovery pair" {
			args = append(args, dir)
		}
		r := run(t, args...)
		if r.code != ExitUsage {
			t.Errorf("%s: %d %s %s", name, r.code, r.stdout, r.stderr)
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Errorf("%s: a folder was made", name)
		}
	}
}

// The card files that the comment asks for give a bundle that plans the adoption of the first card, with no GPG key anywhere.
func TestTheStarterOfACertificateRootPlansItsOwnCards(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "acme")
	if r := run(t, "new", "--certificate-only", dir); r.code != ExitOK {
		t.Fatalf("%d %s", r.code, r.stderr)
	}
	for card, serial := range map[string]string{"root-a": "1000001", "root-b": "1000002"} {
		writeFile(t, filepath.Join(dir, "want", "cards", card+".yaml"), "version: 1\nserial: \""+serial+"\"\nkind: root\napplications: [piv]\n")
	}
	r := apRun(t, apClock, "--dir", dir, "apply", "--plan-only")
	if r.code != ExitOK || !strings.Contains(r.stdout+r.stderr, "adopts the root card root-a, serial 1000001") {
		t.Errorf("plan: %d %s %s", r.code, r.stdout, r.stderr)
	}
	s := apRun(t, apClock, "--dir", dir, "status")
	if strings.Contains(s.stdout+s.stderr, "other_rows") {
		t.Errorf("status: %d %s %s", s.code, s.stdout, s.stderr)
	}
}

func writeFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}
