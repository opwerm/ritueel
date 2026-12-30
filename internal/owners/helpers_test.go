//go:build linux || darwin

package owners_test

import (
	"os"
	"path/filepath"
	"testing"

	"ritueel.id/ritueel/internal/owners"
)

// The store of these tests has a made-up home folder. No test asks for the real one.

const (
	policy   = "policy:\n  stores: [openpgp-card]\n  min_firmware: 5.7.0\n  pin_policy: [once]\n  require_name_constraints: true\n  validity_months: 13\n"
	personal = "version: 1\nkind: personal\nperson:\n  name: Eve Example\n  address: eve@example.com\n" + policy
	company  = "version: 1\nname: Acme\nrelease_address: release@example.com\n" + policy
)

func card(serial string) string {
	return "version: 1\nserial: \"" + serial + "\"\nkind: root\napplications: [piv]\n"
}

func newStore(t *testing.T) (*owners.Store, string) {
	t.Helper()
	home := t.TempDir()
	s, err := owners.New(home)
	if err != nil {
		t.Fatal(err)
	}
	return s, home
}

func put(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func text(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// twoOwners is a list with two owners and two cards.
func twoOwners(t *testing.T) *owners.List {
	t.Helper()
	l := &owners.List{}
	ada, err := l.AddOwner("Ada Example")
	ok(t, err)
	ada.GitHub = "ada-example"
	ok(t, l.AddBundle("Ada Example", "/srv/keys/gpg"))
	_, err = l.AddOwner("Acme")
	ok(t, err)
	ok(t, l.AddBundle("Acme", "/srv/keys/acme-root"))
	ok(t, l.SetCard("0012", "root-a", "blue"))
	ok(t, l.SetCard("34", "", "gold"))
	return l
}
