package owners_test

import (
	"os"
	"path/filepath"
	"testing"

	"ritueel.id/ritueel/internal/owners"
)

func TestPractiseKeepsItsListAndItsFoldersApart(t *testing.T) {
	home := t.TempDir()
	real, err := owners.Open(home, "")
	if err != nil {
		t.Fatal(err)
	}
	practice, err := owners.OpenPractice(home, "")
	if err != nil {
		t.Fatal(err)
	}
	if practice.ListPath() == real.ListPath() || practice.DataPath() == real.DataPath() {
		t.Fatalf("practice uses %s and %s", practice.ListPath(), practice.DataPath())
	}
	for _, below := range []string{real.DataPath(), filepath.Dir(real.ListPath())} {
		for _, p := range []string{practice.DataPath(), practice.ListPath()} {
			if rel, err := filepath.Rel(below, p); err == nil && filepath.IsLocal(rel) {
				t.Errorf("%s lies inside %s", p, below)
			}
		}
	}

	l := &owners.List{}
	o, err := l.AddOwner("Person Example (TEST ONLY)")
	if err != nil {
		t.Fatal(err)
	}
	if err := l.AddBundle(o.Name, filepath.Join(practice.OwnerPath(*o), "keys")); err != nil {
		t.Fatal(err)
	}
	if err := practice.Save(l); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(practice.ListPath()); err != nil {
		t.Fatal(err)
	}
	if _, err := real.Read(); err == nil {
		t.Error("the real list was written by practice")
	}
}
