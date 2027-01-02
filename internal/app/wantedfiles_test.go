//go:build linux

package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/wanted"
)

// A person can move the card of a line in the file of the main keys: the line still stands for the card.
func TestAStandbyCardAtTheEndOfItsLineGetsNoSecondLine(t *testing.T) {
	t.Parallel()
	for name, moved := range map[string]bool{"as written": false, "moved to the end": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := filepath.Join(t.TempDir(), "bundle")
			p := person{name: "Ann Example", address: "ann@example.org"}
			now := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
			if err := startBundle(dir, p, strings.Repeat("AB01", 10), now); err != nil {
				t.Fatal(err)
			}
			if err := wantRootCard(dir, "root-a", openpgpapp.Serial(11111111), 0, p, now); err != nil {
				t.Fatal(err)
			}
			want := func() string {
				t.Helper()
				if err := wantStandbyCard(dir, "root-c", openpgpapp.Serial(33333333), &Facts{}, p); err != nil {
					t.Fatal(err)
				}
				b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(openpgpRootPath)))
				if err != nil {
					t.Fatal(err)
				}
				return string(b)
			}
			before := want()
			if moved {
				edited := strings.Replace(before, "card: root-c, user_ids: [\"ann@example.org\"]}", "user_ids: [\"ann@example.org\"], card: root-c}", 1)
				if edited == before {
					t.Fatalf("the line of root-c is not there: %s", before)
				}
				if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(openpgpRootPath)), []byte(edited), 0o600); err != nil {
					t.Fatal(err)
				}
				before = edited
			}
			after := want()
			if after != before {
				t.Errorf("the file changed:\n%s", after)
			}
			if _, err := wanted.ParseRoot("openpgp", []byte(after)); err != nil {
				t.Errorf("the file is not accepted: %v", err)
			}
		})
	}
}

// A line that a person switched off with "#" does not stand for the card.
func TestACommentDoesNotStandForAStandbyCard(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "bundle")
	p := person{name: "Ann Example", address: "ann@example.org"}
	now := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	if err := startBundle(dir, p, strings.Repeat("AB01", 10), now); err != nil {
		t.Fatal(err)
	}
	if err := wantRootCard(dir, "root-a", openpgpapp.Serial(11111111), 0, p, now); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, filepath.FromSlash(openpgpRootPath))
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append([]byte("# card: root-c\n"), b...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := wantStandbyCard(dir, "root-c", openpgpapp.Serial(33333333), &Facts{}, p); err != nil {
		t.Fatal(err)
	}
	if b, err = os.ReadFile(path); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(b), "role: standby, card: root-c"); n != 1 {
		t.Errorf("the file has %d lines of the standby card root-c, not 1:\n%s", n, b)
	}
}
