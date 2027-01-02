//go:build linux || darwin

package cardreset

import (
	"os"
	"path/filepath"
	"testing"

	"ritueel.id/ritueel/internal/fsx"
)

// A card file that somebody changed after it was read keeps what they wrote, also when they do not heed the lock.
func TestACardFileThatChangedIsNotReplaced(t *testing.T) {
	dir := t.TempDir()
	at := filepath.Join(dir, "want", "cards", "daily.yaml")
	if err := os.MkdirAll(filepath.Dir(at), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(at, []byte("theirs\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := fsx.OpenLocked(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()
	r := raise{Folder: dir, Name: "daily", Old: []byte("as it was read\n"), New: []byte("new\n")}
	if err := r.write(w); err == nil {
		t.Error("the file was replaced")
	}
	r.Old = []byte("theirs\n")
	if err := r.write(w); err != nil {
		t.Error(err)
	}
	if now, err := os.ReadFile(at); err != nil || string(now) != "new\n" {
		t.Errorf("the file holds %q, %v", now, err)
	}
}
