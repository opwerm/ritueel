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
	holds := func(want string) {
		t.Helper()
		if now, err := os.ReadFile(at); err != nil || string(now) != want {
			t.Errorf("the file holds %q, %v", now, err)
		}
	}
	holds("new\n")

	// The way back: twice is as good as once, and what somebody else wrote stays.
	for range 2 {
		if err := r.takeBack(w); err != nil {
			t.Error(err)
		}
		holds("theirs\n")
	}
	if err := os.WriteFile(at, []byte("later\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.takeBack(w); err == nil {
		t.Error("the old text replaced what somebody wrote later")
	}
	holds("later\n")

	// A change that failed is taken back too, because it can fail after the new text came to its place. No file system here
	// fails at that moment, so the test puts the new text there itself.
	r = raise{Folder: dir, Name: "daily", Old: []byte("later\n"), New: []byte("new\n")}
	if err := os.Chmod(filepath.Dir(at), 0o500); err != nil {
		t.Fatal(err)
	}
	var files raised
	err = files.write(r, w)
	if err2 := os.Chmod(filepath.Dir(at), 0o700); err == nil || err2 != nil {
		t.Fatalf("the change did not fail: %v, %v", err, err2)
	}
	if err := os.WriteFile(at, r.New, 0o600); err != nil {
		t.Fatal(err)
	}
	if left := files.takeBack(); len(left) != 0 {
		t.Errorf("not taken back: %+v", left)
	}
	holds("later\n")
}
