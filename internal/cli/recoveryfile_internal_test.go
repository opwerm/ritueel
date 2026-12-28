package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The closed file of --recovery-software is kept neither in the folder of --revocation-dir nor in the bundle, and is no link.
func TestReadRecoveryFileRefusesTheRevocationFolderAndTheBundle(t *testing.T) {
	root := t.TempDir()
	rev, bundle, own := filepath.Join(root, "rev"), filepath.Join(root, "bundle"), filepath.Join(root, "own")
	for _, dir := range []string{rev, filepath.Join(rev, "below"), bundle, own} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, data string) string {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	good := write(filepath.Join(own, "recovery-software.age"), "closed")
	if data, err := readRecoveryFile(good, rev, bundle); err != nil || string(data) != "closed" {
		t.Fatalf("%q %v", data, err)
	}
	link := filepath.Join(own, "link.age")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct{ path, words string }{
		"in the revocation folder":    {write(filepath.Join(rev, "a.age"), "x"), "the folder of --revocation-dir"},
		"below the revocation folder": {write(filepath.Join(rev, "below", "a.age"), "x"), "the folder of --revocation-dir"},
		"in the bundle":               {write(filepath.Join(bundle, "a.age"), "x"), "the bundle, which is committed"},
		"empty":                       {write(filepath.Join(own, "empty.age"), ""), "is empty"},
	} {
		data, err := readRecoveryFile(c.path, rev, bundle)
		if data != nil || err == nil || !strings.Contains(err.Error(), c.words) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// a link is followed to its place, or refused: it is never read as a file of its own
	if data, err := readRecoveryFile(link, rev, bundle); err == nil {
		t.Errorf("a link was read: %q", data)
	}
	if _, err := readRecoveryFile(filepath.Join(own, "absent.age"), rev, bundle); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("an absent file: %v", err)
	}
}
