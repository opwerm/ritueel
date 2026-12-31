//go:build linux

package app

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// labelled is a bundle folder with the file of the main keys, and with a file under roots/ of each of the labels.
func labelled(t *testing.T, keys string, files ...string) (dir string, text func() string) {
	t.Helper()
	dir = t.TempDir()
	write := func(rel, data string) {
		path := filepath.Join(dir, filepath.FromSlash(rel))
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, []byte(data), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	write(openpgpRootPath, "version: 1\nkeys:\n"+keys)
	for _, label := range files {
		write("roots/"+label+"/root.json", "{}")
	}
	return dir, func() string {
		b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(openpgpRootPath)))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
}

const adoptedEntry = "  - {label: A, role: adopted, fingerprint: \"ab\"}\n"

func TestOnlyAKeyThatNoRecordHoldsGetsAnotherLabel(t *testing.T) {
	t.Parallel()
	published := "  - {label: B, role: published, card: root-a, replaces: A}\n"
	// C was lost and is ended, D is the standby whose birth stopped
	dir, text := labelled(t, adoptedEntry+published+"  - {label: D, role: standby, card: root-c}\n", "A", "B", "C", "D")
	changed, err := freshLabels(dir, openpgpRootPath, map[string]string{"B": "root-a", "C": "root-b"})
	if err != nil || !changed {
		t.Fatalf("changed %v: %v", changed, err)
	}
	if got := text(); !strings.Contains(got, published) || !strings.Contains(got, "{label: E, role: standby, card: root-c}") {
		t.Errorf("the file: %s", got)
	}
	// Nothing stands under the new label, so nothing is changed again, though the recorded key has files.
	if changed, err := freshLabels(dir, openpgpRootPath, map[string]string{"B": "root-a", "C": "root-b"}); err != nil || changed {
		t.Errorf("changed again %v: %v", changed, err)
	}
}

func TestBothFirstKeysGetAnotherLabel(t *testing.T) {
	t.Parallel()
	dir, text := labelled(t, adoptedEntry+"  - {label: B, role: published, card: root-a}\n  - {label: C, role: standby, card: root-b}\n", "A", "B")
	if changed, err := freshLabels(dir, openpgpRootPath, map[string]string{}); err != nil || !changed {
		t.Fatalf("changed %v: %v", changed, err)
	}
	if got := text(); !strings.Contains(got, "{label: D, role: published") || !strings.Contains(got, "{label: E, role: standby") {
		t.Errorf("the file: %s", got)
	}
}

// When every label is used, the person reads what happened and that no key is lost.
func TestNoLabelLeftIsSaidInWords(t *testing.T) {
	t.Parallel()
	all := strings.Split("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "")
	for name, tc := range map[string]struct {
		held map[string]string
		want string
	}{
		"the first keys": {map[string]string{}, "new folder"},
		"a new standby":  {map[string]string{"B": "root-a"}, "keys that you have"},
	} {
		dir, _ := labelled(t, adoptedEntry+"  - {label: D, role: standby, card: root-c}\n", all...)
		_, err := freshLabels(dir, openpgpRootPath, tc.held)
		said := sentence(err)
		if said == noWords || !strings.Contains(said, "No key is lost") || !strings.Contains(said, tc.want) {
			t.Errorf("%s: %q", name, said)
		}
	}
}
