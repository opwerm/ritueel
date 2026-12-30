//go:build linux || darwin

package next_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/next"
)

func TestASecondWriterOfABundleIsRefusedAndChangesNothing(t *testing.T) {
	dir := newBundle(t)
	first, err := next.OpenToWrite(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = first.Close() })
	before := treeOf(t, dir)
	for name, open := range map[string]func() error{
		"OpenToWrite": func() error { _, err := next.OpenToWrite(dir); return err },
		"Open":        func() error { _, err := next.Open(dir); return err },
	} {
		err := open()
		var refused *ceremony.RefusedError
		if !errors.As(err, &refused) || !slices.Equal(refused.Reasons, []string{next.ReasonBundleInUse}) {
			t.Fatalf("%s: %v, want the refusal %s", name, err, next.ReasonBundleInUse)
		}
		for _, want := range []string{"another ritueel works in this bundle", "wait until it has ended", "nothing was changed"} {
			if !strings.Contains(refused.Msg, want) {
				t.Errorf("%s does not say %q: %q", name, want, refused.Msg)
			}
		}
	}
	sameTree(t, before, treeOf(t, dir))
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := next.Open(dir)
	if err != nil {
		t.Fatalf("after the first one let go: %v", err)
	}
	if err := b.Close(); err != nil {
		t.Error(err)
	}
	sameTree(t, before, treeOf(t, dir))
}

func TestOpenToWriteLetsOtherErrorsThrough(t *testing.T) {
	_, err := next.OpenToWrite(filepath.Join(t.TempDir(), "absent"))
	var refused *ceremony.RefusedError
	if !errors.Is(err, fs.ErrNotExist) || errors.As(err, &refused) {
		t.Errorf("a folder that is not there: %v", err)
	}
}

// A bundle on a read-only disk takes the lock, which writes nothing, and the write is what fails.
func TestAReadOnlyBundleIsPlannedAndItsWriteFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into a read-only folder")
	}
	dir := newBundle(t)
	for _, d := range []string{filepath.Join(dir, "history"), dir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(d, 0o755) })
	}
	before := treeOf(t, dir)
	k := planned(t, dir)
	if err := k.WritePlan(); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("the write: %v, want a permission fault", err)
	}
	sameTree(t, before, treeOf(t, dir))
}

// The error of a file system without locks is known to a caller as fsx.ErrNoLock; its words are held in package next.
func TestABundleThatCannotBeLockedSaysWhatToDo(t *testing.T) {
	err := next.NoLockError(fsx.ErrNoLock)
	for _, want := range []string{"cannot be locked", "copy the bundle to a disk of this computer", "nothing was changed"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("no %q in %q", want, err)
		}
	}
	if !errors.Is(err, fsx.ErrNoLock) {
		t.Error("the cause is not reachable")
	}
}
