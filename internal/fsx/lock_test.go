//go:build linux || darwin

package fsx_test

import (
	"bufio"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"ritueel.id/ritueel/internal/fsx"
)

// lockHolderEnv names the folder that the child process of [TestALockEndsWithItsProcess] holds.
const lockHolderEnv = "RITUEEL_TEST_LOCK_HOLDER"

func openLocked(t *testing.T, root string) *fsx.Writer {
	t.Helper()
	w, err := fsx.OpenLocked(root)
	if err != nil {
		t.Fatalf("the lock: %v", err)
	}
	t.Cleanup(func() { _ = w.Close() })
	return w
}

func refusedInUse(t *testing.T, root string) {
	t.Helper()
	w, err := fsx.OpenLocked(root)
	if !errors.Is(err, fsx.ErrInUse) || w != nil {
		t.Fatalf("a second lock on the folder: (%v, %v), want ErrInUse and no writer", w, err)
	}
}

func TestOneWriterHoldsAFolderAtATime(t *testing.T) {
	root := t.TempDir()
	first := openLocked(t, root)
	refusedInUse(t, root)
	// the refused one let nothing go, and the first one still writes
	refusedInUse(t, root)
	if err := first.WriteFile("a.json", []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("the write of the holder: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second := openLocked(t, root)
	if err := second.WriteFile("b.json", []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("the write after the first holder let go: %v", err)
	}
}

func TestALockLeavesNoFile(t *testing.T) {
	root := t.TempDir()
	w := openLocked(t, root)
	refusedInUse(t, root)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		t.Errorf("the folder holds %v after a lock (%v), want nothing", entries, err)
	}
}

func TestALockIsOnTheFolderAndNotOnItsPath(t *testing.T) {
	at := t.TempDir()
	root := filepath.Join(at, "deep", "bundle")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(at, "deep"), filepath.Join(at, "short")); err != nil {
		t.Fatal(err)
	}
	openLocked(t, root)
	refusedInUse(t, filepath.Join(at, "short", "bundle"))
	other := filepath.Join(at, "deep", "other")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	openLocked(t, other)
}

func TestALockStopsNoReader(t *testing.T) {
	root := t.TempDir()
	w := openLocked(t, root)
	if err := w.WriteFile("a.json", []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fsys, err := fsx.OpenFS(root)
	if err != nil {
		t.Fatalf("a reader beside a lock: %v", err)
	}
	defer func() { _ = fsys.Close() }()
	if data, err := fsx.ReadFile(fsys, "a.json"); err != nil || string(data) != "{}\n" {
		t.Errorf("a reader beside a lock: (%q, %v)", data, err)
	}
	// and a reader stops no lock
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	openLocked(t, root)
}

func TestAReadOnlyFolderIsLocked(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o500); err != nil { //nolint:gosec // a folder needs its x bit
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(root, 0o700) }) //nolint:gosec // as above
	w := openLocked(t, root)
	refusedInUse(t, root)
	if os.Getuid() == 0 {
		return // root writes everywhere
	}
	if err := w.WriteFile("a.json", []byte("{}\n"), 0o600); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("a write into a read-only folder: %v, want a permission error", err)
	}
}

func TestALockOnNoFolderIsTheErrorOfTheOpen(t *testing.T) {
	at := t.TempDir()
	absent := filepath.Join(at, "absent")
	_, want := fsx.Open(absent)
	w, err := fsx.OpenLocked(absent)
	if w != nil || !errors.Is(err, fs.ErrNotExist) || want == nil || err.Error() != want.Error() {
		t.Errorf("an absent folder: (%v, %v), want the error of Open, %v", w, err, want)
	}
}

func TestAFileSystemWithoutLocksIsSaidAsThat(t *testing.T) {
	root := t.TempDir()
	calls := 0
	defer fsx.SetFlockCall(func(int, int) error { calls++; return syscall.ENOLCK })()
	w, err := fsx.OpenLocked(root)
	if w != nil || !errors.Is(err, fsx.ErrNoLock) || !errors.Is(err, syscall.ENOLCK) || errors.Is(err, fsx.ErrInUse) {
		t.Errorf("a file system without locks: (%v, %v), want ErrNoLock with its cause", w, err)
	}
	if calls != 1 {
		t.Errorf("the lock was asked for %d times, want once", calls)
	}
}

func TestALockIsAskedForAgainAfterASignal(t *testing.T) {
	calls := 0
	defer fsx.SetFlockCall(func(int, int) error {
		if calls++; calls < 3 {
			return syscall.EINTR
		}
		return nil
	})()
	openLocked(t, t.TempDir())
	if calls != 3 {
		t.Errorf("the lock was asked for %d times, want 3", calls)
	}
}

// TestALockEndsWithItsProcess has another process hold a folder and ends that process without a chance to clean up.
func TestALockEndsWithItsProcess(t *testing.T) {
	if root := os.Getenv(lockHolderEnv); root != "" {
		holdUntilKilled(root)
		return
	}
	root := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(exe, "-test.run=^TestALockEndsWithItsProcess$") //nolint:gosec // the test binary itself
	child.Env = append(os.Environ(), lockHolderEnv+"="+root)
	out, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	// the child ends by itself when this pipe closes, so that a test that dies leaves no process behind
	in, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close() }()
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "held" {
		_ = child.Process.Kill()
		t.Fatalf("the other process said %q (%v), want held", line, err)
	}
	refusedInUse(t, root)
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = child.Wait() // killed: its error says so
	openLocked(t, root)
}

func holdUntilKilled(root string) {
	w, err := fsx.OpenLocked(root)
	if err != nil {
		_, _ = os.Stdout.WriteString("not held: " + err.Error() + "\n")
		return
	}
	defer func() { _ = w.Close() }()
	_, _ = os.Stdout.WriteString("held\n")
	_, _ = os.Stdin.Read(make([]byte, 1))
}
