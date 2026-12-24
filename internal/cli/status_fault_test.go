//go:build linux

package cli

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/status"
)

// A folder of the bundle whose reads of one file fail, from the n-th read of it: the history reads the file once to hold it to its digest,
// and a read after that is the fault of a disk, a chmod, a stick that was pulled. The names start with sf.

type sfCount struct {
	mu    sync.Mutex
	reads map[string]int
}

type sfFS struct {
	fsx.FS
	path  string
	count *sfCount
	// failFrom is the number of the read from which the file named fails; 0 never.
	file     string
	failFrom int
}

func (f *sfFS) OpenDir(name string) (fsx.FS, error) {
	child, err := f.FS.OpenDir(name)
	if err != nil {
		return nil, err
	}
	return &sfFS{FS: child, path: filepath.Join(f.path, name), count: f.count, file: f.file, failFrom: f.failFrom}, nil
}

func (f *sfFS) ReadFile(name string) ([]byte, error) {
	full := filepath.Join(f.path, name)
	if full == f.file {
		f.count.mu.Lock()
		f.count.reads[full]++
		n := f.count.reads[full]
		f.count.mu.Unlock()
		if f.failFrom > 0 && n >= f.failFrom {
			return nil, &fs.PathError{Op: "read", Path: "x", Err: syscall.EIO}
		}
	}
	return f.FS.ReadFile(name)
}

func sfOpen(t *testing.T, dir, file string, failFrom int, count *sfCount) fsx.FS {
	t.Helper()
	root, err := fsx.OpenFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return &sfFS{FS: root, file: file, failFrom: failFrom, count: count}
}

func TestAReadThatFailsAfterACleanHistoryHidesNothingThatIsKnown(t *testing.T) {
	fx := rcAdopt(t, 0)
	c := fx.copy(t)
	// an open attempt, known once the history is judged
	b, err := os.ReadFile(filepath.Join(filepath.Dir(rcRecordFile(t, c.bundle)), "attempt.json"))
	if err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(c.bundle, "history", "20261121T000000Z-apply")
	if err := os.MkdirAll(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "attempt.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	{
		file := "roots/A/root.json"
		// how many times the history reads the file: the fault starts at the read after that
		counted := &sfCount{reads: map[string]int{}}
		if _, err := status.Run(context.Background(), sfOpen(t, c.bundle, file, 0, counted), apClock); err != nil {
			t.Fatal(err)
		}
		at := counted.reads[file]
		if at < 2 {
			t.Fatalf("the file was read %d times: the state reads it too", at)
		}
		// the personal state: no state, a read fault with a fixed reason, and what is known
		failing := func() fsx.FS { return sfOpen(t, c.bundle, file, at, &sfCount{reads: map[string]int{}}) }
		st, err := personalstate.Read(context.Background(), failing())
		var pe *personalstate.Error
		if st != nil || !errors.As(err, &pe) || !pe.ReadFault || pe.Stage != personalstate.StageFiles || pe.Reason != "the files of the adopted key could not be read" ||
			!errors.Is(err, syscall.EIO) || len(pe.Unverified.Unfinished) != 1 || pe.Unverified.Records != 1 {
			t.Fatalf("Read: %v %v", st, err)
		}
		// status shows what it knows, and the key as a state that could not be verified
		r, err := status.Run(context.Background(), failing(), apClock)
		if err != nil {
			t.Fatalf("status: %v", err)
		}
		var got []string
		for _, f := range r.Findings {
			got = append(got, string(f.Level)+" "+f.Kind+" "+f.Name)
		}
		if strings.Join(got, "|") != "critical root key-state-not-verified|critical attempt 20261121T000000Z-apply" || r.Key != nil {
			t.Errorf("status: %v %+v", got, r.Key)
		}
		// check restore still ends with the error of the read, as a fault of the run, and never a verdict
		rep, err := ceremony.CheckRestore(context.Background(), ceremony.RestoreIn{FS: failing(), KeyDir: c.keys, BundleDir: c.bundle, Now: apClock})
		var refused *ceremony.RefusedError
		if rep != nil || err == nil || !errors.Is(err, syscall.EIO) || errors.As(err, &refused) || errors.As(err, &pe) {
			t.Errorf("check restore: %v %v", rep, err)
		}
		// a cancelled context stays a fault of the run for status
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := status.Run(ctx, failing(), apClock); err == nil {
			t.Error("status of a cancelled run")
		}
	}
}
