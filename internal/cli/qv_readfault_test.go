//go:build linux

package cli

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/status"
)

// A folder of the bundle whose read of one file fails from the n-th read of it, with the error that the test gives; every read of the
// walk of the history comes before the reads of the state, so a fault from the read after the walk is a fault after a clean history.
type qvFaultState struct {
	mu     sync.Mutex
	file   string
	from   int // 0 never
	err    error
	reads  int
	onFail func()
}

type qvFaultFS struct {
	fsx.FS
	path string
	st   *qvFaultState
}

func (f *qvFaultFS) OpenDir(name string) (fsx.FS, error) {
	child, err := f.FS.OpenDir(name)
	if err != nil {
		return nil, err
	}
	return &qvFaultFS{FS: child, path: filepath.Join(f.path, name), st: f.st}, nil
}

func (f *qvFaultFS) ReadFile(name string) ([]byte, error) {
	if filepath.Join(f.path, name) == f.st.file {
		f.st.mu.Lock()
		f.st.reads++
		n := f.st.reads
		f.st.mu.Unlock()
		if f.st.from > 0 && n >= f.st.from {
			if f.st.onFail != nil {
				f.st.onFail()
			}
			return nil, &fs.PathError{Op: "read", Path: "x", Err: f.st.err}
		}
	}
	return f.FS.ReadFile(name)
}

func qvFaulty(t *testing.T, dir string, st *qvFaultState) fsx.FS {
	t.Helper()
	root, err := fsx.OpenFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return &qvFaultFS{FS: root, st: st}
}

// A read that fails after a clean history, for every file of the key, every kind of error, at every read after the walk, with and without an
// open attempt and with and without a folder of reports that cannot be read: status shows what it knows, never fails, never says that nothing
// is due, and shows no fact of the key.
func qvReadFaults(t *testing.T, fx *rcFixture) {
	errs := map[string]error{
		"I/O": syscall.EIO, "permission": syscall.EACCES, "gone": fs.ErrNotExist, "a link": fsx.ErrLink, "not a plain file": fsx.ErrNotRegular,
		"too large": fsx.ErrTooLarge, "another": errors.New("the disk is on fire"),
	}
	tested := map[string]int{}
	for _, extra := range []string{"", "attempt", "drills", "both"} {
		c := qvNew(t, fx)
		if extra == "attempt" || extra == "both" {
			c.addAttempt("20261121T000000Z-apply")
		}
		if extra == "drills" || extra == "both" {
			c.write("drills", []byte("x"))
		}
		for _, file := range []string{"roots/A/root.json", qvCeremony + "/record.json", c.glob("trust/1-*/*.pgp"), c.glob("trust/1-*/*.asc")} {
			// the reads of the file in a run with no fault, and the reads of the walk of the history alone
			all := &qvFaultState{file: file}
			if _, err := status.Run(context.Background(), qvFaulty(t, c.bundle, all), qvLate); err != nil {
				t.Fatal(err)
			}
			walk := &qvFaultState{file: file}
			if _, err := history.Inspect(context.Background(), qvFaulty(t, c.bundle, walk)); err != nil {
				t.Fatal(err)
			}
			if all.reads <= walk.reads {
				continue // the state does not read this file again
			}
			tested[filepath.Base(file)[strings.LastIndex(filepath.Base(file), "."):]]++
			for name, e := range errs {
				for n := walk.reads + 1; n <= all.reads; n++ {
					label := strings.Join([]string{extra, file, name, string(rune('0' + n))}, " ")
					st := &qvFaultState{file: file, from: n, err: e}
					r, err := status.Run(context.Background(), qvFaulty(t, c.bundle, st), qvLate)
					if err != nil {
						t.Errorf("%s: status fails: %v", label, err)
						continue
					}
					var got []string
					for _, f := range r.Findings {
						got = append(got, string(f.Level)+" "+f.Kind+" "+f.Name)
					}
					want := []string{"critical root key-state-not-verified"}
					if extra == "attempt" || extra == "both" {
						want = append(want, "critical attempt 20261121T000000Z-apply")
					}
					if extra == "drills" || extra == "both" {
						want = append(want, "notice drill drills-unreadable")
					}
					if strings.Join(got, "|") != strings.Join(want, "|") || r.Key != nil || r.Restore != nil {
						t.Errorf("%s: %v %+v", label, got, r.Key)
						continue
					}
					res := statusResult(r)
					if res.ExitCode != ExitCritical || len(res.Roots) != 0 || strings.Contains(res.Text, fx.fingerprint) || strings.Contains(res.Text, "user ID") || strings.Contains(res.Text, "nothing is due") {
						t.Errorf("%s: (%d)\n%s", label, int(res.ExitCode), res.Text)
					}
				}
			}
			// a context that has ended before the run
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if r, err := status.Run(ctx, qvFaulty(t, c.bundle, &qvFaultState{file: file}), qvLate); err == nil {
				t.Errorf("a context that ended is judged: %v", r.Findings)
			}
			ctx, cancel = context.WithDeadline(context.Background(), time.Now().Add(-time.Hour))
			if r, err := status.Run(ctx, qvFaulty(t, c.bundle, &qvFaultState{file: file}), qvLate); err == nil {
				t.Errorf("a context past its deadline is judged: %v", r.Findings)
			}
			cancel()
		}
	}
	t.Logf("tested: %v", tested)
	for _, ext := range []string{".json", ".pgp"} {
		if tested[ext] == 0 {
			t.Errorf("no read of a %s file after the walk was tried", ext)
		}
	}
}
