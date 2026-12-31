//go:build linux

package app

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// An error for which the page has no words says "Something went wrong", and its text reaches Fault: without it nobody learns
// the cause. An error with words of its own stays quiet.
func TestAnErrorWithoutWordsReachesFault(t *testing.T) {
	t.Parallel()
	unknown := errors.New("a cause that nobody foresaw")
	for name, say := range map[string]func(context.Context, *Leader, error){
		"refused": func(ctx context.Context, l *Leader, err error) { _, _ = l.refused(ctx, err) },
		"missed": func(ctx context.Context, l *Leader, err error) {
			_, _, _ = l.missed(ctx, &planned{track: &track{}}, err)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				err  error
				want bool
			}{{unknown, true}, {errRealCard, false}} {
				r := newRig(t)
				s := r.start()
				// Fault is called before the person reads the words, so the test ends the wait for them there.
				ctx, cancel := context.WithCancel(t.Context())
				var heard error
				s.cfg.Fault = func(err error) { heard = err; cancel() }
				if !tc.want {
					cancel()
				}
				say(ctx, &Leader{s: s}, tc.err)
				cancel()
				var unworded *Unworded
				if got := errors.As(heard, &unworded); got != tc.want {
					t.Errorf("%v: Fault heard %v", tc.err, heard)
				}
			}
		})
	}
	// The third place: a stopped goal is ended, and the open ceremony cannot be closed.
	t.Run("drop", func(t *testing.T) {
		t.Parallel()
		r := made(t)
		r.wish(r.addCard())
		r.walk(at("touch", PhaseRun, func(n Now) bool { return n.Waits != nil }))
		if err := r.do(`{"do":"stop"}`); err != nil {
			t.Fatal(err)
		}
		r.walk(func(v View) bool { return v.Goal != nil && !v.Goal.Open })
		readOnly := func(mode fs.FileMode) {
			err := filepath.WalkDir(r.bundle(), func(path string, d fs.DirEntry, err error) error {
				if err != nil || !d.IsDir() {
					return err
				}
				return os.Chmod(path, mode)
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		readOnly(0o500)
		t.Cleanup(func() { readOnly(0o700) })
		if err := r.do(`{"do":"end-plan"}`); err != nil {
			t.Fatal(err)
		}
		r.walk(func(View) bool {
			r.mu.Lock()
			defer r.mu.Unlock()
			for _, err := range r.faults {
				var unworded *Unworded
				if errors.As(err, &unworded) {
					return true
				}
			}
			return false
		})
	})
}
