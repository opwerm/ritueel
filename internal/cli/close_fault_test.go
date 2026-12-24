//go:build linux

package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
)

// A close that wrote its closing record and still failed says so in the failure, so that a script can see that the record stands. The names start
// with cf.

// cfThrough makes the command's close run through a folder that fails at the step at (0: never) and calls onStep before each step; the close of the
// engine is put back when the test ends.
func cfThrough(t *testing.T, at int, onStep func(n int, cancel context.CancelFunc)) {
	t.Helper()
	old := closeCeremony
	t.Cleanup(func() { closeCeremony = old })
	closeCeremony = func(ctx context.Context, in ceremony.CloseIn) (*ceremony.CloseDone, error) {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		count := &clCount{}
		if onStep != nil {
			count.onStep = func(n int) { onStep(n, cancel) }
		}
		in.Writer = &fsx.Writer{FS: &clFS{FS: in.Writer.FS, count: count, at: at}}
		return ceremony.Close(ctx, in)
	}
}

// cfClosing is the name of the closing folder of the bundle, and "" when there is none.
func cfClosing(t *testing.T, c *rcCase) string {
	t.Helper()
	for _, n := range clVisible(t, c) {
		if strings.Contains(n, "-close-") {
			return n
		}
	}
	return ""
}

// cfSees holds the object of the failure to the closing record that stands: the members ceremony, record and closes, and nothing that would call it a success.
func cfSees(t *testing.T, c *rcCase, name string, res result) {
	t.Helper()
	obj := apObject(t, res.stdout)
	folder := cfClosing(t, c)
	if res.code != ExitFailure || obj["outcome"] != "failed" || fmt.Sprint(obj["exit_code"]) != "1" || obj["error"] == nil {
		t.Fatalf("the failure: (%d, %q)", int(res.code), res.stdout)
	}
	rec, _ := obj["record"].(map[string]any)
	closes, _ := obj["closes"].(map[string]any)
	if obj["ceremony"] != folder || rec == nil || rec["path"] != "history/"+folder+"/record.json" || rec["sha256"] != agDigestOf(t, filepath.Join(c.bundle, "history", folder, "record.json")) {
		t.Errorf("ceremony and record of the failure: %v", obj)
	}
	if closes == nil || closes["ceremony"] != name || len(closes["attempt_sha256"].(string)) != 64 {
		t.Errorf("closes of the failure: %v", obj)
	}
}

func TestACloseThatWroteItsRecordAndFailedCarriesTheRecordInTheFailure(t *testing.T) {
	fx := rcAdopt(t, 0)
	// the number of steps of a close
	probe := clStopped(t, fx, false)
	count := &clCount{}
	if _, err := clCloseThrough(t, probe, clName(t, probe), fx.planDigest, count, 0); err != nil {
		t.Fatal(err)
	}
	steps := count.n

	t.Run("the flush of history/ after the rename fails: the record stands, and the failure says it, in the object and in the lines", func(t *testing.T) {
		seen := 0
		for at := 1; at <= steps; at++ {
			c := clStopped(t, fx, false)
			name := clName(t, c)
			cfThrough(t, at, nil)
			res := clClose(t, c, name, fx.planDigest, "--output", "json")
			if cfClosing(t, c) == "" {
				// a cut before the rename: no record stands, and no member of a record is in the failure
				obj := apObject(t, res.stdout)
				if res.code != ExitFailure || obj["outcome"] != "failed" || obj["ceremony"] != nil || obj["record"] != nil || obj["closes"] != nil {
					t.Errorf("a cut at the step %d, before the rename: (%d, %q)", at, int(res.code), res.stdout)
				}
				continue
			}
			seen++
			cfSees(t, c, name, res)
			if !strings.Contains(res.stdout, "the closing record was written and the attempt is settled, but the flush of the folder history/ after it failed") {
				t.Errorf("the words of the failure: %q", res.stdout)
			}
			// the same close in the lines for a person: the words, exit 1, and nothing on standard output
			c2 := clStopped(t, fx, false)
			cfThrough(t, at, nil)
			text := clClose(t, c2, clName(t, c2), fx.planDigest)
			if text.code != ExitFailure || text.stdout != "" || !strings.Contains(text.stderr, "the closing record was written and the attempt is settled, but the flush of the folder history/ after it failed") {
				t.Errorf("the lines of the failure at the step %d: (%d, %q, %q)", at, int(text.code), text.stdout, text.stderr)
			}
		}
		if seen == 0 {
			t.Error("no cut left the closing record in place")
		}
	})

	t.Run("the history cannot be checked after the record was written: the same, and the record is in the failure", func(t *testing.T) {
		c := clStopped(t, fx, false)
		name := clName(t, c)
		cfThrough(t, 0, func(n int, cancel context.CancelFunc) {
			if n == steps {
				cancel() // the last step is the flush of history/ after the rename; the check that follows it finds the context ended
			}
		})
		res := clClose(t, c, name, fx.planDigest, "--output", "json")
		cfSees(t, c, name, res)
		if !strings.Contains(res.stdout, "the closing record is written, and the history could not be checked after it") {
			t.Errorf("the words: %q", res.stdout)
		}
		if h := qtDo(t, nil, "--dir", c.bundle, "check", "history"); h.code != ExitOK {
			t.Errorf("check history: (%d, %q)", int(h.code), h.stderr)
		}
		c2 := clStopped(t, fx, false)
		cfThrough(t, 0, func(n int, cancel context.CancelFunc) {
			if n == steps {
				cancel()
			}
		})
		text := clClose(t, c2, clName(t, c2), fx.planDigest)
		if text.code != ExitFailure || text.stdout != "" || !strings.Contains(text.stderr, "the closing record is written, and the history could not be checked after it") {
			t.Errorf("the lines: (%d, %q, %q)", int(text.code), text.stdout, text.stderr)
		}
	})

	t.Run("a failure before any record carries no member of one", func(t *testing.T) {
		c := clStopped(t, fx, false)
		name := clName(t, c)
		if err := os.Remove(filepath.Join(c.bundle, "history", name, "attempt.json")); err != nil {
			t.Fatal(err)
		}
		res := clClose(t, c, name, fx.planDigest, "--output", "json")
		obj := apObject(t, res.stdout)
		if res.code == ExitOK || obj["record"] != nil || obj["closes"] != nil || obj["ceremony"] != nil {
			t.Errorf("(%d, %q)", int(res.code), res.stdout)
		}
	})
}
