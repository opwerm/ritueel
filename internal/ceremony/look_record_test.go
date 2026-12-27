package ceremony_test

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/cli"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
	"ritueel.id/ritueel/internal/wanted"
)

// The tests of the look just before the record. The names start with Lb.

// lbAfterRename is a folder that calls then once, right after the first rename that works: the set of a revoke stands then, and its record does not.
type lbAfterRename struct {
	fsx.FS
	then *func()
}

func (f lbAfterRename) OpenDir(name string) (fsx.FS, error) {
	sub, err := f.FS.OpenDir(name)
	if err != nil {
		return nil, err
	}
	return lbAfterRename{FS: sub, then: f.then}, nil
}

func (f lbAfterRename) RenameNoReplace(oldName, newName string) error {
	err := f.FS.RenameNoReplace(oldName, newName)
	if then := *f.then; err == nil && then != nil {
		*f.then = nil
		then()
	}
	return err
}

// lbRevoke revokes B of the bundle, and calls then after the set is written.
func lbRevoke(t *testing.T, b *severaltest.Bundle, then func()) (*ceremony.RevokeDone, error) {
	t.Helper()
	fsys, err := fsx.OpenFS(b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.Close() }()
	return ceremony.Revoke(context.Background(), ceremony.RevokeIn{
		Writer: &fsx.Writer{FS: lbAfterRename{FS: fsys, then: &then}},
		Env: ceremony.Env{Now: func() time.Time { return severaltest.Born.AddDate(0, 1, 0) }, In: strings.NewReader(b.Fingerprint("B")[:8] + "\n"), InIsTerminal: true,
			Out: ceremony.NewConsole(io.Discard, io.Discard)},
		Label: "B", Reason: openpgp.Compromised, File: b.RevocationArmour("B", openpgp.Compromised),
	})
}

// lbRecords counts the ceremony records of the bundle.
func lbRecords(t *testing.T, bundle string) int {
	t.Helper()
	found, err := filepath.Glob(filepath.Join(bundle, "history", "*", "record.json"))
	if err != nil {
		t.Fatal(err)
	}
	return len(found)
}

func TestLbARevokeLooksAgainBeforeItsRecord(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(true))
	t.Run("an attempt was opened", func(t *testing.T) {
		b := severaltest.New(t)
		b.Adopt()
		b.Birth()
		before, other := lbRecords(t, b.Dir), ""
		done, err := lbRevoke(t, b, func() { other = lbOtherAttempt(t, b.Dir) })
		var refused *ceremony.RefusedError
		if done != nil || err == nil || errors.As(err, &refused) {
			t.Fatalf("%v %v", done, err)
		}
		for _, w := range []string{"wrote no record", "an attempt was opened in history/20261120T090000Z-apply", "stands, and no record lists it", "run the same command again"} {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("the stop lacks %q: %v", w, err)
			}
		}
		if got := lbRecords(t, b.Dir); got != before {
			t.Errorf("%d records, and %d before", got, before)
		}
		// the other run is settled, and the same command finishes
		if err := os.RemoveAll(other); err != nil {
			t.Fatal(err)
		}
		if done, err := lbRevoke(t, b, nil); done == nil || err != nil {
			t.Fatalf("the same command again: %v %v", done, err)
		}
		if got := lbRecords(t, b.Dir); got != before+1 {
			t.Errorf("%d records, and %d before", got, before)
		}
	})
	t.Run("the history moved", func(t *testing.T) {
		b := severaltest.New(t)
		b.Adopt()
		b.Birth()
		after := 0
		done, err := lbRevoke(t, b, func() {
			b.ApplyNothing()
			after = lbRecords(t, b.Dir)
		})
		if done != nil || err == nil || !strings.Contains(err.Error(), "the history moved while revoke ran") {
			t.Fatalf("%v %v", done, err)
		}
		if got := lbRecords(t, b.Dir); got != after {
			t.Errorf("%d records, and %d after the other command", got, after)
		}
	})
}

func TestLbACloseRefusesAnAttemptThatWasOpenedWhileItWaited(t *testing.T) {
	t.Parallel()
	w := suNew(t)
	a := w.suOpen("daily", nil, []byte("one\n"))
	in := &suReader{text: a.digest[:8] + "\n", before: func() { lbOtherAttempt(t, w.dir()) }}
	out := qwCLI(t, qwCall{now: w.now.Add(time.Minute), reader: in, terminal: true}, "--dir", w.dir(), "close", a.folder, "--reason", "the run stopped")
	if out.code != cli.ExitRefused {
		t.Fatalf("close: %d %s", out.code, out.stderr)
	}
	suHas(t, out.stderr, "another one was opened")
	if found, _ := filepath.Glob(filepath.Join(w.dir(), "history", "*-close-*")); len(found) != 0 {
		t.Errorf("a closing record was written: %v", found)
	}
}

// lbOtherAttempt places the attempt of another run in the bundle and returns its folder.
func lbOtherAttempt(t *testing.T, bundle string) string {
	t.Helper()
	other := filepath.Join(bundle, "history", "20261120T090000Z-apply")
	if err := os.MkdirAll(other, 0o755); err != nil {
		t.Error(err)
		return other
	}
	if err := os.WriteFile(filepath.Join(other, "attempt.json"), []byte("{}\n"), 0o644); err != nil {
		t.Error(err)
	}
	return other
}

func TestLbAChangeLooksAgainBeforeItsRecordAndTheStopCanBeClosed(t *testing.T) {
	t.Parallel()
	w := cgNew(t)
	r := w.request("daily", "sign")
	p, found := w.mustPlan()
	other := ""
	w.fsst.onOp = func(kind, op string, _ int) {
		if other == "" && kind == "write" && strings.Contains(op, "transcript.txt") {
			other = lbOtherAttempt(t, w.dir())
		}
	}
	_, err := w.run(p, found)
	var st *ceremony.StoppedError
	if !errors.As(err, &st) || st.Step != ceremony.StepLookAgain || !st.Attempt {
		t.Fatalf("the run: %v", err)
	}
	if w.exists("history/" + p.Name + "/record.json") {
		t.Error("a record was written over the attempt of another run")
	}
	for _, words := range []string{"another attempt is open in history/20261120T090000Z-apply", "the attempt may be closed by now",
		"stands, and no record lists it", "another command may have changed the bundle during this run", "close the attempt of this run if it is still open"} {
		if !strings.Contains(err.Error(), words) {
			t.Errorf("the stop lacks %q:\n%s", words, err.Error())
		}
	}
	if strings.Contains(err.Error(), "signed nothing") {
		t.Errorf("the stop says that nothing was signed:\n%s", err.Error())
	}
	if e := os.RemoveAll(other); e != nil {
		t.Fatal(e)
	}
	// closes the attempt as the words say, and runs the next ceremony
	w.stopped(p, r, err)
}

func TestLbAnAdoptionLooksAgainBeforeItsRecord(t *testing.T) {
	s := crNew(t, true)
	placed := false
	s.bundle.r.hook = func(_ int, desc string) {
		if !placed && strings.Contains(desc, "transcript.txt") {
			placed = true
			lbOtherAttempt(t, s.bundleDir())
		}
	}
	done, err := s.run(false)
	var st *ceremony.StoppedError
	if done != nil || !errors.As(err, &st) || st.Step != ceremony.StepLookAgain || !st.Attempt {
		t.Fatalf("the run: %v %v", done, err)
	}
	if recs, e := filepath.Glob(filepath.Join(s.bundleDir(), "history", "*", "record.json")); e != nil || len(recs) != 0 {
		t.Errorf("records: %v %v", recs, e)
	}
	for _, w := range []string{"another attempt is open in history/20261120T090000Z-apply", "record.json was not written", "the attempt may be closed by now",
		"make a new bundle with the same wanted files", "the key directory holds "} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("the stop lacks %q:\n%s", w, err.Error())
		}
	}
	for _, w := range []string{"nothing was signed", "no key was made", "wrote nothing to the key directory"} {
		if strings.Contains(err.Error(), w) {
			t.Errorf("the stop says %q:\n%s", w, err.Error())
		}
	}
}
