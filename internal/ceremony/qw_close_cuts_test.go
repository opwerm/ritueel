package ceremony_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/cli"
)

// D. A close that is cut at every write step, a close that loses a race, something at the name of the closing folder.

const (
	qwStayWords    = "no closing record was written; a temporary folder may stand in history/, which every reader skips; the same close can be run again"
	qwNothingWords = "nothing was written"
)

// qwLibClose runs ceremony.Close on the bundle of the world through a writer that fails at the call number at (0: never).
func qwLibClose(t *testing.T, ctx context.Context, w *qwWorld, s *qwStop, b *bundle, now time.Time) (*ceremony.CloseDone, error) {
	t.Helper()
	return ceremony.Close(ctx, ceremony.CloseIn{
		Writer: b.w, Env: ceremony.Env{Now: func() time.Time { return now }, Out: ceremony.NewConsole(io.Discard, io.Discard)},
		Ceremony: s.name, Reason: "the test", Confirm: ceremony.Confirm{Flag: true, Digest: s.plan},
	})
}

// qwVisible lists the entries of a listing that a reader of the history sees: the temporary folders of the writer and what is in them are left out,
// and so is the modification time of the folder of the history, which a leftover changes.
func qwVisible(list []string) []string {
	var out []string
	for _, l := range list {
		f := strings.Fields(l)
		if strings.Contains(f[0], "/.rt-") {
			continue
		}
		if f[0] == "run/ca/history" {
			l = f[0] + " " + f[1] + " " + f[2]
		}
		out = append(out, l)
	}
	return out
}

func qwTemps(t testing.TB, bundle string) []string {
	var out []string
	for _, n := range qwHistory(t, bundle) {
		if strings.HasPrefix(n, ".rt-") {
			out = append(out, n)
		}
	}
	return out
}

func TestQwACloseThatIsCutAtEveryWriteStepLeavesTheBundleClosedOrAsItWasButForATemporaryFolder(t *testing.T) {
	for _, kit := range []struct {
		name string
		stop func(t *testing.T) *qwStop
	}{
		{"an adoption with signatures", func(t *testing.T) *qwStop { return qwPick(t, "open, signatures", 5) }},
		{"a first apply with births", func(t *testing.T) *qwStop {
			for _, s := range qwMakeStops(t) {
				if s.attempt && s.disk.births == 2 && s.disk.sigs == 5 && !s.set {
					return s
				}
			}
			t.Fatal("no stop")
			return nil
		}},
	} {
		t.Run(kit.name, func(t *testing.T) {
			s := kit.stop(t)
			probe := qwNewWorld(t, s.tree)
			pb := openBundle(t, probe.bundle(), 0)
			if _, err := qwLibClose(t, context.Background(), probe, s, pb, qwNow); err != nil {
				t.Fatal(err)
			}
			steps := len(pb.r.snapshot())
			if steps < 8 {
				t.Fatalf("only %d write steps were counted: %v", steps, pb.r.snapshot())
			}
			events := pb.r.snapshot()
			closedAtLeastOnce, stoppedAtLeastOnce := false, false
			for at := 1; at <= steps; at++ {
				w := qwNewWorld(t, s.tree)
				before := w.list()
				planBefore := qwPlanOnly(t, w)
				statusBefore := qwCLI(t, qwCall{}, "--dir", w.bundle(), "status")
				b := openBundle(t, w.bundle(), at)
				done, err := qwLibClose(t, context.Background(), w, s, b, qwNow)
				what := fmt.Sprintf("a cut at write step %d of %d (%s)", at, steps, events[at-1])
				if err == nil {
					t.Errorf("%s: the close was not stopped: %v", what, err)
					continue
				}
				closed := len(qwClosings(t, w.bundle())) == 1
				if closed {
					closedAtLeastOnce = true
					// the words say that the record was written, and it stands whole
					folder := qwClosings(t, w.bundle())[0]
					// and the result of the close carries it, so that the failure of the command can say it
					rec := qwDigestOf(qwRead(t, filepath.Join(w.bundle(), "history", folder, "record.json")))
					att := qwDigestOf(qwRead(t, filepath.Join(w.bundle(), "history", s.name, "attempt.json")))
					if done == nil || done.Ceremony != folder || done.Closed != s.name || done.RecordPath != "history/"+folder+"/record.json" || done.RecordSHA256 != rec || done.AttemptSHA256 != att {
						t.Errorf("%s: the result of the close that failed after the rename: %+v", what, done)
					}
					if want := "the closing record was written and the attempt is settled, but the flush of the folder history/ after it failed, so the record may be lost with a power cut; ritueel check history says whether history/" + folder + " stands: "; !strings.HasPrefix(err.Error(), want) || strings.Contains(err.Error(), "no closing record was written") {
						t.Errorf("%s: the closing record stands, and the words are: %v", what, err)
					}
				} else {
					stoppedAtLeastOnce = true
					if done != nil {
						t.Errorf("%s: no record stands, and the result carries one: %+v", what, done)
					}
					qwSame(t, what+": not closed", qwVisible(before), qwVisible(w.list()))
					if !strings.Contains(err.Error(), qwStayWords) {
						t.Errorf("%s: the words of a cut that left a temporary folder: %v", what, err)
					}
				}
				if len(qwClosings(t, w.bundle())) > 1 {
					t.Errorf("%s: more than one closing folder", what)
				}
				// a reader skips what a cut left: the history is clean, status judges as before (or sees the close), a new plan is refused as before
				if h := qwCLI(t, qwCall{}, "--dir", w.bundle(), "check", "history"); h.code != cli.ExitOK {
					t.Errorf("%s: check history (%d) %s", what, h.code, h.stderr)
				}
				st := qwCLI(t, qwCall{}, "--dir", w.bundle(), "status")
				plan := qwPlanOnly(t, w)
				if !closed {
					if qwWithoutNoticeLine(st.stdout) != statusBefore.stdout || st.code != statusBefore.code || plan != planBefore {
						t.Errorf("%s: a leftover changed status or a new plan:\n%q\n%q\n%v\n%v", what, statusBefore.stdout, st.stdout, planBefore, plan)
					}
				} else if st.code == cli.ExitCritical || !strings.Contains(st.stdout, "closed attempt: "+s.name+", reason: the test\n") {
					t.Errorf("%s: status after a close that was cut after the rename: (%d) %s", what, st.code, st.stdout)
				}
				// the same close, run again: it closes, or says that the attempt is settled
				second := qwClose(t, w.root, s.name, s.plan, "the test", "--output", "json")
				got := "ok"
				if second.code != cli.ExitOK {
					got = fmt.Sprint(qwDecode(t, second.stdout)["reasons"])
				}
				if closed && got != "[already-resolved]" || !closed && got != "ok" {
					t.Errorf("%s: the second close: %s %s", what, got, second.stderr)
				}
				if strings.Contains(second.stderr, "delete") && !strings.Contains(second.stderr, "nothing is to be deleted") {
					t.Errorf("%s: the words tell to delete: %s", what, second.stderr)
				}
				if h := qwCLI(t, qwCall{}, "--dir", w.bundle(), "check", "history"); h.code != cli.ExitOK || !strings.Contains(h.stdout, "history: 1 ceremony records") {
					t.Errorf("%s: check history after the second close (%d) %s %s", what, h.code, h.stdout, h.stderr)
				}
			}
			if !closedAtLeastOnce || !stoppedAtLeastOnce {
				t.Errorf("the cuts did not reach both a close that stands and one that does not: %v %v", closedAtLeastOnce, stoppedAtLeastOnce)
			}
		})
	}
}

// Ten cuts of the same close in a row leave ten temporary folders, which no reader minds; the next close then goes through.
func TestQwTenCutsOfTheSameCloseInARowLeaveFoldersThatNothingMindsAndTheNextCloseGoesThrough(t *testing.T) {
	s := qwPick(t, "open, signatures", 5)
	probe := qwNewWorld(t, s.tree)
	pb := openBundle(t, probe.bundle(), 0)
	if _, err := qwLibClose(t, context.Background(), probe, s, pb, qwNow); err != nil {
		t.Fatal(err)
	}
	events := pb.r.snapshot()
	rename := 0
	for i, e := range events {
		if strings.HasPrefix(e, "rename history/") && strings.Contains(e, "-close-") {
			rename = i + 1
		}
	}
	if rename == 0 {
		t.Fatalf("no rename of the closing folder in %v", events)
	}
	w := qwNewWorld(t, s.tree)
	before := w.list()
	planBefore := qwPlanOnly(t, w)
	statusBefore := qwCLI(t, qwCall{}, "--dir", w.bundle(), "status")
	for i := 1; i <= 10; i++ {
		b := openBundle(t, w.bundle(), rename)
		if _, err := qwLibClose(t, context.Background(), w, s, b, qwNow.Add(time.Duration(i)*time.Minute)); err == nil || !strings.Contains(err.Error(), qwStayWords) {
			t.Fatalf("cut %d: %v", i, err)
		}
		if got := len(qwTemps(t, w.bundle())); got != i {
			t.Errorf("after %d cuts %d temporary folders stand", i, got)
		}
		qwSame(t, fmt.Sprintf("after %d cuts", i), qwVisible(before), qwVisible(w.list()))
	}
	if h := qwCLI(t, qwCall{}, "--dir", w.bundle(), "check", "history"); h.code != cli.ExitOK || h.stdout != "history: 0 ceremony records\n" || !qwOnlyLeftoverNotices(h.stderr, 10) {
		t.Errorf("check history: (%d) %q %q", h.code, h.stdout, h.stderr)
	}
	// status says in one line of its information, and in one warning, that the check of the history has notices, and nothing else of it changes
	if st := qwCLI(t, qwCall{}, "--dir", w.bundle(), "status"); st.code != statusBefore.code || st.stderr != statusBefore.stderr+"ritueel: warning: history-notices\n" || qwWithoutNoticeLine(st.stdout) != statusBefore.stdout ||
		!strings.Contains(st.stdout, "  check history has 10 notices: run it to see them\n") {
		t.Errorf("status with ten leftovers:\n(%d) %q %q\n(%d) %q %q", statusBefore.code, statusBefore.stdout, statusBefore.stderr, st.code, st.stdout, st.stderr)
	}
	if plan := qwPlanOnly(t, w); plan != planBefore {
		t.Errorf("a new plan with ten leftovers: %v, before %v", plan, planBefore)
	}
	res := qwClose(t, w.root, s.name, s.plan, "the test")
	if res.code != cli.ExitOK {
		t.Fatalf("the close after ten cuts: (%d) %s", res.code, res.stderr)
	}
	if h := qwCLI(t, qwCall{}, "--dir", w.bundle(), "check", "history"); h.code != cli.ExitOK || h.stdout != res.stdout || !qwOnlyLeftoverNotices(h.stderr, 10) {
		t.Errorf("check history after the close: (%d) %q %q", h.code, h.stdout, h.stderr)
	}
	if got := len(qwTemps(t, w.bundle())); got != 10 {
		t.Errorf("%d temporary folders stand after the close, ten were left", got)
	}
}

// A close that loses the race to the rename: another close of the same attempt, or something at the name, gets there between the look and the rename.
func TestQwACloseThatLosesTheRaceToTheRenameLeavesAtMostOneClosingFolderAndSaysWhatIsTrue(t *testing.T) {
	s := qwPick(t, "open, signatures", 5)
	closingFolder := func(w *qwWorld) string {
		return qwClosingName(s.name, qwDigestOf(qwRead(t, filepath.Join(w.bundle(), "history", s.name, "attempt.json"))))
	}
	// the call number of the rename, from a close that is not cut
	probe := qwNewWorld(t, s.tree)
	pb := openBundle(t, probe.bundle(), 0)
	if _, err := qwLibClose(t, context.Background(), probe, s, pb, qwNow); err != nil {
		t.Fatal(err)
	}
	rename := 0
	for i, e := range pb.r.snapshot() {
		if strings.HasPrefix(e, "rename history/") && strings.Contains(e, "-close-") {
			rename = i + 1
		}
	}
	race := func(t *testing.T, what string, between func(t *testing.T, w *qwWorld, cancel context.CancelFunc)) (*qwWorld, error) {
		t.Helper()
		w := qwNewWorld(t, s.tree)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		b := openBundle(t, w.bundle(), 0)
		fired := false
		b.r.hook = func(n int, desc string) {
			if n == rename && !fired {
				fired = true
				between(t, w, cancel)
			}
		}
		_, err := qwLibClose(t, ctx, w, s, b, qwNow)
		if !fired {
			t.Fatalf("%s: the rename was not reached", what)
		}
		return w, err
	}
	t.Run("another close of the same attempt, a minute later, is first", func(t *testing.T) {
		w, err := race(t, "another close", func(t *testing.T, w *qwWorld, _ context.CancelFunc) {
			if r := qwCLI(t, qwCall{now: qwNow.Add(time.Minute)}, "--dir", w.bundle(), "close", s.name, "--reason", "the first", "--confirm", s.plan); r.code != cli.ExitOK {
				t.Fatalf("the other close: (%d) %s", r.code, r.stderr)
			}
		})
		var ref *ceremony.RefusedError
		if !errors.As(err, &ref) || fmt.Sprint(ref.Reasons) != "[already-resolved]" || !strings.Contains(err.Error(), qwStayWords) ||
			!strings.Contains(err.Error(), "the attempt of the ceremony history/"+s.name+" is no longer an open attempt: something settled it while this close ran; ") {
			t.Errorf("the loser: %v", err)
		}
		if c := qwClosings(t, w.bundle()); len(c) != 1 || c[0] != closingFolder(w) {
			t.Errorf("the closing folders: %v", c)
		}
		rec := string(qwRead(t, filepath.Join(w.bundle(), "history", closingFolder(w), "record.json")))
		if !strings.Contains(rec, `"reason":"the first"`) {
			t.Errorf("the record that stands is not the winner's: %s", rec)
		}
		if h := qwCLI(t, qwCall{}, "--dir", w.bundle(), "check", "history"); h.code != cli.ExitOK || !strings.Contains(h.stdout, "history: 1 ceremony records") || !qwOnlyLeftoverNotices(h.stderr, 1) {
			t.Errorf("check history after the race: (%d) %s %s", h.code, h.stdout, h.stderr)
		}
		if st := qwCLI(t, qwCall{}, "--dir", w.bundle(), "status"); st.code == cli.ExitCritical || !strings.Contains(st.stdout, "closed attempt: "+s.name+", reason: the first\n") {
			t.Errorf("status after the race: (%d) %s", st.code, st.stdout)
		}
		if got := len(qwTemps(t, w.bundle())); got != 1 {
			t.Errorf("%d temporary folders stand, the text says that one may", got)
		}
	})
	for what, plant := range map[string]func(t *testing.T, p string){
		"an empty folder": func(t *testing.T, p string) {
			if err := os.Mkdir(p, 0o755); err != nil {
				t.Fatal(err)
			}
		},
		"a file": func(t *testing.T, p string) {
			if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"a folder with a record that is not one": func(t *testing.T, p string) {
			if err := os.Mkdir(p, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(p, "record.json"), []byte("{}"), 0o644); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run("something that is not a closing record gets to the name first: "+what, func(t *testing.T) {
			w, err := race(t, what, func(t *testing.T, w *qwWorld, _ context.CancelFunc) {
				plant(t, filepath.Join(w.bundle(), "history", closingFolder(w)))
			})
			var ref *ceremony.RefusedError
			if !errors.As(err, &ref) || fmt.Sprint(ref.Reasons) != "[closing-name-taken]" || !strings.HasSuffix(err.Error(), "; "+qwStayWords) {
				t.Errorf("the loser: %v", err)
			}
			if c := qwClosings(t, w.bundle()); len(c) != 1 {
				t.Errorf("the closing folders: %v", c)
			}
			if got := len(qwTemps(t, w.bundle())); got != 1 {
				t.Errorf("%d temporary folders stand", got)
			}
			// the attempt is still open and the next close is refused for the same reason, before anything is made
			before := w.list()
			got, res := qwOutcome(t, w, s.name, s.plan)
			want := "refused:[closing-name-taken]"
			if what == "a folder with a record that is not one" {
				// a record that is not one is a history that does not hold, which is said first
				want = "refused:[history]"
			}
			if got != want || !strings.HasSuffix(strings.TrimSpace(res.stderr), qwNothingWords) {
				t.Errorf("the next close: %s %s", got, res.stderr)
			}
			qwSame(t, "the next close", before, w.list())
		})
	}
	t.Run("the history cannot be read again after the rename failed: a failure of the run, never a name that is taken", func(t *testing.T) {
		_, err := race(t, "cancel", func(t *testing.T, w *qwWorld, cancel context.CancelFunc) {
			if e := os.Mkdir(filepath.Join(w.bundle(), "history", closingFolder(w)), 0o755); e != nil {
				t.Fatal(e)
			}
			cancel()
		})
		var ref *ceremony.RefusedError
		if err == nil || errors.As(err, &ref) {
			t.Errorf("a refusal where the run failed: %v", err)
		}
	})
}

// Something at the name of the closing folder is found before the confirmation and before a temporary folder is made: ten refusals in a row leave the
// bundle byte for byte as it was, and the words say that nothing was written.
func TestQwSomethingAtTheNameOfTheClosingFolderIsRefusedBeforeAnythingIsMadeAndTenTimesLeavesTheBundleAsItWas(t *testing.T) {
	s := qwPick(t, "open, signatures", 5)
	for what, plant := range map[string]func(t *testing.T, p string){
		"an empty folder": func(t *testing.T, p string) {
			if err := os.Mkdir(p, 0o755); err != nil {
				t.Fatal(err)
			}
		},
		"a file": func(t *testing.T, p string) {
			if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"a folder with something in it": func(t *testing.T, p string) {
			if err := os.Mkdir(p, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(p, "transcript.txt"), []byte("x\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(what, func(t *testing.T) {
			w := qwNewWorld(t, s.tree)
			digest := qwDigestOf(qwRead(t, filepath.Join(w.bundle(), "history", s.name, "attempt.json")))
			plant(t, filepath.Join(w.bundle(), "history", qwClosingName(s.name, digest)))
			before := w.list()
			for i := 0; i < 10; i++ {
				got, res := qwOutcome(t, w, s.name, s.plan)
				if got != "refused:[closing-name-taken]" || !strings.HasSuffix(strings.TrimSpace(res.stderr), qwNothingWords) || strings.Contains(res.stderr, "confirmed") {
					t.Fatalf("%d: %s\n%s", i, got, res.stderr)
				}
				// not even a wrong confirmation is asked: the refusal comes first
				if bad := qwCLI(t, qwCall{}, "--dir", w.bundle(), "close", s.name, "--reason", "x", "--confirm", strings.Repeat("0", 64)); bad.code != cli.ExitRefused {
					t.Fatalf("a wrong digest: (%d) %s", bad.code, bad.stderr)
				}
				qwSame(t, fmt.Sprintf("refusal %d", i), before, w.list())
			}
			if st := qwCLI(t, qwCall{}, "--dir", w.bundle(), "status"); st.code != cli.ExitCritical {
				t.Errorf("status: (%d) %s", st.code, st.stdout)
			}
			// a person who takes away what is there closes the attempt
			if err := os.RemoveAll(filepath.Join(w.bundle(), "history", qwClosingName(s.name, digest))); err != nil {
				t.Fatal(err)
			}
			if got, res := qwOutcome(t, w, s.name, s.plan); got != "ok" {
				t.Errorf("after the removal: %s %s", got, res.stderr)
			}
		})
	}
}

// qwPlanOnly asks for a new plan in the bundle of the world, as a person does after a stop.
func qwPlanOnly(t testing.TB, w *qwWorld) qwOut {
	t.Helper()
	args := []string{"--dir", w.bundle(), "apply", "--plan-only"}
	if _, err := os.Stat(filepath.Join(w.root, "export", "key.asc")); err == nil {
		args = append(args, "--import", filepath.Join(w.root, "export", "key.asc"))
	}
	return qwCLI(t, qwCall{}, args...)
}

// qwOnlyLeftoverNotices says that standard error holds the notice of a leftover temporary name for each of n folders, the warning line, and nothing else.
func qwOnlyLeftoverNotices(stderr string, n int) bool {
	lines := strings.Split(strings.TrimSpace(stderr), "\n")
	if len(lines) != n+1 {
		return false
	}
	for _, l := range lines[:n] {
		if !strings.HasPrefix(l, "unexpected-file history/.rt-") || !strings.HasSuffix(l, ": a leftover temporary name; it is skipped (record 0006, rule 45)") {
			return false
		}
	}
	return lines[n] == "ritueel: warning: unexpected-file"
}

// qwCancelAt is a standard error that ends the context of the run when a line that holds the trigger is written.
type qwCancelAt struct {
	buf     bytes.Buffer
	trigger string
	cancel  context.CancelFunc
}

func (w *qwCancelAt) Write(p []byte) (int, error) {
	n, err := w.buf.Write(p)
	if w.trigger != "" && strings.Contains(string(p), w.trigger) {
		w.cancel()
	}
	return n, err
}

// qwRunCancelled runs ritueel with a context that ends when the trigger is printed on standard error (at once when the trigger is empty).
func qwRunCancelled(t testing.TB, trigger string, args ...string) qwOut {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stderr := &qwCancelAt{trigger: trigger, cancel: cancel}
	if trigger == "" {
		cancel()
	}
	var stdout bytes.Buffer
	code := cli.Run(ctx, args, cli.Env{Harden: func(func(error)) error { return nil }, Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: stderr, Build: buildinfo.Info{Version: "v1.2.3", Commit: "abc"}, Now: func() time.Time { return qwNow }})
	return qwOut{code: code, stdout: stdout.String(), stderr: stderr.buf.String()}
}

// A close whose context ends while it waits, after it showed what its record would hold and before it writes (here at the last line of what it shows), writes nothing: it
// looks again right before it writes, and a look that cannot be made is a failure with exit code 1, no member of a record, and a bundle as it was. (OLD: the lines were
// printed after the confirmation, the same cancel fell between the write of the record and the check of the history, and the failure carried the record. That shape cannot be
// reached by a line of the text any more, since no line is printed between the last look and the write; the failure that carries the record is held by the test of
// internal/cli that makes closeCeremony fail after its record, TestACloseThatWroteItsRecordAndFailedCarriesTheRecordInTheFailure.)
func TestQwAClosingContextThatEndsBeforeItWritesWritesNothingAndCarriesNoMemberOfARecord(t *testing.T) {
	s := qwPick(t, "open, signatures", 5)
	t.Run("the context ends at the last line that close shows before it asks", func(t *testing.T) {
		w := qwNewWorld(t, s.tree)
		before := w.list()
		args := []string{"--dir", w.bundle(), "--output", "json", "close", s.name, "--reason", "the test", "--confirm", s.plan}
		res := qwRunCancelled(t, "this command did not look at any key directory", args...)
		o := qwDecode(t, res.stdout)
		if res.code != cli.ExitFailure || o["outcome"] != "failed" || o["exit_code"] != float64(1) || o["error"] == nil {
			t.Fatalf("the failure: (%d) %s", res.code, res.stdout)
		}
		for _, member := range []string{"ceremony", "record", "closes"} {
			if _, has := o[member]; has {
				t.Errorf("the failure has the member %s: %v", member, o)
			}
		}
		qwSame(t, "a close whose context ended before it wrote", before, w.list())
		if strings.Contains(res.stderr, "the closing record is") {
			t.Errorf("the lines say that a record was written:\n%s", res.stderr)
		}
		text := qwRunCancelled(t, "this command did not look at any key directory", "--dir", w.bundle(), "close", s.name, "--reason", "the test", "--confirm", s.plan)
		if text.code != cli.ExitFailure || text.stdout != "" {
			t.Errorf("the lines of the failure: (%d) %q", text.code, text.stdout)
		}
		if h := qwCLI(t, qwCall{}, "--dir", w.bundle(), "check", "history"); h.code != cli.ExitOK {
			t.Errorf("check history: (%d) %s", h.code, h.stderr)
		}
	})
	t.Run("a failure before the record carries none of its members", func(t *testing.T) {
		w := qwNewWorld(t, s.tree)
		before := w.list()
		res := qwRunCancelled(t, "", "--dir", w.bundle(), "--output", "json", "close", s.name, "--reason", "the test", "--confirm", s.plan)
		o := qwDecode(t, res.stdout)
		if res.code != cli.ExitFailure || o["outcome"] != "failed" {
			t.Fatalf("(%d) %s %s", res.code, res.stdout, res.stderr)
		}
		for _, member := range []string{"ceremony", "record", "closes"} {
			if _, has := o[member]; has {
				t.Errorf("the failure has the member %s: %v", member, o)
			}
		}
		qwSame(t, "a failure before the record", before, w.list())
	})
}

// qwWithoutNoticeLine is the text of status without the line that says how many notices the check of the history has.
func qwWithoutNoticeLine(text string) string {
	var out []string
	for _, l := range strings.SplitAfter(text, "\n") {
		if !strings.HasPrefix(l, "  check history has ") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "")
}
