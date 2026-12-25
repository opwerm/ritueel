package ceremony_test

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
	"ritueel.id/ritueel/internal/status"
)

// The tests of the whole way of a set-up: the run that stops, the close of it, the plan that follows and the run that ends it. Nothing of the history
// is made by hand. The names hold SetUpLoop.

// suStopCase is one run that stops, and the close of it.
type suStopCase struct {
	// arm makes the fault of the run.
	arm  func(t *testing.T, w *cgW, h **suHand, a *suAsk)
	step string
	// stop and closed are words that the stop and the close say.
	stop, closed []string
	// refused are words of a close that refuses; fix then does what they say, and close is run again.
	refused []string
	fix     func(t *testing.T, w *cgW)
	// finishes says that the plan after the close finishes the sealed file.
	finishes bool
}

// suLoop runs the stops in their order, each with its close, and then a run that ends the set-up. before, when it is set, prepares the card and the
// person of that last run.
func suLoop(t *testing.T, stops []suStopCase, before func(t *testing.T, w *cgW, h *suHand, a *suAsk)) {
	t.Helper()
	w := suWorld(t)
	h := suNewCard(openpgpcardtest.Options{})
	finishes := false
	for i, s := range stops {
		a := suPerson()
		s.arm(t, w, &h, a)
		p, _, err := w.suRun(h, a)
		if got := p.CardSetup.Finishes != nil; got != finishes {
			t.Fatalf("run %d: finishes %t, want %t", i+1, got, finishes)
		}
		suStopped(t, "the stop", err, s.step, append(s.stop, "ritueel close "+p.Name)...)
		if t.Failed() {
			t.FailNow()
		}
		w.suDisarm(h)
		text, err := w.suCloseRun(p.Name)
		if s.refused != nil {
			if err == nil {
				t.Fatalf("run %d: close takes it: %s", i+1, text)
			}
			suHas(t, err.Error(), s.refused...)
			s.fix(t, w)
			text, err = w.suCloseRun(p.Name)
		}
		if err != nil {
			t.Fatalf("run %d: close: %v", i+1, err)
		}
		suHas(t, text, s.closed...)
		w.clean("after the close")
		finishes = s.finishes
		if got := w.suWaiting(); (len(got) == 1) != finishes || len(got) > 1 {
			t.Errorf("run %d: status says that these wait: %v", i+1, got)
		}
	}
	a := suPerson()
	if before != nil {
		before(t, w, h, a)
	}
	p, done, err := w.suRun(h, a)
	if err != nil {
		t.Fatalf("the last run: %v", err)
	}
	if got := p.CardSetup.Finishes != nil; got != finishes {
		t.Errorf("the last run: finishes %t, want %t", got, finishes)
	}
	w.suSetUp("the last run", h, done)
	if got := w.suWaiting(); len(got) != 0 {
		t.Errorf("status says that these wait: %v", got)
	}
}

// suDisarm takes away every fault of a run.
func (w *cgW) suDisarm(h *suHand) {
	h.cut, w.lineHook, w.ride = nil, nil, nil
	w.fsst.kind, w.fsst.onAny = "", nil
	w.ctx, w.cancel = context.WithCancel(context.Background())
	w.t.Cleanup(w.cancel)
}

// suWaiting are the set-ups that status says wait to be finished.
func (w *cgW) suWaiting() []status.Waiting {
	w.t.Helper()
	res, err := status.Run(context.Background(), w.fs(), w.now)
	if err != nil {
		w.t.Fatal(err)
	}
	return res.Waiting
}

// suWriteNumber is the number, among the changing calls of a whole run, of the first whose words end so.
func suWriteNumber(t *testing.T, end string) int {
	t.Helper()
	w := suWorld(t)
	if _, _, err := w.suRun(suNewCard(openpgpcardtest.Options{}), suPerson()); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, op := range w.fsst.ops() {
		if call, found := strings.CutPrefix(op, "write "); found {
			if n++; strings.HasSuffix(call, end) {
				return n
			}
		}
	}
	t.Fatalf("no call ends with %q: %q", end, w.fsst.ops())
	return 0
}

// The words of a close that lists the file of a stopped run.
var suClosedWithFile = []string{"the closing record lists the sealed file of this set-up", "the card may have its old Admin PIN, or the one in that file",
	"run ritueel apply again", "3 tries", "passphrase of the sealed file", "had before the stopped set-up"}

// The words of a close that lists no file.
var suClosedWithout = []string{"no sealed file of this set-up stands in sealed/cards/", "the card has its old Admin PIN", "it makes a new set-up"}

// suStopBeforeTheChange stops the run after its file is sealed: it is cancelled as it reads the file back, and the card is not changed.
var suStopBeforeTheChange = suStopCase{
	arm: func(_ *testing.T, w *cgW, _ **suHand, _ *suAsk) {
		w.fsst.onAny = func(kind, desc string) {
			if kind == "read" && strings.HasPrefix(desc, "read "+suSealedDir+"/") {
				w.fsst.onAny = nil
				w.cancel()
			}
		}
	},
	step: ceremony.StepSetPIN, stop: []string{"the card was not changed", "finishes this set-up with the same PIN"},
	closed: suClosedWithFile, finishes: true,
}

// suChangeLost loses the change of the Admin PIN: the card gets it when deliver is true.
func suChangeLost(deliver bool) suStopCase {
	return suStopCase{
		arm:  func(_ *testing.T, _ *cgW, h **suHand, _ *suAsk) { (*h).cut = suLose(0x24, 1, deliver) },
		step: ceremony.StepSetPIN, stop: []string{"the card may have either PIN", "finishes this set-up with the same PIN"},
		closed: suClosedWithFile, finishes: true,
	}
}

// A live run of a set-up may write its sealed file while close reads. Close then refuses and writes nothing, or its record lists the file: the file
// is put at each opening of sealed/ or sealed/cards/ that an undisturbed close makes. An opening after the record is written is that of the check of
// the history which close ends with: no record can list a file that comes so late, and close then fails and says to check the history.
func TestASetUpLoopASealedFileThatAppearsWhileCloseReads(t *testing.T) {
	data := suSealed(t, suCardFile)
	digest := files.Digest(data)
	path := files.SealedCardPath(suCardFile, digest)
	for _, folder := range []string{"sealed", suSealedDir} {
		t.Run("the folder "+folder, func(t *testing.T) {
			// run closes the open attempt of a set-up with no file, and puts the file at the nth opening of the folder (0: never).
			run := func(nth int) (opened int) {
				w := suNew(t)
				w.suCard(suCardFile, suSerial, "")
				if folder == suSealedDir {
					if err := os.MkdirAll(filepath.Join(w.dir(), filepath.FromSlash(suSealedDir)), 0o755); err != nil {
						t.Fatal(err)
					}
				}
				a := w.suOpen(suCardFile, nil, nil)
				late := false
				done, err := w.suCloseSpied(a.folder, a.digest, func(p string) {
					if p != folder {
						return
					}
					if opened++; opened == nth {
						late = len(w.suClosings()) != 0
						w.write(path, string(data))
					}
				})
				var refusal *ceremony.RefusedError
				switch {
				case late:
					t.Logf("opening %d of %s comes after the record is written", nth, folder)
					if err == nil || !strings.Contains(err.Error(), "the closing record is written") || !strings.Contains(err.Error(), "ritueel check history") {
						t.Errorf("opening %d: a file after the record: %v", nth, err)
					}
					return opened
				case err == nil:
					if wrote := w.exists(path); wrote != slices.Contains(done.Artifacts, files.FileRef{Path: path, SHA256: digest}) {
						t.Errorf("opening %d: the record lists %v, and the file stands: %t", nth, done.Artifacts, wrote)
					}
				case !errors.As(err, &refusal):
					t.Errorf("opening %d: %v", nth, err)
				case len(w.suClosings()) != 0:
					t.Errorf("opening %d: refused, and a closing record was written: %v", nth, err)
				default:
					// the same close, run again, lists the file
					done, err = w.suCloseSpied(a.folder, a.digest, func(string) {})
					if err != nil || !slices.Contains(done.Artifacts, files.FileRef{Path: path, SHA256: digest}) {
						t.Errorf("opening %d: the close after the refusal: %v", nth, err)
					}
				}
				rep, err := history.Check(context.Background(), w.fs())
				if err != nil {
					t.Fatal(err)
				}
				for _, f := range rep.Findings {
					if f.Code == history.SealedUnlisted {
						t.Errorf("opening %d: check history says %s of %s", nth, f.Code, f.Path)
					}
				}
				return opened
			}
			k := run(0)
			if k < 2 {
				t.Fatalf("close opens %s %d times", folder, k)
			}
			t.Logf("%d openings of %s", k, folder)
			for n := 1; n <= k; n++ {
				run(n)
			}
		})
	}
}

// suCloseSpied runs close on the ceremony through a file system that calls hook at each opening of a folder.
func (w *cgW) suCloseSpied(name, planDigest string, hook func(path string)) (*ceremony.CloseDone, error) {
	w.t.Helper()
	inner, err := fsx.OpenFS(w.dir())
	if err != nil {
		w.t.Fatal(err)
	}
	wr := &fsx.Writer{FS: &spyFS{in: inner, r: &rec{openHook: hook}}}
	defer func() { _ = wr.Close() }()
	w.now = w.now.Add(time.Minute)
	return ceremony.Close(context.Background(), ceremony.CloseIn{
		Writer: wr, Env: ceremony.Env{Now: func() time.Time { return w.now }, Out: ceremony.NewConsole(io.Discard, io.Discard)},
		Ceremony: name, Reason: "the run stopped", Confirm: ceremony.Confirm{Flag: true, Digest: planDigest},
	})
}

// suClosings are the folders of history/ that hold a closing record.
func (w *cgW) suClosings() (out []string) {
	w.t.Helper()
	ents, err := os.ReadDir(filepath.Join(w.dir(), "history"))
	if err != nil {
		w.t.Fatal(err)
	}
	for _, e := range ents {
		if strings.Contains(e.Name(), "-close-") {
			out = append(out, e.Name())
		}
	}
	return out
}

func TestASetUpLoopStoppedBeforeTheChange(t *testing.T) {
	suLoop(t, []suStopCase{suStopBeforeTheChange}, nil)
}

func TestASetUpLoopTheChangeArrivedAndItsAnswerWasLost(t *testing.T) {
	suLoop(t, []suStopCase{suChangeLost(true)}, nil)
}

func TestASetUpLoopTheChangeWasSentAndDidNotArrive(t *testing.T) {
	suLoop(t, []suStopCase{suChangeLost(false)}, nil)
}

func TestASetUpLoopTheRecordWasNotWritten(t *testing.T) {
	at := suWriteNumber(t, "/record.json")
	suLoop(t, []suStopCase{{
		arm: func(_ *testing.T, w *cgW, _ **suHand, _ *suAsk) {
			w.fsst.kind, w.fsst.at, w.fsst.err = "write", at, errSuCut
		},
		step: ceremony.StepRecord, stop: []string{"the card has the new Admin PIN", "finishes this set-up with the same PIN"},
		closed: suClosedWithFile, finishes: true,
	}}, nil)
}

func TestASetUpLoopStoppedBeforeAnyFileWasWritten(t *testing.T) {
	at := suWriteNumber(t, "mkdir sealed")
	suLoop(t, []suStopCase{{
		arm: func(_ *testing.T, w *cgW, _ **suHand, _ *suAsk) {
			w.fsst.kind, w.fsst.at, w.fsst.err = "write", at, errSuCut
		},
		step: ceremony.StepSeal, stop: []string{"no sealed file was written", "the card was not changed", "makes a new set-up"},
		closed: suClosedWithout,
	}}, nil)
}

func TestASetUpLoopTheFinishingStoppedToo(t *testing.T) {
	second := suChangeLost(false)
	second.stop = []string{"the card may have either PIN", "a try of its Admin PIN may be spent", "if the card has 3 tries"}
	second.closed = append([]string{"the stopped run was finishing an earlier set-up"}, suClosedWithFile...)
	suLoop(t, []suStopCase{suChangeLost(false), second}, nil)
}

func TestASetUpLoopTheFileOnTheDiskIsNotWhatWasSealed(t *testing.T) {
	suLoop(t, []suStopCase{{
		arm: func(t *testing.T, w *cgW, _ **suHand, _ *suAsk) {
			// the file is changed on the disk just before the run reads it back
			w.fsst.onAny = func(kind, desc string) {
				path, found := strings.CutPrefix(desc, "read ")
				if kind == "read" && found && strings.HasPrefix(path, suSealedDir+"/") {
					w.fsst.onAny = nil
					w.write(path, "other bytes\n")
				}
			}
		},
		step: ceremony.StepReadBack, stop: []string{"the card was not changed", "do not fit its name", "delete that file, then close", "makes a new set-up"},
		refused: []string{"does not fit its name", "stopped at read-back, the card was not changed: delete that file and close again", "nothing was written"},
		fix: func(t *testing.T, w *cgW) {
			for _, f := range w.suFiles() {
				if err := os.Remove(filepath.Join(w.dir(), filepath.FromSlash(f))); err != nil {
					t.Fatal(err)
				}
			}
		},
		closed: suClosedWithout,
	}}, nil)
}

func TestASetUpLoopTheCardRefusedBothPINs(t *testing.T) {
	neither := suStopCase{
		arm: func(_ *testing.T, _ *cgW, h **suHand, _ *suAsk) {
			*h = suNewCard(openpgpcardtest.Options{AdminPIN: suThirdPIN})
		},
		step: ceremony.StepSetPIN, stop: []string{"it has neither and was not changed", "left: 1", "if the card has 3 tries", suWayBack, suWayReset},
		closed:   []string{"the stopped run was finishing an earlier set-up", "the closing record lists the sealed file of this set-up", "3 tries"},
		finishes: true,
	}
	suLoop(t, []suStopCase{suStopBeforeTheChange, neither}, func(t *testing.T, w *cgW, h *suHand, a *suAsk) {
		refused := suPerson()
		p, _, err := w.suRun(h, refused)
		cgRefused(t, "one try", err, ceremony.ReasonPINTriesLow)
		if len(refused.calls) != 0 || w.exists("history/"+p.Name) {
			t.Errorf("asked %v", refused.calls)
		}
		// the person used the right PIN with another tool, and types it
		h.card.SetTries(3, 0, 3)
		a.pin = suThirdPIN
	})
}

// Another command closes the attempt while the run is alive. The run sees it before it changes the card.
func TestASetUpLoopIsClosedWhileItRuns(t *testing.T) {
	t.Run("before the file is written", func(t *testing.T) {
		w, h := suWorld(t), suNewCard(openpgpcardtest.Options{})
		w.suCloseDuring(t, func(kind, desc string) bool { return kind == "write" && strings.HasSuffix(desc, "mkdir sealed") })
		_, _, err := w.suRun(h, suPerson())
		file := w.suFiles()
		if len(file) != 1 {
			t.Fatalf("sealed files: %v", file)
		}
		suStopped(t, "the run", err, ceremony.StepSetPIN, "the card was not changed", "check history", "no record lists "+file[0]+", delete that file")
		if n := h.sent(0x24); n != 0 {
			t.Errorf("%d changes were sent", n)
		}
		if err := os.Remove(filepath.Join(w.dir(), filepath.FromSlash(file[0]))); err != nil {
			t.Fatal(err)
		}
		w.suLastRun(t, h, false)
	})
	t.Run("after the file is written", func(t *testing.T) {
		w, h := suWorld(t), suNewCard(openpgpcardtest.Options{})
		w.suCloseDuring(t, func(kind, desc string) bool {
			return kind == "read" && strings.HasPrefix(desc, "read "+suSealedDir+"/")
		})
		_, _, err := w.suRun(h, suPerson())
		suStopped(t, "the run", err, ceremony.StepSetPIN, "the card was not changed", "check history")
		if n := h.sent(0x24); n != 0 {
			t.Errorf("%d changes were sent", n)
		}
		w.suLastRun(t, h, true)
	})
}

// suCloseDuring closes the open attempt at the first call of the run that at takes.
func (w *cgW) suCloseDuring(t *testing.T, at func(kind, desc string) bool) {
	w.fsst.onAny = func(kind, desc string) {
		if !at(kind, desc) {
			return
		}
		w.fsst.onAny = nil
		insp, err := history.Inspect(context.Background(), w.fs())
		if err != nil || len(insp.Unfinished) != 1 {
			t.Errorf("the open attempt: %v %v", insp, err)
			return
		}
		if _, err := w.suCloseRun(insp.Unfinished[0]); err != nil {
			t.Errorf("close during the run: %v", err)
		}
	}
}

// suLastRun runs a set-up that nothing disturbs, on a history that must be clean.
func (w *cgW) suLastRun(t *testing.T, h *suHand, finishes bool) {
	t.Helper()
	w.suDisarm(h)
	w.clean("before the last run")
	p, done, err := w.suRun(h, suPerson())
	if err != nil {
		t.Fatalf("the last run: %v", err)
	}
	if got := p.CardSetup.Finishes != nil; got != finishes {
		t.Errorf("the last run: finishes %t, want %t", got, finishes)
	}
	w.suSetUp("the last run", h, done)
}
