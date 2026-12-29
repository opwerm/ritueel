package ceremony_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/prompt"
	"ritueel.id/ritueel/internal/rootcard"
)

// The tests of the run of a birth at its edges: what happens to the bundle, the cards, the folder of the revocation
// files and the person while it runs. The names have MainKeyRun.

// mrFailWrite makes the first write of the bundle after the attempt whose description has the part fail.
func mrFailWrite(m *mrW, part string) {
	m.fsst.kind, m.fsst.err = "write", errors.New("the disk is full")
	m.fsst.onAny = func(kind, desc string) {
		if kind == "write" && m.fsst.at == 0 && m.fsst.armed && strings.Contains(desc, part) {
			m.fsst.at = m.fsst.writes + 1
		}
	}
}

// mrCloseConsole closes the console at the first line after the key of the label was made.
func mrCloseConsole(m *mrW, label string) {
	closed := false
	m.calls.born = func(l string, _ *rootcard.Born) { closed = closed || l == label }
	m.lineHook = func() error {
		if closed {
			return errors.New("the pipe is closed")
		}
		return nil
	}
}

// mrStop is one way to stop a birth after its attempt: how it is armed, the step and the words of the stop.
type mrStop struct {
	arm  func(m *mrW)
	step string
	says string
}

// mrStops makes each stop. mrW.stopped refuses the words of a refusal before the attempt.
func mrStops(t *testing.T, cases map[string]mrStop) {
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			m := mrNew(t, 1)
			c.arm(m)
			m.stopped(c.step, c.says)
		})
	}
}

// The stops after the attempt that other tests do not make: here those up to the fingerprints, below the later ones.
func TestTheMainKeyRunEveryStopUpToTheFingerprints(t *testing.T) {
	mrStops(t, map[string]mrStop{
		"another attempt at the second look": {func(m *mrW) {
			done := false
			m.fsst.onAny = func(kind, _ string) {
				if kind == "read" && m.fsst.armed && !done {
					done = true
					m.write("history/20200101T000000Z-apply/attempt.json", "{}")
				}
			}
		}, ceremony.StepLookAgain, ""},
		"the console closed before the second birth": {func(m *mrW) { mrCloseConsole(m, "B") }, ceremony.StepMainKeyBirth, "a line could not be shown"},
		"the console closed at the fingerprints":     {func(m *mrW) { mrCloseConsole(m, "C") }, ceremony.StepMainKeyShow, "a line could not be shown"},
		"the fingerprints interrupted": {func(m *mrW) { m.yesErr = prompt.ErrInterrupted },
			ceremony.StepMainKeyShow, "was not read"},
		"the fingerprints not read": {func(m *mrW) { m.yesErr = errors.New("test: read") },
			ceremony.StepMainKeyShow, "was not read"},
		"the fingerprints panic": {func(m *mrW) { m.onYes = func() { panic("test") } },
			ceremony.StepMainKeyShow, "it panicked"},
		"cancelled at the fingerprints": {func(m *mrW) { m.onYes = m.cancel }, ceremony.StepMainKeyShow, "was not read"},
	})
}

func TestTheMainKeyRunEveryStopAfterTheFingerprints(t *testing.T) {
	mrStops(t, map[string]mrStop{
		"a card that does not open again": {func(m *mrW) {
			m.signErr = func(n int) error {
				if n == 3 {
					return rootcard.ErrNoCard
				}
				return nil
			}
		}, ceremony.StepMainKeyUnlock, "did not open for its signatures"},
		"a birth line not appended": {func(m *mrW) { mrFailWrite(m, "write history/20261127T150000Z-apply/births.jsonl") },
			ceremony.StepMainKeyBirth, "a key B may exist"},
		"a signature line not appended": {func(m *mrW) { mrFailWrite(m, "write history/20261127T150000Z-apply/signatures.jsonl") },
			ceremony.StepMainKeySign, "signature"},
		"a journal that does not read back": {func(m *mrW) { m.fsst.flip, m.fsst.flipAt = "births.jsonl", 1 }, ceremony.StepJournals, ""},
	})
}

func TestTheMainKeyRunStopsAtItsOwnCheck(t *testing.T) {
	m := mrNew(t, 1)
	m.fsst.flip, m.fsst.flipAt = "20261127T150000Z-apply/record.json", 2
	_, _, err := m.birth()
	var stop *ceremony.StoppedError
	if !errors.As(err, &stop) || stop.Step != ceremony.StepCheck {
		t.Fatalf("%v", err)
	}
	m.noStaleWords(stop.Msg)
}

func TestTheMainKeyRunCancelled(t *testing.T) {
	t.Run("between a born key and its line", func(t *testing.T) {
		m := mrNew(t, 1)
		m.calls.born = func(string, *rootcard.Born) { m.cancel() }
		p, _ := m.stopped(ceremony.StepMainKeyBirth, "a key B may exist")
		if !strings.Contains(string(m.read("history/"+p.Name+"/births.jsonl")), `"label":"B"`) {
			t.Error("the line of the born key was not written")
		}
	})
	t.Run("before the revocation files", func(t *testing.T) {
		m := mrNew(t, 1)
		lines := 0
		m.fsst.onAny = func(kind, desc string) {
			// the journal is flushed when it is made and with each line: the ninth line is that of the last signature
			if kind == "write" && strings.HasPrefix(desc, "sync-file ") && strings.HasSuffix(desc, "signatures.jsonl") {
				if lines++; lines == 10 {
					m.cancel()
				}
			}
		}
		m.stopped(ceremony.StepArtifacts, "these revocation files stand")
		if n := len(m.revocations()); n != 4 {
			t.Errorf("%d revocation files after %d lines", n, lines)
		}
	})
	t.Run("at a prompt before the attempt", func(t *testing.T) {
		m := mrNew(t, 1)
		m.onPIN = m.cancel
		p, found := m.mkyPlan()
		writes := m.writes()
		_, err := m.run(p, found)
		if !errors.Is(err, context.Canceled) || m.writes() != writes || m.exists("history/"+p.Name) {
			t.Errorf("%v", err)
		}
	})
}

// mrBroken is a folder of revocation files whose writes fail as st says.
func mrBroken(t *testing.T, st *qsFSState) {
	t.Helper()
	t.Cleanup(ceremony.ReplaceRevocationFolderForTest(func(path string) (*fsx.Writer, error) {
		inner, err := fsx.OpenFS(path)
		if err != nil {
			return nil, err
		}
		return &fsx.Writer{FS: &qsFS{in: inner, st: st}}, nil
	}, nil))
}

func TestTheMainKeyRunTriesTheRevocationFolderFirst(t *testing.T) {
	refusedAt := func(t *testing.T, m *mrW, says ...string) {
		t.Helper()
		p, found := m.mkyPlan()
		m.refused(p, found, says...)
		if len(m.asked) != 0 {
			t.Errorf("asked %v", m.asked)
		}
	}
	t.Run("not writable", func(t *testing.T) {
		m := mrNew(t, 1)
		if err := os.Chmod(m.revDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(m.revDir, 0o700) })
		refusedAt(t, m, "cannot be written")
	})
	for name, fault := range map[string]error{"read-only": syscall.EROFS, "full": syscall.ENOSPC, "no rename": syscall.EINVAL} {
		t.Run(name, func(t *testing.T) {
			m := mrNew(t, 1)
			at := "create"
			switch name {
			case "full":
				at = "write"
			case "no rename":
				at = "rename"
			}
			st := &qsFSState{kind: "write", err: fault}
			st.onAny = func(kind, desc string) {
				if kind == "write" && st.at == 0 && strings.HasPrefix(desc, at+" ") {
					st.at = st.writes + 1
				}
			}
			mrBroken(t, st)
			refusedAt(t, m, "did not take a test file of 16384 bytes", "disk of your own")
		})
	}
	t.Run("the test file cannot be removed", func(t *testing.T) {
		m := mrNew(t, 1)
		t.Cleanup(ceremony.ReplaceRevocationFolderForTest(nil, func(string) error { return fs.ErrPermission }))
		p, found := m.mkyPlan()
		_, err := m.run(p, found)
		if err == nil || !strings.Contains(err.Error(), "the test file ritueel-write-probe-") || !strings.Contains(err.Error(), "cannot be removed") || len(m.asked) != 0 {
			t.Errorf("%v", err)
		}
	})
}

// mrPlanWritten holds a refusal of the direct form after its plan folder was written.
func (m *mrW) mrPlanWritten(p *ceremony.PlanOut, err error, says string) {
	m.t.Helper()
	var stopped *ceremony.StoppedError
	switch {
	case err == nil || errors.As(err, &stopped):
		m.t.Fatalf("want a refusal: %v", err)
	case !m.exists("history/"+p.Name+"/plan.json") || m.exists("history/"+p.Name+"/attempt.json"):
		m.t.Errorf("the folder of the plan: %v", err)
	case !strings.Contains(err.Error(), says) || !strings.Contains(err.Error(), "this run wrote the plan folder history/"+p.Name):
		m.t.Errorf("the words: %v", err)
	case strings.Contains(err.Error(), "nothing was written"):
		m.t.Errorf("the words say that nothing was written: %v", err)
	}
}

func TestTheMainKeyRunRefusesAfterThePlanFolder(t *testing.T) {
	t.Run("the folder is tried again", func(t *testing.T) {
		m := mrNew(t, 1)
		n := 0
		t.Cleanup(ceremony.ReplaceRevocationFolderForTest(nil, func(path string) error {
			if n++; n == 2 {
				return fs.ErrPermission
			}
			return os.Remove(path)
		}))
		p, _, err := m.birth()
		m.mrPlanWritten(p, err, "cannot be removed")
	})
	t.Run("the bundle changes during the questions", func(t *testing.T) {
		m := mrNew(t, 1)
		changed := false
		m.onPIN = func() {
			if !changed {
				changed = true
				m.mkyRoot("2027-05-26", "2027-06-26")
			}
		}
		p, _, err := m.birth()
		m.mrPlanWritten(p, err, "the plan")
	})
}

// A card is opened for its first look, for the proof of its management key and for the birth. The cards of the birth are open before the plan folder
// is written, so none of these leaves a file.
func TestTheMainKeyRunRefusesACardThatDoesNotOpen(t *testing.T) {
	for at := 1; at <= 6; at++ {
		t.Run(fmt.Sprint(at), func(t *testing.T) {
			m := mrNew(t, 1)
			m.birthErr = func(n int) error {
				if n == at {
					return rootcard.ErrNoCard
				}
				return nil
			}
			p, found := m.mkyPlan()
			m.refused(p, found, "was not found")
			if m.births != at || m.exists("history/"+p.Name) {
				t.Errorf("%d openings", m.births)
			}
		})
	}
}

func TestTheMainKeyRunLooksAtTheClockAfterTheQuestions(t *testing.T) {
	m := mrNew(t, 1)
	m.onPIN = func() { m.now = m.now.Add(13 * time.Hour) }
	p, found := m.mkyPlan()
	m.refused(p, found, "24")
}

func TestTheMainKeyRunOfASavedPlan(t *testing.T) {
	m := mrNew(t, 1)
	p, found := m.mkyPlan()
	m.save(p, found)
	ride := m.ride
	m.ride = func(in *ceremony.RunIn) {
		ride(in)
		in.Env.Self = func() (buildinfo.Program, error) {
			return buildinfo.Program{Version: "v9.9.9", OSArch: "linux/amd64", SHA256: strings.Repeat("ab", 32)}, nil
		}
	}
	var refusal *ceremony.RefusedError
	if _, err := m.run(p, nil); !errors.As(err, &refusal) || refusal.Reasons[0] != ceremony.ReasonPlanVersion || len(m.asked) != 0 {
		t.Errorf("another version: %v", err)
	}
	m.ride = ride
	if _, err := m.run(p, nil); err != nil {
		t.Fatalf("the saved plan: %v", err)
	}
	m.clean("after the birth of a saved plan")
	m.asked = nil
	writes := m.writes()
	if _, err := m.run(p, nil); !errors.As(err, &refusal) || m.writes() != writes || len(m.asked) != 0 {
		t.Errorf("a used plan: %v", err)
	}
}

func TestTheMainKeyRunRefusesAnOpenAttempt(t *testing.T) {
	m := mrNew(t, 1)
	p, found := m.mkyPlan()
	m.save(p, found)
	attempt, err := (&files.Attempt{Version: files.FormatVersion, Ceremony: p.Name, PlanSHA256: p.SHA256, StartedAt: "2026-11-27T15:00:00Z"}).Canonical()
	if err != nil {
		t.Fatal(err)
	}
	m.write("history/"+p.Name+"/attempt.json", string(attempt))
	writes := m.writes()
	if _, err := m.run(p, nil); err == nil || !strings.Contains(err.Error(), p.Name) || m.writes() != writes || len(m.asked) != 0 {
		t.Errorf("%v", err)
	}
}

func TestTheMainKeyRunRefusesASealedFile(t *testing.T) {
	for name, c := range map[string]struct {
		alter func(card string, ceremonyName *string, gen *int)
		says  string
	}{
		"of another ceremony": {func(card string, name *string, _ *int) {
			if card == "root-b" {
				*name = "20200101T000000Z-apply"
			}
		}, "is of another ceremony"},
		"of another generation": {func(card string, _ *string, gen *int) {
			if card == "root-b" {
				*gen = 2
			}
		}, "does not open as the sealed file"},
	} {
		t.Run(name, func(t *testing.T) {
			m := mrNewWith(t, 1, c.alter)
			p, found := m.mkyPlan()
			m.refused(p, found, c.says)
		})
	}
	t.Run("one that the record does not list", func(t *testing.T) {
		m := mrNew(t, 1)
		p, found := m.mkyPlan()
		listed := p.MainKeyBirth.Keys[1].SealedFile.Path
		m.write(listed, string(mrSealed(t, "root-b", "202", "20200101T000000Z-apply", 1, mmkKeys[1])))
		// the history of the bundle finds it before any passphrase is asked
		m.refused(p, found, "fails its own check")
		if len(m.asked) > 0 {
			t.Errorf("asked %q", m.asked)
		}
	})
}

// A placeholder that stands already needs no touch, and the count of the touches says so.
func TestTheMainKeyRunCountsTheTouchesItAsksFor(t *testing.T) {
	m := mrNew(t, 1)
	card := m.cards[1].Open(rootcard.JobBirth)
	if err := card.ProveManagementKey(context.Background(), mmkKeys[1]); err != nil {
		t.Fatal(err)
	}
	if _, err := card.WritePlaceholder(context.Background(), mmkKeys[1]); err != nil {
		t.Fatal(err)
	}
	if err := card.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.birth(); err != nil {
		t.Fatal(err)
	}
	words := m.console.String()
	if !strings.Contains(words, "touch 12 of 12:") || strings.Contains(words, " of 13:") {
		t.Errorf("the count:\n%s", words)
	}
}

// A revocation file that fails does not keep the others from being written, and the words say which are lost.
func TestTheMainKeyRunWritesTheOtherRevocationFiles(t *testing.T) {
	m := mrNew(t, 1)
	st := &qsFSState{kind: "write", err: errors.New("test: the rename failed")}
	st.onAny = func(kind, desc string) {
		if kind == "write" && st.at == 0 && strings.HasPrefix(desc, "rename ") && strings.HasSuffix(desc, ".superseded.asc") {
			st.at = st.writes + 1
		}
	}
	mrBroken(t, st)
	_, msg := m.stoppedLosing("these revocation files do not stand whole under their names, so this birth cannot be finished: ", "each may hold a revocation", "keep every file")
	written := 0
	for _, n := range m.revocations() {
		if strings.HasSuffix(n, ".asc") {
			written++
		}
	}
	_, lost, _ := strings.Cut(msg, "cannot be finished: ")
	if written != 3 || !strings.Contains(lost, ".superseded.asc") {
		t.Errorf("%d files written: %s", written, msg)
	}
}

// stoppedLosing is mrW.stopped for a stop at the revocation files.
func (m *mrW) stoppedLosing(says ...string) (*ceremony.PlanOut, string) {
	m.t.Helper()
	return m.stopped(ceremony.StepRevocationFiles, says...)
}

// blindFS is a folder whose listing fails at one call.
type blindFS struct {
	fsx.FS
	listed, blind int
}

func (f *blindFS) ReadDir() ([]fs.DirEntry, error) {
	if f.listed++; f.listed == f.blind {
		return nil, errors.New("test: the listing failed")
	}
	return f.FS.ReadDir()
}

// The test of the folder removes only what it made itself: a temporary file of an earlier birth may hold a revocation.
func TestTheMainKeyRunKeepsTheLeftoverOfAnEarlierBirth(t *testing.T) {
	// the listing of the folder is the first call, the one before the test file the second
	for says, blind := range map[string]int{"did not take a test file": 0, "cannot be listed": 2} {
		t.Run(says, func(t *testing.T) {
			m := mrNew(t, 1)
			old := filepath.Join(m.revDir, fsx.TempPrefix+"earlier")
			if err := os.WriteFile(old, []byte("a revocation"), 0o600); err != nil {
				t.Fatal(err)
			}
			st := &qsFSState{kind: "write", err: syscall.ENOSPC}
			st.onAny = func(kind, desc string) {
				if kind == "write" && st.at == 0 && strings.HasPrefix(desc, "write ") {
					st.at = st.writes + 1
				}
			}
			t.Cleanup(ceremony.ReplaceRevocationFolderForTest(func(path string) (*fsx.Writer, error) {
				inner, err := fsx.OpenFS(path)
				if err != nil {
					return nil, err
				}
				return &fsx.Writer{FS: &blindFS{FS: &qsFS{in: inner, st: st}, blind: blind}}, nil
			}, nil))
			p, found := m.mkyPlan()
			m.refused(p, found, says)
			if b, err := os.ReadFile(old); err != nil || string(b) != "a revocation" {
				t.Errorf("the leftover of an earlier birth: %q, %v", b, err)
			}
		})
	}
}
