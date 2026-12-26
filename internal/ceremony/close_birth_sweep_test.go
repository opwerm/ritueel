package ceremony_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/status"
)

// The sweep over the writes of a birth: the bundle as it is before each call that changes it, which is what a run that
// stops there leaves. Each such state is put back, closed when it holds an open attempt, and used.

// mbState is the bundle before one call that changes it.
type mbState struct {
	at    string // the call
	files map[string]mbFile
}

type mbFile struct {
	mode fs.FileMode
	data []byte
}

// mbSnapshot takes every folder and file below dir.
func mbSnapshot(t testing.TB, dir string) map[string]mbFile {
	out := map[string]mbFile{}
	if err := filepath.WalkDir(dir, func(path string, e fs.DirEntry, err error) error {
		if err != nil || path == dir {
			return err
		}
		info, err := e.Info()
		if err != nil {
			return err
		}
		f := mbFile{mode: info.Mode()}
		if !e.IsDir() {
			if f.data, err = os.ReadFile(path); err != nil {
				return err
			}
		}
		rel, err := filepath.Rel(dir, path)
		out[rel] = f
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// mbKind is what tells two states apart: the paths and the bytes, but not the random part of a temporary name nor
// what it holds, which nothing reads.
func mbKind(state map[string]mbFile) string {
	var lines []string
	for path, f := range state {
		if base := filepath.Base(path); strings.HasPrefix(base, fsx.TempPrefix) {
			path = filepath.Join(filepath.Dir(path), fsx.TempPrefix)
			f.data = nil
		}
		lines = append(lines, fmt.Sprintf("%s %v %x", path, f.mode.IsDir(), sha256.Sum256(f.data)))
	}
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}

// mbRestore makes dir hold the state and nothing else.
func mbRestore(t testing.TB, dir string, state map[string]mbFile) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			t.Fatal(err)
		}
	}
	paths := make([]string, 0, len(state))
	for p := range state {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	for _, p := range paths {
		f, path := state[p], filepath.Join(dir, p)
		if f.mode.IsDir() {
			err = os.Mkdir(path, f.mode.Perm())
		} else {
			err = os.WriteFile(path, f.data, f.mode.Perm())
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

// mbStates runs one birth that passes and returns the states that differ.
func (m *mrW) mbStates() (*ceremony.PlanOut, []mbState) {
	m.t.Helper()
	var out []mbState
	seen := map[string]bool{}
	m.fsst.onAny = func(kind, desc string) {
		if kind != "write" {
			return
		}
		state := mbSnapshot(m.t, m.dir())
		if k := mbKind(state); !seen[k] {
			seen[k] = true
			out = append(out, mbState{desc, state})
		}
	}
	p, _, err := m.birth()
	m.fsst.onAny = nil
	if err != nil {
		m.t.Fatal(err)
	}
	return p, out
}

// mbSweep holds, for the states of one part, that close, history check, status, Find and a later ceremony of another
// kind all work.
func mbSweep(t *testing.T, part int) {
	m := mrNew(t, 1)
	p, states := m.mbStates()
	if len(states) < 30 {
		t.Fatalf("%d states", len(states))
	}
	born := m.now
	for i := part; i < len(states); i += mbParts {
		what := fmt.Sprintf("state %d of %d, before %s", i+1, len(states), states[i].at)
		mbRestore(t, m.dir(), states[i].files)
		m.now = born.Add(time.Minute)
		recorded := m.exists("history/" + p.Name + "/record.json")
		if m.exists("history/"+p.Name+"/attempt.json") && !recorded {
			if words, err := m.suCloseRun(p.Name); err != nil {
				t.Errorf("%s: close: %v\n%s", what, err, words)
				continue
			}
		}
		rep, err := history.Check(context.Background(), m.fs())
		if err != nil || !rep.Clean() {
			t.Errorf("%s: check history: %v %v", what, err, m.findings())
			continue
		}
		res, err := status.Run(context.Background(), m.fs(), m.now)
		if err != nil || res.Key == nil {
			t.Errorf("%s: status: %v %+v", what, err, res)
			continue
		}
		if recorded {
			continue // the birth is whole, and this version changes nothing under a published key on a card
		}
		var r *ceremony.RefusedError
		if _, err := m.find(); err != nil && (!errors.As(err, &r) || !slices.Equal(r.Reasons, []string{ceremony.ReasonBirthStopped})) {
			t.Errorf("%s: Find: %v", what, err)
			continue
		}
		m.now = m.now.Add(time.Minute)
		m.request("daily", "sign")
		plan, found, err := m.plan()
		if err == nil {
			_, err = m.run(plan, found)
		}
		if err != nil {
			t.Errorf("%s: a change afterwards: %v", what, err)
			continue
		}
		if rep, err := history.Check(context.Background(), m.fs()); err != nil || !rep.Clean() {
			t.Errorf("%s: after the change: %v %v", what, err, m.findings())
		}
		if res, err := status.Run(context.Background(), m.fs(), m.now); err != nil || res.Key == nil {
			t.Errorf("%s: status after the change: %v", what, err)
		}
	}
}

// The sweep is cut into mbParts tests, so that each is short.
const mbParts = 12

func TestTheMainKeyCloseSweep00(t *testing.T) { mbSweep(t, 0) }
func TestTheMainKeyCloseSweep01(t *testing.T) { mbSweep(t, 1) }
func TestTheMainKeyCloseSweep02(t *testing.T) { mbSweep(t, 2) }
func TestTheMainKeyCloseSweep03(t *testing.T) { mbSweep(t, 3) }
func TestTheMainKeyCloseSweep04(t *testing.T) { mbSweep(t, 4) }
func TestTheMainKeyCloseSweep05(t *testing.T) { mbSweep(t, 5) }
func TestTheMainKeyCloseSweep06(t *testing.T) { mbSweep(t, 6) }
func TestTheMainKeyCloseSweep07(t *testing.T) { mbSweep(t, 7) }
func TestTheMainKeyCloseSweep08(t *testing.T) { mbSweep(t, 8) }
func TestTheMainKeyCloseSweep09(t *testing.T) { mbSweep(t, 9) }
func TestTheMainKeyCloseSweep10(t *testing.T) { mbSweep(t, 10) }
func TestTheMainKeyCloseSweep11(t *testing.T) { mbSweep(t, 11) }
