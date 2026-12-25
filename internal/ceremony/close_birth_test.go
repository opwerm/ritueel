package ceremony_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/status"
)

// The close of a birth of main keys that stopped, at each step of the run. The names have MainKeyClose.

// mbStop runs a birth that stops.
func (m *mrW) mbStop() *ceremony.PlanOut {
	m.t.Helper()
	p, _, err := m.birth()
	var stop *ceremony.StoppedError
	if !errors.As(err, &stop) || !stop.Attempt {
		m.t.Fatalf("want a stop with an attempt: %v\n%s", err, m.console)
	}
	return p
}

// mbClosed closes the stopped birth and holds the bundle to what every command needs after it: a clean history, a
// verified status that lists the closed attempt, and no new birth, refused before any card is changed.
func (m *mrW) mbClosed(p *ceremony.PlanOut) (string, *files.Record) {
	m.t.Helper()
	writes := m.writes()
	words, err := m.suCloseRun(p.Name)
	if err != nil {
		m.t.Fatalf("close: %v\n%s", err, words)
	}
	m.clean("after the close")
	var rec *files.Record
	entries, err := os.ReadDir(filepath.Join(m.dir(), "history"))
	if err != nil {
		m.t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), "-close-") {
			if rec, err = files.ReadRecord(m.read("history/" + e.Name() + "/record.json")); err != nil {
				m.t.Fatal(err)
			}
		}
	}
	if rec == nil || rec.Closes.Ceremony != p.Name {
		m.t.Fatalf("no closing record")
	}
	res, err := status.Run(context.Background(), m.fs(), m.now)
	if err != nil || res.Key == nil || res.History == nil || len(res.Closed) != 1 || res.Closed[0].Ceremony != p.Name {
		m.t.Fatalf("status after the close: %v %+v", err, res)
	}
	var r *ceremony.RefusedError
	if _, err := m.find(); !errors.As(err, &r) || !slices.Equal(r.Reasons, []string{ceremony.ReasonBirthStopped}) {
		m.t.Errorf("Find after the close: %v", err)
	}
	if m.writes() != writes {
		m.t.Error("a card was changed")
	}
	for _, s := range []string{"nothing of this attempt is published", "this birth cannot be finished", "may or may not stand",
		"is not on disk", "do not delete anything by hand", "useless"} {
		if !strings.Contains(words, s) {
			m.t.Errorf("the words of close miss %q:\n%s", s, words)
		}
	}
	if strings.Contains(words, mrPass) || strings.Contains(words, string(mmkPINs[0])) {
		m.t.Error("close prints a secret")
	}
	return words, rec
}

// mbListed holds the closing record to list every finished file that stands under roots/B, roots/C and the new set.
func (m *mrW) mbListed(rec *files.Record, set string) {
	m.t.Helper()
	var want []string
	for path := range m.tree() {
		rel, err := filepath.Rel(m.dir(), path)
		if err != nil || strings.HasPrefix(filepath.Base(rel), ".") {
			continue
		}
		rel = filepath.ToSlash(rel)
		if strings.HasPrefix(rel, "roots/B/") || strings.HasPrefix(rel, "roots/C/") || set != "" && strings.HasPrefix(rel, set) {
			want = append(want, rel)
		}
	}
	slices.Sort(want)
	var got []string
	for _, a := range rec.Artifacts {
		got = append(got, a.Path)
	}
	if !slices.Equal(got, want) {
		m.t.Errorf("the closing record lists %v, and %v stand", got, want)
	}
}

func TestTheMainKeyCloseAfterAStopAtTheCards(t *testing.T) {
	for name, c := range map[string]struct {
		arm   func(m *mrW)
		words []string
	}{
		"before the first key": {func(m *mrW) { m.cards[0].PullBefore(rootcardtest.Point{Command: rootcardtest.GenerateKey}) },
			[]string{"the key B may exist on the card root-a, serial 101, slot 83: public key not read", "the key C may exist on the card root-b"}},
		"after the second key was made": {func(m *mrW) { m.cards[1].PullAfter(rootcardtest.Point{Command: rootcardtest.GenerateKey}) },
			[]string{"the key B was made on the card root-a", "the key C may exist on the card root-b", "lists 0 of the"}},
		"no at the fingerprints": {func(m *mrW) { m.answer = "no" },
			[]string{"the key B was made", "the key C was made", "lists 0 of the", "<fingerprint of B, not known>.compromised.asc"}},
		"a missed touch at a signature": {func(m *mrW) {
			m.onSigns = func(n int) {
				if n == 3 {
					m.cards[0].NoTouch()
					m.cards[1].NoTouch()
				}
			}
		}, []string{"the key B was made", "each signature of the plan after the last line may have been made too"}},
	} {
		t.Run(name, func(t *testing.T) {
			m := mrNew(t, 1)
			c.arm(m)
			p := m.mbStop()
			words, rec := m.mbClosed(p)
			for _, s := range c.words {
				if !strings.Contains(words, s) {
					t.Errorf("the words of close miss %q:\n%s", s, words)
				}
			}
			m.mbListed(rec, "")
		})
	}
}

// mbFull fills the disk at the first write of a file whose description holds file.
func (m *mrW) mbFull(file string) {
	m.fsst.kind, m.fsst.err = "write", errors.New("the disk is full")
	m.fsst.onAny = func(kind, desc string) {
		if kind == "write" && m.fsst.at == 0 && m.fsst.armed && strings.Contains(desc, file) {
			m.fsst.at = m.fsst.writes + 1
		}
	}
}

func TestTheMainKeyCloseAfterAStopAtTheWrites(t *testing.T) {
	for _, file := range []string{"births.jsonl", "roots/B/", "roots/C/", "trust/", "vouches/", "/transcript", "/record.json"} {
		t.Run(file, func(t *testing.T) {
			m := mrNew(t, 1)
			m.mbFull(file)
			p := m.mbStop()
			revocations := m.revocations()
			words, rec := m.mbClosed(p)
			sets, err := filepath.Glob(filepath.Join(m.dir(), "trust", "2-*"))
			if err != nil {
				t.Fatal(err)
			}
			set := ""
			if len(sets) == 1 {
				set = "trust/" + filepath.Base(sets[0]) + "/"
			}
			m.mbListed(rec, set)
			// the names of close are the names of the files that the run wrote
			for _, n := range revocations {
				if !strings.HasPrefix(n, ".") && !strings.Contains(words, n) {
					t.Errorf("close does not name the revocation file %s:\n%s", n, words)
				}
			}
			if file == "vouches/" && len(rec.Artifacts) < 8 {
				t.Errorf("a part of a set: %v", rec.Artifacts)
			}
		})
	}
}

// A cut can leave a temporary name in the set and in the folder of a key.
func TestTheMainKeyCloseSkipsTemporaryNames(t *testing.T) {
	m := mrNew(t, 1)
	m.mbFull("vouches/")
	p := m.mbStop()
	sets, _ := filepath.Glob(filepath.Join(m.dir(), "trust", "2-*"))
	if len(sets) != 1 {
		t.Fatalf("sets %v", sets)
	}
	set := "trust/" + filepath.Base(sets[0])
	m.write(set+"/"+fsx.TempPrefix+"0000000000000000", "cut")
	m.write("roots/B/"+fsx.TempPrefix+"0000000000000000", "cut")
	words, rec := m.mbClosed(p)
	if !strings.Contains(words, set+"/"+fsx.TempPrefix) {
		t.Errorf("the temporary name is not shown:\n%s", words)
	}
	for _, a := range rec.Artifacts {
		if strings.Contains(a.Path, fsx.TempPrefix) {
			t.Errorf("listed %s", a.Path)
		}
	}
}

// A folder of the set that holds no finished file is listed by no record, and the history takes it as what the closed
// birth left.
func TestTheMainKeyCloseLeavesAnEmptySetFolder(t *testing.T) {
	m := mrNew(t, 1)
	m.mbFull("create trust/")
	p := m.mbStop()
	sets, _ := filepath.Glob(filepath.Join(m.dir(), "trust", "2-*"))
	if len(sets) != 1 {
		t.Fatalf("sets %v", sets)
	}
	_, rec := m.mbClosed(p)
	m.mbListed(rec, "")
}

// Close lists nothing that a run of the plan could not have written.
func TestTheMainKeyCloseRefusesAStrangeFile(t *testing.T) {
	for name, plant := range map[string]func(m *mrW, set string){
		"under a root":           func(m *mrW, _ string) { m.write("roots/B/other.txt", "x") },
		"in the set":             func(m *mrW, set string) { m.write(set+"/other.txt", "x") },
		"a second set of a name": func(m *mrW, _ string) { m.write("trust/2-00000000/"+strings.Repeat("a", 40)+".asc", "x") },
		"a set of another number": func(m *mrW, _ string) {
			m.write("trust/7-00000000/"+strings.Repeat("a", 40)+".asc", "x")
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := mrNew(t, 1)
			m.mbFull("vouches/")
			p := m.mbStop()
			sets, _ := filepath.Glob(filepath.Join(m.dir(), "trust", "2-*"))
			plant(m, "trust/"+filepath.Base(sets[0]))
			words, err := m.suCloseRun(p.Name)
			var r *ceremony.RefusedError
			if !errors.As(err, &r) {
				t.Fatalf("close: %v\n%s", err, words)
			}
		})
	}
}

// What the closing record lists is held to its digest, and the record itself to the history.
func TestTheMainKeyCloseThatIsChangedAfterwardsIsSeen(t *testing.T) {
	m := mrNew(t, 1)
	m.mbFull("/transcript")
	p := m.mbStop()
	_, rec := m.mbClosed(p)
	path := rec.Artifacts[0].Path
	m.write(path, "changed")
	res, err := status.Run(context.Background(), m.fs(), m.now)
	if err != nil || res.Key != nil {
		t.Errorf("status with a changed file: %v %+v", err, res)
	}
}
