package ceremony_test

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cli"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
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
// verified status that lists the closed attempt, and a next birth that deletes first, or asks for new labels when
// files stand under roots/.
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
	m.mbNext(slices.ContainsFunc(rec.Artifacts, func(a files.FileRef) bool { return strings.HasPrefix(a.Path, "roots/") }))
	if m.writes() != writes {
		m.t.Error("a card was changed")
	}
	for _, s := range []string{"nothing of this attempt is published", "this birth cannot be finished", "may or may not stand",
		"is not on disk", "do not delete anything by hand", "useless", "an empty folder for the revocation files"} {
		if !strings.Contains(words, s) {
			m.t.Errorf("the words of close miss %q:\n%s", s, words)
		}
	}
	if strings.Contains(words, mrPass) || strings.Contains(words, string(mmkPINs[0])) {
		m.t.Error("close prints a secret")
	}
	return words, rec
}

// mbNext holds Find after a close: with files under roots/ the labels are taken, else a birth is planned whose plan
// deletes on both cards.
func (m *mrW) mbNext(filesStand bool) {
	m.t.Helper()
	found, err := m.find()
	var r *ceremony.RefusedError
	switch {
	case filesStand:
		if !errors.As(err, &r) || !slices.Equal(r.Reasons, []string{ceremony.ReasonBirthStopped}) {
			m.t.Errorf("Find after the close, with files under roots/: %v", err)
		}
	case err != nil || !found.BearsMainKeys():
		m.t.Errorf("Find after the close: %v", err)
	}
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
	for _, file := range []string{"births.jsonl", "roots/B/", "create roots/B/attestation/", "roots/C/", "trust/", "vouches/", "/transcript", "/record.json"} {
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
			before := m.tree()
			words, err := m.suCloseRun(p.Name)
			var r *ceremony.RefusedError
			// a set of another number is a finding of the history itself
			want := ceremony.ReasonSetStands
			if name == "a set of another number" {
				want = ceremony.ReasonHistory
			}
			if !errors.As(err, &r) || !slices.Equal(r.Reasons, []string{want}) {
				t.Fatalf("close: %v\n%s", err, words)
			}
			if !maps.Equal(m.tree(), before) {
				t.Error("a refused close wrote something")
			}
		})
	}
}

// A folder inside a folder of a birth is deeper than any run writes, and close says so.
func TestTheMainKeyCloseRefusesAStrangeFolder(t *testing.T) {
	m := mrNew(t, 1)
	m.mbFull("vouches/")
	p := m.mbStop()
	m.write("roots/B/attestation/deeper/x", "x")
	words, err := m.suCloseRun(p.Name)
	var r *ceremony.RefusedError
	if !errors.As(err, &r) || !slices.Equal(r.Reasons, []string{ceremony.ReasonSetStands}) || !strings.Contains(err.Error(), "holds something that no run writes") {
		t.Fatalf("close: %v\n%s", err, words)
	}
}

// A file that changes while close waits for the person is not listed as it was shown.
func TestTheMainKeyCloseReadsTheFilesAgain(t *testing.T) {
	m := mrNew(t, 1)
	m.mbFull("vouches/")
	p := m.mbStop()
	digest := files.Digest(m.read("history/" + p.Name + "/plan.json"))
	in := &suReader{text: digest[:8] + "\n", before: func() { m.write("roots/B/root.json", "changed") }}
	out := qwCLI(t, qwCall{now: m.now.Add(time.Minute), reader: in, terminal: true}, "--dir", m.dir(), "close", p.Name, "--reason", "the run stopped")
	if out.code != cli.ExitRefused || !strings.Contains(out.stderr, "what close showed changed while it waited") {
		t.Fatalf("close: %d %s", out.code, out.stderr)
	}
	if found, _ := filepath.Glob(filepath.Join(m.dir(), "history", "*-close-*")); len(found) != 0 {
		t.Errorf("a closing record was written: %v", found)
	}
}

// mbClear takes the fault of the file system away.
func (m *mrW) mbClear() { m.fsst.at, m.fsst.onAny = 0, nil }

// mbForge rewrites the closing record, which is the end of the chain, so no other record names its digest.
func (m *mrW) mbForge(change func(rec *files.Record)) {
	m.t.Helper()
	found, err := filepath.Glob(filepath.Join(m.dir(), "history", "*-close-*", "record.json"))
	if err != nil || len(found) != 1 {
		m.t.Fatalf("closing records: %v %v", found, err)
	}
	path := "history/" + filepath.Base(filepath.Dir(found[0])) + "/record.json"
	rec, err := files.ReadRecord(m.read(path))
	if err != nil {
		m.t.Fatal(err)
	}
	change(rec)
	slices.SortFunc(rec.Artifacts, func(a, b files.FileRef) int { return strings.Compare(a.Path, b.Path) })
	data, err := rec.Canonical()
	if err != nil {
		m.t.Fatal(err)
	}
	m.write(path, string(data))
}

// mbAdd writes a file and lists it in the closing record.
func (m *mrW) mbAdd(path string) {
	m.t.Helper()
	m.write(path, "planted")
	m.mbForge(func(rec *files.Record) {
		rec.Artifacts = append(rec.Artifacts, files.FileRef{Path: path, SHA256: files.Digest([]byte("planted"))})
	})
}

// mbClosedWithSet closes a birth that stopped inside its trust set, and returns the folder of the set.
func (m *mrW) mbClosedWithSet() string {
	m.t.Helper()
	m.mbFull("vouches/")
	p := m.mbStop()
	m.mbClosed(p)
	sets, _ := filepath.Glob(filepath.Join(m.dir(), "trust", "2-*"))
	if len(sets) != 1 {
		m.t.Fatalf("sets %v", sets)
	}
	return "trust/" + filepath.Base(sets[0])
}

// mbFinding reports whether check history has a finding of the code at the path, with words in its detail.
func (m *mrW) mbFinding(code history.Code, path, words string) bool {
	m.t.Helper()
	rep, err := history.Check(context.Background(), m.fs())
	if err != nil {
		m.t.Fatal(err)
	}
	return slices.ContainsFunc(rep.Findings, func(f history.Finding) bool {
		return f.Code == code && f.Path == path && strings.Contains(f.Line(), words)
	})
}

// The set of a closed birth is held to the plan of that birth.
func TestTheMainKeyCloseForgedSetIsSeen(t *testing.T) {
	t.Run("a planted file", func(t *testing.T) {
		m := mrNew(t, 1)
		set := m.mbClosedWithSet()
		m.mbAdd(set + "/other.txt")
		if !m.mbFinding(history.PersonalSetInvalid, set+"/other.txt", "writes no file of this name") {
			t.Errorf("findings %v", m.findings())
		}
	})
	t.Run("a vouch file of another pair", func(t *testing.T) {
		m := mrNew(t, 1)
		set := m.mbClosedWithSet()
		m.mbAdd(set + "/vouches/openpgp-A-by-B.pgp")
		if !m.mbFinding(history.PersonalSetInvalid, set+"/vouches/openpgp-A-by-B.pgp", "writes no file of this name") {
			t.Errorf("findings %v", m.findings())
		}
	})
	t.Run("another number", func(t *testing.T) {
		m := mrNew(t, 1)
		set := m.mbClosedWithSet()
		other := "trust/3-" + strings.TrimPrefix(set, "trust/2-")
		if err := os.Rename(filepath.Join(m.dir(), set), filepath.Join(m.dir(), other)); err != nil {
			t.Fatal(err)
		}
		m.mbForge(func(rec *files.Record) {
			for i := range rec.Artifacts {
				rec.Artifacts[i].Path = strings.Replace(rec.Artifacts[i].Path, set+"/", other+"/", 1)
			}
		})
		if !m.mbFinding(history.PersonalSetInvalid, other, "trust number is not the one") {
			t.Errorf("findings %v", m.findings())
		}
	})
	t.Run("a bundle with a root list", func(t *testing.T) {
		m := mrNew(t, 1)
		set := m.mbClosedWithSet()
		m.write("trust/9-aaaaaaaa/root-list.json", "{}")
		if !m.mbFinding(history.PersonalSetInvalid, set, "has a root list") {
			t.Errorf("findings %v", m.findings())
		}
	})
	t.Run("an attempt that names a root", func(t *testing.T) {
		m := mrNew(t, 1)
		set := m.mbClosedWithSet()
		found, _ := filepath.Glob(filepath.Join(m.dir(), "history", "*-close-*", "record.json"))
		rec, err := files.ReadRecord(m.read("history/" + filepath.Base(filepath.Dir(found[0])) + "/record.json"))
		if err != nil {
			t.Fatal(err)
		}
		path := "history/" + rec.Closes.Ceremony + "/attempt.json"
		a, err := files.ReadAttempt(m.read(path))
		if err != nil {
			t.Fatal(err)
		}
		a.Root = "A"
		data, err := a.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		m.write(path, string(data))
		m.mbForge(func(rec *files.Record) { rec.Closes.AttemptSHA256 = files.Digest(data) })
		if len(m.findings()) == 0 {
			t.Errorf("the forged attempt is not seen for the set %s", set)
		}
	})
}

// The set of a closed birth binds no subkey and is read as no certificate of the adopted key, so a later bind runs.
func TestTheMainKeyCloseThenABindAfterASet(t *testing.T) {
	m := mrNew(t, 1)
	m.mbClosedWithSet()
	m.mbClear()
	m.request("daily", "sign")
	m.now = m.now.Add(time.Minute)
	m.mustRun()
	m.clean("after the bind")
}

// A folder without a finished file is taken as what a closed birth left only when it has the number of that birth.
func TestTheMainKeyCloseKeepsAnotherEmptyFolderAFinding(t *testing.T) {
	m := mrNew(t, 1)
	m.mbFull("create trust/")
	p := m.mbStop()
	m.mbClosed(p)
	if err := os.Mkdir(filepath.Join(m.dir(), "trust", "7-00000000"), 0o700); err != nil {
		t.Fatal(err)
	}
	if !m.mbFinding(history.TrustSetUnlisted, "trust/7-00000000", "no record lists it") {
		t.Errorf("findings %v", m.findings())
	}
}

// A closing record cannot make any file under roots/ one of a stopped birth.
func TestTheMainKeyCloseForgedRootFileIsSeen(t *testing.T) {
	for _, path := range []string{"roots/A/x", "roots/Q/root.json", "roots/B/x"} {
		t.Run(path, func(t *testing.T) {
			m := mrNew(t, 1)
			m.mbClosedWithSet()
			m.mbAdd(path)
			res, err := status.Run(context.Background(), m.fs(), m.now)
			if err == nil && res.Key != nil {
				t.Errorf("status takes the planted %s", path)
			}
		})
	}
}

// After a birth that stopped at its empty set folder, a later change that stops before or after its set is closed, and
// one that completes: the folder that the birth left stands in no way.
func TestTheMainKeyCloseThenAChangeThatStops(t *testing.T) {
	m := mrNew(t, 1)
	m.mbFull("create trust/")
	p := m.mbStop()
	m.mbClosed(p)
	m.request("daily", "sign")
	for _, at := range []string{"trust/", "/transcript"} {
		m.mbClear()
		m.now = m.now.Add(time.Minute)
		plan, found := m.mustPlan()
		m.mbFull(at)
		if _, err := m.run(plan, found); err == nil {
			t.Fatalf("%s: the change did not stop", at)
		}
		m.mbClear()
		m.suCloseStopped(plan.Name)
	}
	m.request("other", "sign")
	if err := os.RemoveAll(filepath.Join(m.dir(), "requests", "daily")); err != nil {
		t.Fatal(err)
	}
	m.now = m.now.Add(time.Minute)
	m.mustRun()
	m.clean("after the change that completes")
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
