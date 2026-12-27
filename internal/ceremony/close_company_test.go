//go:build linux || darwin

package ceremony_test

import (
	"context"
	"errors"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	rootbundle "ritueel.id/ritueel/internal/bundle"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/rootlist"
	"ritueel.id/ritueel/internal/trustset"
)

// The tests of close for a stopped birth of a company's root: every stop is made by the run itself and closed by the
// real close. The names start with cc.

// ccClose closes the attempt of the plan p of the bundle at the time at, holds the history to be clean after it and
// returns what close showed.
func ccClose(t *testing.T, dir, name, digest string, at time.Time) string {
	t.Helper()
	out := qwCLI(t, qwCall{now: at}, "--dir", dir, "close", name, "--reason", "a test stop", "--confirm", digest)
	if out.code != 0 {
		t.Fatalf("close: %d %q", out.code, out.stderr)
	}
	rep, err := history.Check(context.Background(), pfOpen(t, dir))
	if err != nil || !rep.Clean() {
		t.Fatalf("history after the close: %v %+v\n%s", err, rep, out.stderr)
	}
	return out.stderr
}

// ccPlan is the plan of the next birth at the time at, and the slots that it deletes first, as "serial/slot".
func ccPlan(t *testing.T, dir string, at time.Time) (p *ceremony.PlanOut, offered []string, err error) {
	t.Helper()
	env := aoClockEnv()
	env.Now = func() time.Time { return at }
	found, err := ceremony.Find(context.Background(), ceremony.FindInput{FS: pfOpen(t, dir), Now: env.Now})
	if err != nil {
		return nil, nil, err
	}
	if p, err = ceremony.MakeCompanyPlan(found, env); err != nil {
		return nil, nil, err
	}
	for _, k := range p.CompanyBirth.Keys {
		h := k.HalfBorn
		if h == nil {
			continue
		}
		slots := files.RootCardSlots(k.Row)
		for slot, key := range map[string]*files.HalfBornKey{slots[0]: h.X509Root, slots[1]: h.OpenPGPPrimary, slots[3]: h.BackupRecovery} {
			if key != nil {
				offered = append(offered, k.Serial+"/"+slot)
			}
		}
		if k.Row != 3 {
			t.Errorf("a delete outside the row of the company: row %d", k.Row)
		}
	}
	slices.Sort(offered)
	return p, offered, nil
}

// ccRelabel gives both keys new labels, C and D.
func ccRelabel(t *testing.T, w *crunW) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(w.dir, "ritueel.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cbWrite(t, w.dir, "ritueel.yaml", strings.NewReplacer("label: B", "label: D", "label: A", "label: C").Replace(string(data)))
}

// ccNoRoots holds that the bundle gives no roots, with the words.
func ccNoRoots(t *testing.T, dir, words string) {
	t.Helper()
	b, err := rootbundle.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	if roots, _, err := b.Roots(); err == nil || roots != nil || !strings.Contains(err.Error(), words) {
		t.Errorf("roots %d: %v, want %q", len(roots), err, words)
	}
}

// ccAfter closes the stopped birth and holds the next plan to what stands: want deletes, every key on a card among
// them.
func ccAfter(t *testing.T, w *crunW, want int, words []string) {
	t.Helper()
	held := w.held()
	shown := ccClose(t, w.dir, w.plan.Name, w.plan.SHA256, aoClock.Add(time.Hour))
	for _, s := range words {
		if !strings.Contains(shown, s) {
			t.Errorf("not said: %q in %s", s, shown)
		}
	}
	w.console.WriteString(shown)
	w.noSecret(nil)
	_, offered, err := ccPlan(t, w.dir, aoClock.Add(2*time.Hour))
	var refusal *ceremony.RefusedError
	if errors.As(err, &refusal) && slices.Equal(refusal.Reasons, []string{ceremony.ReasonBirthStopped}) &&
		strings.Contains(refusal.Msg, "give both keys new labels") {
		if !strings.Contains(shown, "give both keys new labels") {
			t.Errorf("close did not say that new labels are needed: %s", shown)
		}
		ccRelabel(t, w)
		_, offered, err = ccPlan(t, w.dir, aoClock.Add(2*time.Hour))
	}
	if err != nil {
		t.Fatal(err)
	}
	if len(offered) != want {
		t.Errorf("%d deletes, want %d: %q", len(offered), want, offered)
	}
	for _, at := range held {
		if !slices.Contains(offered, at) {
			t.Errorf("a key stands in %s and no delete is planned", at)
		}
	}
}

// ccCall fails the call of a card.
func ccCall(name string) func(w *crunW) {
	return func(w *crunW) {
		w.before = func(c string) error {
			if c == name {
				return errors.New("test: the card is gone")
			}
			return nil
		}
	}
}

func TestCloseCompanyBirthStoppedAtTheCards(t *testing.T) {
	for name, c := range map[string]struct {
		set   func(w *crunW)
		words []string
	}{
		"the first placeholder": {ccCall("202/86 placeholder"), []string{
			"the X.509 root key of the label B may exist in slot 86 of the card root-b, serial 202",
			"its PIN was not changed", "the closing record lists sealed/cards/root-a-", "writes into the folder of --revocation-dir only after every signature",
			"the labels in root_keys of ritueel.yaml can stay as they are", "keep them until a birth has its record"}},
		"a key": {ccCall("101/87 make"), []string{
			"the OpenPGP primary key of the label A may exist in slot 87 of the card root-a",
			"the X.509 root key of the label B exists in slot 86 of the card root-b, serial 202: public key SHA-256 "}},
		"the recovery proof": {ccCall("101/89 agree"), []string{
			"the backup recovery key of the label A exists in slot 89 of the card root-a", ", not proven to agree", ", proven to agree"}},
	} {
		t.Run(name, func(t *testing.T) {
			w := crunNew(t, ckOptions{})
			c.set(w)
			if _, err := w.run(aoClock, nil); err == nil {
				t.Fatal("no stop")
			}
			ccAfter(t, w, 6, c.words)
		})
	}
}

func TestCloseCompanyBirthStoppedAtTheSignatures(t *testing.T) {
	for name, c := range map[string]struct {
		set   func(w *crunW)
		words []string
	}{
		"a PIN": {func(w *crunW) { w.signs["101 x509-root"] = "pin" }, []string{"the journal of signatures lists 3 of the 11 signatures",
			"each signature of the plan after the last line may have been made too"}},
		"the folder outside is gone": {func(w *crunW) {
			w.before = func(c string) error {
				if c == "101/89 agree" {
					if err := os.RemoveAll(w.out); err != nil {
						w.t.Fatal(err)
					}
				}
				return nil
			}
		}, []string{"lists 11 of the 11 signatures", ".removal.jws", ".compromised.asc", "never publish them", "worthless"}},
	} {
		t.Run(name, func(t *testing.T) {
			w := crunNew(t, ckOptions{})
			c.set(w)
			if _, err := w.run(aoClock, nil); err == nil {
				t.Fatal("no stop")
			}
			ccAfter(t, w, 6, c.words)
		})
	}
}

// ccWrites are the files that a whole birth with these options writes, in order.
func ccWrites(t *testing.T, o ckOptions) []string {
	t.Helper()
	dry := &qsFSState{kind: "write", err: errors.New("test: the disk is gone")}
	if _, err := crunNew(t, o).run(aoClock, func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: dry} }); err != nil {
		t.Fatal(err)
	}
	var writes []string
	for _, op := range dry.ops() {
		if strings.HasPrefix(op, "write ") {
			writes = append(writes, op)
		}
	}
	return writes
}

// Every kind of file that a stop can leave a part of. The labels change where a file stands under roots/.
func TestCloseCompanyBirthStoppedAtAWrite(t *testing.T) {
	o := ckOptions{noRecovery: true, both: true}
	writes := ccWrites(t, o)
	find := func(part string, last bool) int {
		at := slices.IndexFunc(writes, func(op string) bool { return strings.Contains(op, part) })
		for i := at + 1; last && i < len(writes); i++ {
			if strings.Contains(writes[i], part) {
				at = i
			}
		}
		return at
	}
	for name, c := range map[string]struct {
		part  string
		last  bool
		keys  int
		roots string
		words string
	}{
		"the first sealed file": {"sealed/cards", false, 0, "", "no key of this birth was made"},
		// both sealed files stand and the journal is empty: nothing on disk says that no key was touched
		"behind the second file":   {"sealed/cards", true, 4, "", "may exist in slot 86 of the card root-b"},
		"a root file of the B":     {"roots/B", false, 4, "", "the closing record lists the files that the stopped run left"},
		"the first trust set file": {"trust/", false, 4, "", "roots/B/root.json, digest "},
		"the last trust set file":  {"trust/", true, 4, "not finished", "trust/1-"},
		"the transcript":           {"transcript.txt", false, 4, "not finished", "trust/1-"},
		"the record":               {"record.json", false, 4, "not finished", "trust/1-"},
	} {
		t.Run(name, func(t *testing.T) {
			at := find(c.part, c.last)
			w := crunNew(t, o)
			st := &qsFSState{kind: "write", at: at + 1, err: errors.New("test: the disk is gone")}
			if _, err := w.run(aoClock, func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: st} }); err == nil || at < 0 {
				t.Fatalf("no stop at write %d: %q", at, writes)
			}
			if c.roots != "" {
				ccNoRoots(t, w.dir, c.roots)
			}
			ccAfter(t, w, c.keys, []string{c.words})
		})
	}
}

// ccKill is a bundle folder that calls then after the file number at was put into sealed/cards/.
type ccKill struct {
	fsx.FS
	path string
	at   int
	n    *int
	then func()
}

func (f *ccKill) OpenDir(name string) (fsx.FS, error) {
	d, err := f.FS.OpenDir(name)
	if err != nil {
		return nil, err
	}
	return &ccKill{FS: d, path: path.Join(f.path, name), at: f.at, n: f.n, then: f.then}, nil
}

func (f *ccKill) RenameNoReplace(oldName, newName string) error {
	err := f.FS.RenameNoReplace(oldName, newName)
	if err == nil && f.path == files.SealedCardsDir {
		if *f.n++; *f.n == f.at {
			f.then()
		}
	}
	return err
}

// A run that is killed shows no words of a stop. What the next apply says leads to a clean history and a new plan.
func TestCloseCompanyBirthKilledAfterASealedFile(t *testing.T) {
	openName := regexp.MustCompile(`an attempt is open in history/([^:]+):`)
	for n, deletes := range map[int]int{1: 0, 2: 6} {
		w := crunNew(t, ckOptions{})
		killed, copied := t.TempDir(), 0
		// what stands on the disk at this moment is what a kill leaves
		snapshot := func() {
			copied++
			if err := os.CopyFS(killed, os.DirFS(w.dir)); err != nil {
				t.Fatal(err)
			}
		}
		count := 0
		if _, err := w.run(aoClock, func(f fsx.FS) fsx.FS { return &ccKill{FS: f, at: n, n: &count, then: snapshot} }); err != nil || copied != 1 {
			t.Fatalf("%d: %v, %d copies", n, err, copied)
		}
		if got := len(cpSealedFiles(t, killed)); got != n {
			t.Fatalf("%d sealed files, want %d", got, n)
		}
		apply := func() qwOut {
			return qwCLI(t, qwCall{now: aoClock.Add(2 * time.Hour)}, "--dir", killed, "apply", "--plan-only")
		}
		out := apply()
		m := openName.FindStringSubmatch(out.stderr)
		if out.code == 0 || m == nil || !strings.Contains(out.stderr, "until it is closed with ritueel close, the name of that folder and --reason") ||
			strings.Contains(out.stderr, "not built") {
			t.Fatalf("%d: %d %q", n, out.code, out.stderr)
		}
		planned, err := os.ReadFile(filepath.Join(killed, "history", m[1], files.PlanFile))
		if err != nil {
			t.Fatal(err)
		}
		ccClose(t, killed, m[1], files.Digest(planned), aoClock.Add(time.Hour))
		if out := apply(); out.code != 0 {
			t.Fatalf("%d: no plan after the close: %d %q", n, out.code, out.stderr)
		}
		if _, offered, err := ccPlan(t, killed, aoClock.Add(2*time.Hour)); err != nil || len(offered) != deletes {
			t.Errorf("%d: %v, deletes %q, want %d", n, err, offered, deletes)
		}
	}
}

// A file that is not what was sealed is listed by no record: close refuses it before it writes, and takes the bundle
// once the file is moved out.
func TestCloseCompanyBirthRefusesAFileThatDoesNotFit(t *testing.T) {
	w := crunNew(t, ckOptions{})
	w.signs["101 openpgp-primary"] = "open"
	if _, err := w.run(aoClock, nil); err == nil {
		t.Fatal("no stop")
	}
	sealed := cpSealedFiles(t, w.dir)
	data, err := os.ReadFile(sealed[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sealed[0], append(data, 'x'), 0o600); err != nil {
		t.Fatal(err)
	}
	before := tree(t, w.dir)
	out := qwCLI(t, qwCall{now: aoClock.Add(time.Hour)}, "--dir", w.dir, "close", w.plan.Name, "--reason", "a test stop", "--confirm", w.plan.SHA256)
	sameTree(t, "close", before, tree(t, w.dir))
	if out.code == 0 || !strings.Contains(out.stderr, filepath.Base(sealed[0])) || !strings.Contains(out.stderr, "move it out of the bundle, keep it and close again") {
		t.Fatalf("%d %q", out.code, out.stderr)
	}
	if err := os.Rename(sealed[0], filepath.Join(t.TempDir(), "kept")); err != nil {
		t.Fatal(err)
	}
	ccAfter(t, w, 6, []string{"no sealed file of this birth for this card stands"})
}

// A file under roots/ that no run writes, and revocation material in the top folder: close writes nothing.
func TestCloseCompanyBirthRefusesAStateThatItCannotList(t *testing.T) {
	o := ckOptions{noRecovery: true, both: true}
	writes := ccWrites(t, o)
	w := crunNew(t, o)
	at := slices.IndexFunc(writes, func(op string) bool { return strings.Contains(op, "record.json") })
	st := &qsFSState{kind: "write", at: at + 1, err: errors.New("test: the disk is gone")}
	if _, err := w.run(aoClock, func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: st} }); err == nil {
		t.Fatal("no stop")
	}
	outside := crunNames(t, w.out, ".")
	for name, want := range map[string]string{"roots/A/note.txt": "is not a file that the plan writes", outside[0]: "is revocation material"} {
		cbWrite(t, w.dir, name, "x")
		before := tree(t, w.dir)
		out := qwCLI(t, qwCall{now: aoClock.Add(time.Hour)}, "--dir", w.dir, "close", w.plan.Name, "--reason", "a test stop", "--confirm", w.plan.SHA256)
		sameTree(t, name, before, tree(t, w.dir))
		if out.code == 0 || !strings.Contains(out.stderr, want) {
			t.Errorf("%s: %d %q", name, out.code, out.stderr)
		}
		if err := os.Remove(filepath.Join(w.dir, filepath.FromSlash(name))); err != nil {
			t.Fatal(err)
		}
	}
}

// Two closed births in a row, the second stopped at a delete, then a birth that completes.
func TestCloseCompanyBirthTwiceThenBorn(t *testing.T) {
	w := crunNew(t, ckOptions{})
	ccCall("101/87 make")(w)
	if _, err := w.run(aoClock, nil); err == nil {
		t.Fatal("no stop")
	}
	ccClose(t, w.dir, w.plan.Name, w.plan.SHA256, aoClock.Add(time.Hour))
	ccCall("101/86 delete")(w)
	_, err := w.run(aoClock.Add(2*time.Hour), nil)
	var stop *ceremony.StoppedError
	if !errors.As(err, &stop) || stop.Step != ceremony.StepCompanyDelete {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	shown := ccClose(t, w.dir, w.plan.Name, w.plan.SHA256, aoClock.Add(3*time.Hour))
	for _, want := range []string{"of an earlier stopped birth was deleted from slot 86 of the card root-b", "of an earlier stopped birth may still be in slot 86 of the card root-a"} {
		if !strings.Contains(shown, want) {
			t.Errorf("not said: %q in %s", want, shown)
		}
	}
	w.before = nil
	w.console.Reset()
	done, err := w.run(aoClock.Add(4*time.Hour), nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	w.complete(done, 3)
}

// The first birth that completes after a closed one that left a trust set has the number 2.
func TestCloseCompanyBirthThenBornAtNumberTwo(t *testing.T) {
	o := ckOptions{noRecovery: true, both: true}
	writes := ccWrites(t, o)
	w := crunNew(t, o)
	at := slices.IndexFunc(writes, func(op string) bool { return strings.Contains(op, "record.json") })
	st := &qsFSState{kind: "write", at: at + 1, err: errors.New("test: the disk is gone")}
	if _, err := w.run(aoClock, func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: st} }); err == nil {
		t.Fatal("no stop")
	}
	ccClose(t, w.dir, w.plan.Name, w.plan.SHA256, aoClock.Add(time.Hour))
	ccNoRoots(t, w.dir, "was closed")
	before, err := history.Inspect(context.Background(), pfOpen(t, w.dir))
	if err != nil {
		t.Fatal(err)
	}
	ccRelabel(t, w)
	// the folder outside holds the files of the closed birth
	w.out = t.TempDir()
	done, err := w.run(aoClock.Add(2*time.Hour), nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	w.complete(done, 2)
	listJSON, err := os.ReadFile(filepath.Join(w.dir, done.TrustSet, "root-list.json"))
	if err != nil {
		t.Fatal(err)
	}
	list, err := rootlist.ParseList(listJSON)
	if err != nil || done.TrustSequence != 2 || list.Sequence != 2 || !strings.Contains(string(listJSON), before.State.End) {
		t.Fatalf("sequence %d: %v %s", done.TrustSequence, err, listJSON)
	}
	// The next list: the builder counts one earlier list for each number before it, and the closed set is none. This
	// is how it stands; the rule is not changed here.
	insp, err := history.Inspect(context.Background(), pfOpen(t, w.dir))
	if err != nil || len(insp.State.Lists) != 1 {
		t.Fatalf("%v", err)
	}
	var roots []trustset.Root
	for _, r := range list.Roots {
		roots = append(roots, trustset.Root{Label: r.Label, X509SPKISHA256: r.X509SPKISHA256, OpenPGPFingerprint: r.OpenPGPFingerprint})
	}
	_, err = trustset.NewDraft(trustset.Input{Sequence: 3, SignedAt: aoClock.Add(3 * time.Hour), Roots: roots,
		LastRecordSHA256: insp.State.End, Previous: listJSON, Earlier: insp.State.Lists})
	if err == nil || !strings.Contains(err.Error(), "needs the previous list and 2 earlier lists") {
		t.Errorf("the next list: %v", err)
	}
}
