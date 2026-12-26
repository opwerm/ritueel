package ceremony_test

import (
	"bytes"
	"context"
	"errors"
	"io"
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
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
	"ritueel.id/ritueel/internal/wanted"
)

var errRvkCut = errors.New("cut")

// rvkCut is a folder where the writes stop: after left steps that write, every further one fails, as after a process
// that was killed. Reads go on.
type rvkCut struct {
	fsx.FS
	left *int
}

func (c rvkCut) step() error {
	if *c.left <= 0 {
		return errRvkCut
	}
	*c.left--
	return nil
}

func (c rvkCut) OpenDir(name string) (fsx.FS, error) {
	sub, err := c.FS.OpenDir(name)
	if err != nil {
		return nil, err
	}
	return rvkCut{FS: sub, left: c.left}, nil
}

func (c rvkCut) Mkdir(name string, perm fs.FileMode) error {
	if err := c.step(); err != nil {
		return err
	}
	return c.FS.Mkdir(name, perm)
}

func (c rvkCut) CreateExcl(name string, perm fs.FileMode) (fsx.File, error) {
	if err := c.step(); err != nil {
		return nil, err
	}
	return c.FS.CreateExcl(name, perm)
}

func (c rvkCut) RenameNoReplace(oldName, newName string) error {
	if err := c.step(); err != nil {
		return err
	}
	return c.FS.RenameNoReplace(oldName, newName)
}

func (c rvkCut) Sync() error {
	if err := c.step(); err != nil {
		return err
	}
	return c.FS.Sync()
}

// rvkRun revokes B of the bundle in dir with the file, confirmed, with writes that stop after left steps.
func rvkRun(t *testing.T, dir, fingerprint string, reason openpgp.Reason, file []byte, left *int) (*ceremony.RevokeDone, error) {
	t.Helper()
	return rvkRunFor(t, dir, "B", fingerprint, reason, file, left)
}

// rvkRunFor is rvkRun for the key of the label.
func rvkRunFor(t *testing.T, dir, label, fingerprint string, reason openpgp.Reason, file []byte, left *int) (*ceremony.RevokeDone, error) {
	t.Helper()
	// a second later for each ceremony of the bundle: each has a folder name of its own
	past, err := os.ReadDir(filepath.Join(dir, "history"))
	if err != nil {
		t.Fatal(err)
	}
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.Close() }()
	return ceremony.Revoke(context.Background(), ceremony.RevokeIn{
		Writer: &fsx.Writer{FS: rvkCut{FS: fsys, left: left}},
		Env: ceremony.Env{
			Now: func() time.Time { return severaltest.Born.AddDate(0, 1, 0).Add(time.Duration(len(past)) * time.Second) },
			In:  strings.NewReader(fingerprint[:8] + "\n"), InIsTerminal: true,
			Out: ceremony.NewConsole(io.Discard, io.Discard),
		},
		Label: label, Reason: reason, File: file,
	})
}

// rvkFiles are the files of the bundle that have no temporary name, by path.
func rvkFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case fsx.HasTempPrefix(d.Name()) && d.IsDir():
			return fs.SkipDir
		case fsx.HasTempPrefix(d.Name()) || d.IsDir():
			return nil
		}
		data, err := os.ReadFile(p)
		rel, _ := filepath.Rel(dir, p)
		out[filepath.ToSlash(rel)] = string(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func rvkPublished(t *testing.T, dir string) string {
	t.Helper()
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.Close() }()
	rep, err := history.Check(context.Background(), fsys)
	if err != nil || !rep.Clean() {
		t.Fatalf("the history: %v %+v", err, rep.Failing())
	}
	st, err := personalstate.Read(context.Background(), fsys)
	if err != nil {
		t.Fatal(err)
	}
	return st.Published().Label
}

func TestRevokeStoppedAtEachWriteIsFinishedByTheSameRun(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(true))
	b := severaltest.New(t)
	b.Adopt()
	b.Birth()
	fp := b.Fingerprint("B")
	compromised, superseded := b.RevocationArmour("B", openpgp.Compromised), b.RevocationArmour("B", openpgp.Superseded)
	stops, refusedOther, withTemp, setStood := 0, 0, 0, 0
	for n := 0; ; n++ {
		if n > 300 {
			t.Fatal("the run does not end")
		}
		dir := filepath.Join(t.TempDir(), "bundle")
		if err := os.CopyFS(dir, os.DirFS(b.Dir)); err != nil {
			t.Fatal(err)
		}
		before := rvkFiles(t, dir)
		left := n
		_, err := rvkRun(t, dir, fp, openpgp.Compromised, compromised, &left)
		if err == nil {
			break
		}
		if !errors.Is(err, errRvkCut) {
			t.Fatalf("stop %d: %v", n, err)
		}
		stops++
		stopped := rvkFiles(t, dir)
		recorded := false
		added := 0 // the files of the new set that stand
		for p := range stopped {
			if _, ok := before[p]; ok {
				continue
			}
			recorded = recorded || strings.HasSuffix(p, "-revoke/record.json")
			if strings.HasPrefix(p, "trust/3-") {
				added++
			}
		}
		if temps, _ := filepath.Glob(filepath.Join(dir, "trust", ".*")); len(temps) > 0 {
			withTemp++
		}
		if added > 0 && !recorded {
			// The set stands whole, and another reason meets other bytes: it is refused with the folder to remove.
			setStood++
			all := 1000
			_, err := rvkRun(t, dir, fp, openpgp.Superseded, superseded, &all)
			var r *ceremony.RefusedError
			if !errors.As(err, &r) || !slices.Equal(r.Reasons, []string{ceremony.ReasonSetStands}) || !strings.Contains(r.Msg, "the folder trust/3-") || all != 1000 {
				t.Fatalf("stop %d, another reason: %v (%d steps)", n, err, 1000-all)
			}
			rvkWords(t, r.Msg, "ritueel revoke B --reason compromised --material FILE", "then not needed")
			refusedOther++
		}
		all := 1000
		done, err := rvkRun(t, dir, fp, openpgp.Compromised, compromised, &all)
		var r *ceremony.RefusedError
		switch {
		case recorded && (!errors.As(err, &r) || !slices.Equal(r.Reasons, []string{ceremony.ReasonKeyRevoked})):
			t.Fatalf("stop %d: the record stands, and the rerun: %v", n, err)
		case !recorded && err != nil:
			t.Fatalf("stop %d: the rerun: %v", n, err)
		case !recorded && added > 0 && added != len(done.Artifacts):
			t.Fatalf("stop %d: a part of the set stood: %d of %d files", n, added, len(done.Artifacts))
		}
		after := rvkFiles(t, dir)
		for p, data := range stopped {
			if after[p] != data {
				t.Errorf("stop %d: the rerun replaced %s", n, p)
			}
		}
		if got := rvkPublished(t, dir); got != "C" {
			t.Fatalf("stop %d: the published key is %s", n, got)
		}
	}
	if stops < 20 || setStood == 0 || refusedOther != setStood || withTemp == 0 {
		t.Errorf("%d stops, %d with the set, %d refusals of another reason, %d with a temporary folder", stops, setStood, refusedOther, withTemp)
	}
}

// rvkWords holds the words of a refusal of a set that no record lists: what they say, and that they never ask to
// remove the folder.
func rvkWords(t *testing.T, msg string, wants ...string) {
	t.Helper()
	for _, want := range append(wants, "newest copy of the bundle") {
		if !strings.Contains(msg, want) {
			t.Errorf("no %q in: %s", want, msg)
		}
	}
	if strings.Contains(msg, "remove") {
		t.Errorf("the words ask to remove: %s", msg)
	}
}

// rvkRefused runs revoke of the key, which must refuse the set that stands and write nothing, and gives the words.
func rvkRefused(t *testing.T, dir, label, fingerprint string, file []byte) string {
	t.Helper()
	before := rvkFiles(t, dir)
	all := 1000
	_, err := rvkRunFor(t, dir, label, fingerprint, openpgp.Compromised, file, &all)
	var r *ceremony.RefusedError
	if !errors.As(err, &r) || !slices.Equal(r.Reasons, []string{ceremony.ReasonSetStands}) || all != 1000 || len(rvkFiles(t, dir)) != len(before) {
		t.Fatalf("%v (%d steps)", err, 1000-all)
	}
	return r.Msg
}

// Both born keys are lost. The revoke of one stopped after its trust set, and the person runs the other: the words name
// the run that stopped, and following them ends with both keys revoked and none published.
func TestRevokeOfOneKeyAfterAStoppedRevokeOfTheOtherNamesIt(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(true))
	b := severaltest.New(t)
	b.Adopt()
	b.Birth()
	for _, order := range [][2]string{{"C", "B"}, {"B", "C"}} {
		first, second := order[0], order[1]
		fp1, fp2 := b.Fingerprint(first), b.Fingerprint(second)
		file1, file2 := b.RevocationArmour(first, openpgp.Compromised), b.RevocationArmour(second, openpgp.Compromised)
		var dir string
		for n := 0; ; n++ {
			dir = filepath.Join(t.TempDir(), "bundle")
			if err := os.CopyFS(dir, os.DirFS(b.Dir)); err != nil {
				t.Fatal(err)
			}
			left := n
			if _, err := rvkRunFor(t, dir, first, fp1, openpgp.Compromised, file1, &left); err == nil || n > 300 {
				t.Fatal("no stop left a whole set")
			}
			if sets, _ := filepath.Glob(filepath.Join(dir, "trust", "3-*")); len(sets) == 1 {
				break
			}
		}
		rvkWords(t, rvkRefused(t, dir, second, fp2, file2),
			"revoke of key "+first+" as compromised", "ritueel revoke "+first+" --reason compromised --material FILE", "then this command again")
		all := 1000
		if _, err := rvkRunFor(t, dir, first, fp1, openpgp.Compromised, file1, &all); err != nil {
			t.Fatalf("%s, as the words say: %v", first, err)
		}
		if _, err := rvkRunFor(t, dir, second, fp2, openpgp.Compromised, file2, &all); err != nil {
			t.Fatalf("%s after it: %v", second, err)
		}
		fsys, err := fsx.OpenFS(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = fsys.Close() }()
		rep, err := history.Check(context.Background(), fsys)
		if err != nil || !rep.Clean() {
			t.Fatalf("the history: %v %+v", err, rep.Failing())
		}
		st, err := personalstate.Read(context.Background(), fsys)
		if err != nil {
			t.Fatal(err)
		}
		if !st.MainKeys[1].Revoked || !st.MainKeys[2].Revoked || st.DueUnderPublished(severaltest.Born.AddDate(0, 1, 0)) != nil {
			t.Errorf("%s then %s: %+v", first, second, st.MainKeys)
		}
	}
}

// A copy of the bundle that lost its newest record and kept the trust set of it: the set may be the only copy.
func TestRevokeOfACopyThatLostItsNewestRecord(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(true))
	for _, c := range []struct {
		name  string
		lose  func(b *severaltest.Bundle)
		wants []string
	}{
		{"of a revoke", func(b *severaltest.Bundle) { b.RevokeKey("C", openpgp.Compromised) }, []string{"ritueel revoke C --reason compromised"}},
		{"of another ceremony", (*severaltest.Bundle).ApplyNothing, []string{"cannot tell what wrote it", "keep it"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := severaltest.New(t)
			b.Adopt()
			b.Birth()
			before, err := filepath.Glob(filepath.Join(b.Dir, "history", "*"))
			if err != nil {
				t.Fatal(err)
			}
			c.lose(b)
			after, _ := filepath.Glob(filepath.Join(b.Dir, "history", "*"))
			lost := slices.DeleteFunc(after, func(p string) bool { return slices.Contains(before, p) })
			if len(lost) != 1 || os.RemoveAll(lost[0]) != nil {
				t.Fatalf("the folder of the newest record: %v", lost)
			}
			rvkWords(t, rvkRefused(t, b.Dir, "B", b.Fingerprint("B"), b.RevocationArmour("B", openpgp.Compromised)), c.wants...)
		})
	}
}

// A set that stands without one of its files is not what the command writes: it is refused, and nothing is added to it.
func TestRevokeRefusesASetThatLacksAFile(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(true))
	b := severaltest.New(t)
	b.Adopt()
	b.Birth()
	fp := b.Fingerprint("B")
	file := b.RevocationArmour("B", openpgp.Compromised)
	for n := 0; ; n++ {
		dir := filepath.Join(t.TempDir(), "bundle")
		if err := os.CopyFS(dir, os.DirFS(b.Dir)); err != nil {
			t.Fatal(err)
		}
		left := n
		if _, err := rvkRun(t, dir, fp, openpgp.Compromised, file, &left); err == nil || n > 300 {
			t.Fatal("no stop left a whole set")
		}
		asc, _ := filepath.Glob(filepath.Join(dir, "trust", "3-*", fp+".asc"))
		if len(asc) == 0 {
			continue
		}
		if err := os.Remove(asc[0]); err != nil {
			t.Fatal(err)
		}
		before := rvkFiles(t, dir)
		all := 1000
		_, err := rvkRun(t, dir, fp, openpgp.Compromised, file, &all)
		var r *ceremony.RefusedError
		if !errors.As(err, &r) || !slices.Equal(r.Reasons, []string{ceremony.ReasonSetStands}) || all != 1000 || len(rvkFiles(t, dir)) != len(before) {
			t.Fatalf("%v (%d steps)", err, 1000-all)
		}
		// a part of a set is not said to be the set of a revoke, to a run for the other key either
		rvkWords(t, rvkRefused(t, dir, "C", b.Fingerprint("C"), b.RevocationArmour("C", openpgp.Compromised)), "cannot tell what wrote it")
		return
	}
}

// rvkThen is a person who types line after something else was done.
type rvkThen struct {
	then func()
	line io.Reader
}

func (r *rvkThen) Read(p []byte) (int, error) {
	if r.then != nil {
		r.then()
		r.then = nil
	}
	return r.line.Read(p)
}

func TestRevokeRefusesABundleThatChangedWhileItWaited(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(true))
	b := severaltest.New(t)
	b.Adopt()
	b.Birth()
	fsys, err := fsx.OpenFS(b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	var after map[string]string
	person := &rvkThen{line: strings.NewReader(b.Fingerprint("B")[:8] + "\n"), then: func() {
		b.RevokeKey("C", openpgp.Compromised)
		after = rvkFiles(t, b.Dir)
	}}
	_, err = ceremony.Revoke(context.Background(), ceremony.RevokeIn{
		Writer: &fsx.Writer{FS: fsys},
		Env: ceremony.Env{Now: func() time.Time { return severaltest.Born.AddDate(0, 1, 0) }, In: person, InIsTerminal: true,
			Out: ceremony.NewConsole(io.Discard, io.Discard)},
		Label: "B", Reason: openpgp.Compromised, File: b.RevocationArmour("B", openpgp.Compromised),
	})
	var r *ceremony.RefusedError
	if !errors.As(err, &r) || !slices.Equal(r.Reasons, []string{ceremony.ReasonBundleChanged}) {
		t.Fatalf("%v", err)
	}
	if got := rvkFiles(t, b.Dir); after == nil || len(got) != len(after) {
		t.Errorf("%d files, and %d after the other command", len(got), len(after))
	}
}

// A file in the folder of the set that the command does not write is refused, and stays.
func TestRevokeRefusesAStrangerInTheFolderOfTheSet(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(true))
	b := severaltest.New(t)
	b.Adopt()
	b.Birth()
	fp := b.Fingerprint("B")
	file := b.RevocationArmour("B", openpgp.Compromised)
	dir := filepath.Join(t.TempDir(), "bundle")
	if err := os.CopyFS(dir, os.DirFS(b.Dir)); err != nil {
		t.Fatal(err)
	}
	all := 1000
	done, err := rvkRun(t, dir, fp, openpgp.Compromised, file, &all)
	if err != nil {
		t.Fatal(err)
	}
	set := filepath.Dir(done.Artifacts[0].Path) // the same folder in every copy of the bundle
	if strings.HasSuffix(set, "vouches") {
		set = filepath.Dir(set)
	}
	stranger := filepath.Join(b.Dir, set, "stranger.asc")
	if err := os.MkdirAll(filepath.Dir(stranger), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stranger, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	before := rvkFiles(t, b.Dir)
	all = 1000
	_, err = rvkRun(t, b.Dir, fp, openpgp.Compromised, file, &all)
	var r *ceremony.RefusedError
	if !errors.As(err, &r) || !slices.Equal(r.Reasons, []string{ceremony.ReasonSetStands}) || all != 1000 {
		t.Fatalf("%v", err)
	}
	after := rvkFiles(t, b.Dir)
	if len(after) != len(before) || !bytes.Equal([]byte(after[filepath.ToSlash(set)+"/stranger.asc"]), []byte("x")) {
		t.Errorf("the folder changed: %d files, and %d before", len(after), len(before))
	}
}
