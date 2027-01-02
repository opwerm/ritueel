package cli_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/cli"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/owners"
	"ritueel.id/ritueel/internal/prompt"
)

// forgetTerminal says that a person is there. The name is read from standard input.
type forgetTerminal struct{}

func (forgetTerminal) IsTerminal() bool   { return true }
func (forgetTerminal) Write(string) error { return nil }
func (forgetTerminal) Hide(context.Context) (prompt.Hidden, error) {
	panic("files forget reads no secret")
}

// forget runs files forget at a terminal at which the person types typed.
func (r *ovRig) forget(typed string, args ...string) (cli.ExitCode, string, string) {
	r.t.Helper()
	var out, errOut bytes.Buffer
	code := cli.Run(context.Background(), append([]string{"files", "forget"}, args...), cli.Env{
		Stdin: strings.NewReader(typed), Stdout: &out, Stderr: &errOut, Home: r.home,
		Terminal: forgetTerminal{}, StdinIsTerminal: true,
		Build: buildinfo.Info{Version: "v1.2.3", Commit: "abc"}, Now: func() time.Time { return r.now },
	})
	return code, out.String(), errOut.String()
}

func TestFilesForget(t *testing.T) {
	r := ovNew(t)
	dir := filepath.Join(t.TempDir(), "keys")
	r.save(func(l *owners.List) { r.add(l, "Eve Example", dir) })
	listed := func() int {
		l, err := r.store.Read()
		r.ok(err)
		return len(l.Owner("Eve Example").Bundles)
	}
	for _, c := range []struct {
		name, typed string
		args        []string
		code        cli.ExitCode
	}{
		{"no folder", "", nil, cli.ExitUsage},
		{"two folders", "", []string{dir, dir}, cli.ExitUsage},
		{"--yes", "", []string{"--yes", dir}, cli.ExitUsage},
		{"a folder that is not listed", "Eve Example\n", []string{t.TempDir()}, cli.ExitUsage},
		{"nothing typed", "", []string{dir}, cli.ExitNotConfirmed},
		{"another name", "eve\n", []string{dir}, cli.ExitNotConfirmed},
	} {
		code, _, errOut := r.forget(c.typed, c.args...)
		if code != c.code || listed() != 1 {
			t.Errorf("%s: %d, want %d, %d folders: %s", c.name, code, c.code, listed(), errOut)
		}
	}
	if code, _, errOut := r.run("files", "forget", dir); code != cli.ExitUsage || !strings.Contains(errOut, "not a terminal") {
		t.Errorf("without a terminal: %d %s", code, errOut)
	}
	code, out, errOut := r.forget("Eve Example\n", dir+"/")
	if code != cli.ExitOK || listed() != 0 {
		t.Fatalf("%d %s", code, errOut)
	}
	for _, want := range []string{"The folder is not there", "Type the name of the owner, Eve Example,"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("no %q in:\n%s", want, errOut)
		}
	}
	for _, want := range []string{"no longer warns", "deletes the keys for ever", "No file was deleted", "Use my keys on another computer"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
}

// A damaged folder whose plan was not finished: the command takes it off and ends the plan. The name cannot be typed
// safely, and the path with a space is shown as it is.
func TestFilesForgetOfADamagedFolderWithAPlan(t *testing.T) {
	r := ovNew(t)
	dir := filepath.Join(t.TempDir(), "My Keys")
	r.put(filepath.Join(dir, "ritueel.yaml"), "nonsense: [")
	var owner owners.Owner
	r.save(func(l *owners.List) { owner = *r.add(l, "Évé Example", dir) })
	r.ok(os.MkdirAll(r.store.OwnerPath(owner), 0o700))
	r.ok(r.store.SavePlan(owner, &owners.Plan{AgreedAt: r.now, Bundle: "My Keys",
		Answers: guide.Answers{Goal: guide.GoalAddCard, Key: guide.KeyGPG, Place: guide.PlaceCards,
			Names: guide.Names{Root: []string{"root-a", "root-b"}, NewDaily: []string{"day-b"}}}}))
	if code, _, errOut := r.forget("Évé Example\n", dir); code != cli.ExitNotConfirmed {
		t.Fatalf("%d %s", code, errOut)
	}
	code, out, errOut := r.forget("take it off\n", dir)
	if code != cli.ExitOK {
		t.Fatalf("%d %s", code, errOut)
	}
	for _, want := range []string{"Folder: " + dir + "\n", "Type take it off to take the folder off the list", "ends too"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("no %q in:\n%s", want, errOut)
		}
	}
	if !strings.Contains(out, "unfinished plan of this folder ended") {
		t.Error(out)
	}
	if _, err := r.store.ReadPlan(owner); !errors.Is(err, owners.ErrMissing) {
		t.Errorf("the plan: %v", err)
	}
}

func TestFilesForgetOfAFolderOfAPractice(t *testing.T) {
	r := ovNew(t)
	practice, err := owners.OpenPractice(r.home, "")
	r.ok(err)
	dir := filepath.Join(practice.DataPath(), "practice", "practice")
	l := &owners.List{}
	r.add(l, "Practice", dir)
	r.ok(practice.Save(l))
	code, _, errOut := r.forget("Practice\n", dir)
	if code != cli.ExitOK || !strings.Contains(errOut, "of a practice") {
		t.Fatalf("%d %s", code, errOut)
	}
	got, err := practice.Read()
	r.ok(err)
	if len(got.Owner("Practice").Bundles) != 0 {
		t.Error("the folder is still listed")
	}
}
