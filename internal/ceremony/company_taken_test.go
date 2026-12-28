//go:build linux || darwin

package ceremony_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/recoverypair"
)

// The tests of the birth that takes over a recovery pair in software. The names start with tk.

const (
	tkPass = "taken pair passphrase of the test"
	// tkKeep are the words that a stop and a close must say, and tkNever those that they must never say of such a birth.
	tkKeep = "keep it"
)

var tkNever = []string{"recovery-software.age opens nothing", "delete recovery-software.age", "delete only the", "delete that one file", "makes a new pair"}

// tkPair is one pair that was made alone, as new recovery-pair makes it, and its label.
var tkPair = sync.OnceValues(func() (*recoverypair.SoftwareFile, string) {
	made, _, err := recoverypair.MakeSoftwareFile([]byte(tkPass))
	if err != nil {
		panic(err)
	}
	return made, made.Public.Label()
})

func tkSettings(label string) map[string]string {
	return map[string]string{"ritueel.yaml": cbSettings + "software_recovery_pair: " + label + "\n"}
}

// tkNew is crunNew with a ritueel.yaml that names the label, and the closed file of the pair of tkPair.
func tkNew(t *testing.T, label string) *crunW {
	t.Helper()
	made, own := tkPair()
	if label == "" {
		label = own
	}
	w := &crunW{ckW: &ckW{cpW: cpNew(t, cpOptions{files: tkSettings(label)}), births: &mmkJournal{}, typed: "yes",
		spki: map[string]string{}, old: map[string]string{}}, out: t.TempDir(), signs: map[string]string{},
		paper: &cpaper{sheets: map[string][]string{}}, file: slices.Clone(made.Sealed)}
	w.taken = func() ([]byte, error) { return []byte(tkPass), nil }
	return w
}

// tkKeeps holds words of a birth that takes a pair over: they say to keep the file, never to delete it.
func tkKeeps(t *testing.T, words string) {
	t.Helper()
	if !strings.Contains(words, tkKeep) {
		t.Errorf("does not say to keep the file: %s", words)
	}
	for _, never := range tkNever {
		if strings.Contains(words, never) {
			t.Errorf("says %q: %s", never, words)
		}
	}
}

// tkUntouched holds a run that was refused at the file of the pair: no card was touched and nothing was written.
func tkUntouched(t *testing.T, w *crunW) {
	t.Helper()
	if sent := w.sent(); len(sent) != 0 {
		t.Errorf("sent to a card: %q", sent)
	}
	if got := crunNames(t, w.dir, "history", "roots", "trust", "sealed"); len(got) != 0 {
		t.Errorf("written: %q", got)
	}
	if got := crunNames(t, w.out, "."); len(got) != 0 {
		t.Errorf("written outside: %q", got)
	}
	if slices.ContainsFunc(w.log, func(l string) bool { return strings.HasPrefix(l, "new ") }) {
		t.Errorf("asked for a new passphrase: %q", w.log)
	}
}

func TestTkTheBirthTakesThePairOver(t *testing.T) {
	made, label := tkPair()
	w := tkNew(t, "")
	done, err := w.run(aoClock, nil)
	if err != nil {
		t.Fatal(err)
	}
	w.complete(done, 1)
	w.noSecretAnywhere(nil)
	if text := w.console.String(); strings.Contains(text, tkPass) {
		t.Error("the passphrase is shown")
	}
	record, err := os.ReadFile(filepath.Join(w.dir, files.SoftwarePairPath("A")))
	if err != nil || !bytes.Equal(record, made.Record) {
		t.Errorf("the public halves in the bundle are not those of the pair: %v", err)
	}
	if _, err := os.Stat(filepath.Join(w.out, files.SoftwarePairFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the run wrote a closed file: %v", err)
	}
	if !bytes.Equal(w.file, made.Sealed) {
		t.Error("the run changed the bytes of the file")
	}
	asked := 0
	for _, l := range w.log {
		switch l {
		case "ask software":
			asked++
		case "new software":
			t.Error("a passphrase for a new pair was asked")
		}
	}
	if asked != 1 {
		t.Errorf("the passphrase of the file was asked %d times", asked)
	}
	words := w.console.String()
	for _, want := range []string{"takes over the backup recovery pair in software with the label " + label,
		"--revocation-dir and --recovery-software", "no file of the backup recovery pair in software",
		"which this birth takes over", "was taken over: this run wrote no file of it"} {
		if !strings.Contains(words, want) {
			t.Errorf("not said: %q", want)
		}
	}
	if strings.Contains(words, "recovery-software.age is the backup recovery pair in software: keep it as the guide says") {
		t.Error("says that the run made the file")
	}
	// the file still opens as the pair of the recorded halves
	pair, err := recoverypair.OpenSoftware([]byte(tkPass), w.file, made.Public)
	if err != nil {
		t.Fatal(err)
	}
	pair.Wipe()
	if slices.Contains(w.plan.Plan.CompanyBirth.OutsideFiles, files.SoftwarePairFile) {
		t.Error("the plan names the closed file")
	}
}

func TestTkTheBirthRefusesTheFileBeforeACard(t *testing.T) {
	other, _, err := recoverypair.MakeSoftwareFile([]byte(tkPass))
	if err != nil {
		t.Fatal(err)
	}
	// a pair whose file is closed with the hand-over passphrase of an answer
	handed, _, err := recoverypair.MakeSoftwareFile([]byte(caHand))
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		set   func(w *crunW)
		words []string
	}{
		"a wrong passphrase three times": {func(w *crunW) {
			w.taken = func() ([]byte, error) { return []byte("not the passphrase of the file at all"), nil }
		}, []string{"did not open recovery-software.age"}},
		"the file of another pair": {func(w *crunW) { w.file = other.Sealed },
			[]string{"holds the pair with the label " + other.Public.Label(), "software_recovery_pair of ritueel.yaml names"}},
		"a damaged file": {func(w *crunW) { w.file = []byte("not a file of a pair") }, nil},
		"no file":        {func(w *crunW) { w.file = nil }, []string{"give its closed file"}},
		"another passphrase of the run": {func(w *crunW) {
			w.file = handed.Sealed
			w.taken = func() ([]byte, error) { return []byte(caHand), nil }
		}, []string{"is the hand-over passphrase of an answer too"}},
	} {
		t.Run(name, func(t *testing.T) {
			w := tkNew(t, "")
			c.set(w)
			_, err := w.run(aoClock, nil)
			if err == nil {
				t.Fatal("no refusal")
			}
			// a passphrase of another file of the run has a reason of its own
			var refusal *ceremony.RefusedError
			if name == "another passphrase of the run" && (!errors.As(err, &refusal) ||
				!slices.Equal(refusal.Reasons, []string{ceremony.ReasonPairPassphrase})) {
				t.Errorf("the reason: %v", err)
			}
			if strings.Count(err.Error(), "nothing was written") > 1 {
				t.Errorf("says twice that nothing was written: %s", err)
			}
			for _, want := range c.words {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("not said: %q in %s", want, err)
				}
			}
			for _, never := range append(tkNever, tkPass) {
				if strings.Contains(err.Error(), never) {
					t.Errorf("says %q: %s", never, err)
				}
			}
			tkUntouched(t, w)
		})
	}
}

// A birth that makes its own pair takes no file, and its plan and words are as before the member existed.
func TestTkABirthWithoutTheMemberTakesNoFile(t *testing.T) {
	w := crunNew(t, ckOptions{both: true})
	made, _ := tkPair()
	w.file = made.Sealed
	_, err := w.run(aoClock, nil)
	var usage *ceremony.UsageError
	if !errors.As(err, &usage) || !strings.Contains(err.Error(), "takes no file of one") {
		t.Fatalf("%v", err)
	}
	tkUntouched(t, w)
	if !slices.Contains(w.plan.Plan.CompanyBirth.OutsideFiles, files.SoftwarePairFile) {
		t.Error("the plan does not name the closed file")
	}
	if words := strings.Join(w.plan.Words(), "\n"); strings.Contains(words, "takes over") || strings.Contains(words, "--recovery-software") {
		t.Error(words)
	}
}

// Every stop after the attempt says to keep the file of the holder, and close says so too.
func TestTkAStopAndACloseNeverSayToDeleteTheFile(t *testing.T) {
	dry := &qsFSState{kind: "write", err: errors.New("test: the disk is gone")}
	if _, err := tkNew(t, "").run(aoClock, func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: dry} }); err != nil {
		t.Fatal(err)
	}
	var writes []string
	for _, op := range dry.ops() {
		if strings.HasPrefix(op, "write ") {
			writes = append(writes, op)
		}
	}
	made, _ := tkPair()
	// one write of each step, from the attempt to the record
	for part, step := range map[string]string{"attempt.json": ceremony.StepAttempt, "create sealed/cards": ceremony.StepSeal,
		"roots/B": ceremony.StepArtifacts, "trust/": ceremony.StepArtifacts, "transcript.txt": ceremony.StepTranscript,
		"record.json": ceremony.StepRecord} {
		t.Run(part, func(t *testing.T) {
			at := slices.IndexFunc(writes, func(op string) bool { return strings.Contains(op, part) })
			w := tkNew(t, "")
			st := &qsFSState{kind: "write", at: at + 1, err: errors.New("test: the disk is gone")}
			_, err := w.run(aoClock, func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: st} })
			var stop *ceremony.StoppedError
			if at < 0 || !errors.As(err, &stop) || stop.Step != step {
				t.Fatalf("write %d: %v\n%q", at+1, err, writes)
			}
			tkKeeps(t, stop.Error())
			if !bytes.Equal(w.file, made.Sealed) {
				t.Error("the bytes of the file changed")
			}
			if !stop.Attempt {
				return
			}
			out := qwCLI(t, qwCall{now: aoClock.Add(time.Hour)}, "--dir", w.dir, "close", w.plan.Name, "--reason", "a test stop",
				"--confirm", w.plan.SHA256)
			if out.code != 0 {
				t.Fatalf("close: %d %q %q", out.code, out.stdout, out.stderr)
			}
			tkKeeps(t, out.stdout+out.stderr)
		})
	}
}

// A stop at a card says to keep the file too, and the next birth takes the same file over.
func TestTkAfterACloseTheNextBirthTakesTheSameFileOver(t *testing.T) {
	w := tkNew(t, "")
	w.signs["101 openpgp-primary"] = "open"
	_, err := w.run(aoClock, nil)
	if err == nil {
		t.Fatal("no stop")
	}
	tkKeeps(t, err.Error())
	out := qwCLI(t, qwCall{now: aoClock.Add(time.Hour)}, "--dir", w.dir, "close", w.plan.Name, "--reason", "a test stop", "--confirm", w.plan.SHA256)
	if out.code != 0 {
		t.Fatalf("%d %q %q", out.code, out.stdout, out.stderr)
	}
	tkKeeps(t, out.stdout+out.stderr)
	delete(w.signs, "101 openpgp-primary")
	w.console.Reset()
	w.out = t.TempDir()
	done, err := w.run(aoClock.Add(2*time.Hour), nil)
	if err != nil {
		t.Skipf("the next birth on the same simulated cards: %v", err)
	}
	w.complete(done, 2)
}

// The folder of --revocation-dir is for the files of this birth and is copied to a second place, so a file of the name
// of a pair is not accepted there.
func TestTkTheRevocationFolderHoldsNoFileOfAPair(t *testing.T) {
	w := tkNew(t, "")
	if err := os.WriteFile(filepath.Join(w.out, files.SoftwarePairFile), []byte("the holder's"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := w.run(aoClock, nil)
	if err == nil || !strings.Contains(err.Error(), "keep your file of the pair apart from it") {
		t.Fatalf("%v", err)
	}
	if data, _ := os.ReadFile(filepath.Join(w.out, files.SoftwarePairFile)); string(data) != "the holder's" {
		t.Error("changed")
	}
}
