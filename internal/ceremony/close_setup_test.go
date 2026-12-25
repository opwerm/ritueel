package ceremony_test

import (
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cli"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/keystore/software"
)

// The tests of close and status for a stopped set-up of a card. The names start with su.

// suSealed is a sealed file of the card: a real one, so that it has the form of one.
func suSealed(t *testing.T, card string) []byte {
	t.Helper()
	b, err := software.SealCardSecrets([]byte("correct horse battery staple 9"), &software.CardSecrets{
		Card: card, Serial: suSerial, Generation: 1, Ceremony: "20261120T100000Z-apply",
		Secrets: []software.CardSecret{software.NewCardSecret(software.ApplicationOpenPGP, software.SecretAdminPIN, []byte("abcdefghijkmnpqrstuvwxyz"))},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type suAttempt struct {
	folder, digest string
	ref            *files.FileRef
}

// suOpen writes what a stopped run of a set-up leaves: the plan, the attempt, two empty journals, and the sealed file when data is not nil.
func (w *cgW) suOpen(card string, finishes *files.FileRef, data []byte) suAttempt {
	w.t.Helper()
	insp, err := history.Inspect(w.t.Context(), w.fs())
	if err != nil {
		w.t.Fatal(err)
	}
	end := ""
	if insp.State != nil {
		end = insp.State.End
	} else if ends := insp.Report.Ends; len(ends) == 1 {
		end = ends[0]
	}
	w.now = w.now.Add(time.Hour)
	folder := w.now.UTC().Format("20060102T150405Z") + "-apply"
	plan := &files.Plan{Version: 1, Ceremony: folder, Command: files.CommandApply, LastRecordSHA256: end,
		Applies:   []any{map[string]any{"change": files.ChangeSetCardSecret, "object": "cards/" + card}},
		CardSetup: &files.CardSetup{Card: card, Serial: suSerial, Generation: 1, Secrets: []string{files.SecretOpenPGPAdminPIN}, Finishes: finishes}}
	planBytes, err := plan.Canonical()
	if err != nil {
		w.t.Fatal(err)
	}
	attempt, err := (&files.Attempt{Version: 1, Ceremony: folder, PlanSHA256: files.Digest(planBytes)}).Canonical()
	if err != nil {
		w.t.Fatal(err)
	}
	w.write("history/"+folder+"/plan.json", string(planBytes))
	w.write("history/"+folder+"/attempt.json", string(attempt))
	w.write("history/"+folder+"/births.jsonl", "")
	w.write("history/"+folder+"/signatures.jsonl", "")
	a := suAttempt{folder: folder, digest: files.Digest(planBytes)}
	if data != nil {
		digest := files.Digest(data)
		a.ref = &files.FileRef{Path: files.SealedCardPath(card, digest), SHA256: digest}
		w.write(a.ref.Path, string(data))
	}
	return a
}

func (w *cgW) suClose(a suAttempt) qwOut {
	w.t.Helper()
	w.now = w.now.Add(time.Minute)
	return w.cli("", "close", a.folder, "--reason", "the run stopped", "--confirm", a.digest)
}

// suListed are the artifacts of the closing record of the attempt, and fails when there is no such record.
func (w *cgW) suListed(a suAttempt) []files.FileRef {
	w.t.Helper()
	dirs, err := os.ReadDir(filepath.Join(w.dir(), "history"))
	if err != nil {
		w.t.Fatal(err)
	}
	for _, d := range dirs {
		if !strings.Contains(d.Name(), "-close-") {
			continue
		}
		rec, err := files.ReadRecord(w.read("history/" + d.Name() + "/record.json"))
		if err == nil && rec.Closes != nil && rec.Closes.Ceremony == a.folder {
			return rec.Artifacts
		}
	}
	w.t.Fatalf("no closing record of %s", a.folder)
	return nil
}

func suHas(t *testing.T, text string, want ...string) {
	t.Helper()
	for _, s := range want {
		if !strings.Contains(text, s) {
			t.Errorf("missing %q in:\n%s", s, text)
		}
	}
}

func suHasNot(t *testing.T, text string, not ...string) {
	t.Helper()
	for _, s := range not {
		if strings.Contains(text, s) {
			t.Errorf("%q stands in:\n%s", s, text)
		}
	}
}

var suNoKeyWords = []string{"births", "signatures", "key directory", "root file", "trust set", "trust/"}

func TestCloseListsTheSealedFileOfAStoppedSetUp(t *testing.T) {
	w := suNew(t)
	w.suCard("daily", suSerial, "")
	a := w.suOpen("daily", nil, suSealed(t, "daily"))

	_, err := w.find()
	if err == nil {
		t.Fatal("apply plans while the attempt is open")
	}
	suHas(t, err.Error(), "the set-up of the card daily was started", "ritueel close", "after the close, apply can be run again in this bundle")
	suHasNot(t, err.Error(), "root file", "trust set", "key")

	out := w.cli("", "status")
	if out.code != cli.ExitCritical {
		t.Errorf("status of an open attempt: %d %s", out.code, out.stdout)
	}
	suHas(t, out.stdout, "the set-up of the card daily was started and no record settles it", "old Admin PIN or a new one")
	suHasNot(t, out.stdout, "signature")

	out = w.suClose(a)
	if out.code != cgOK {
		t.Fatalf("close: %d %s", out.code, out.stderr)
	}
	suHas(t, out.stderr, a.ref.Path, a.ref.SHA256, "the card may have its old Admin PIN, or the one in that file",
		"run ritueel apply again", "3 tries", "passphrase of the sealed file", "had before the stopped set-up")
	suHasNot(t, out.stderr, suNoKeyWords...)
	suHasNot(t, out.stderr, "damaged")
	if got := w.suListed(a); !slices.Equal(got, []files.FileRef{*a.ref}) {
		t.Errorf("artifacts %v, want %v", got, a.ref)
	}
	w.clean("after the close")

	out = w.cli("", "status")
	suHas(t, out.stdout, "set-up of the card daily, serial "+suSerial+", waits to be finished", "ritueel apply tries to finish it")
	if out.code == cli.ExitCritical {
		t.Errorf("status after the close: %d %s", out.code, out.stdout)
	}
	p, _ := w.suPlan()
	if p.CardSetup.Finishes == nil || *p.CardSetup.Finishes != *a.ref {
		t.Fatalf("finishes %+v, want %+v", p.CardSetup.Finishes, a.ref)
	}

	// stopped again while it finished the file: the same file is listed again, and planning still finishes it
	b := w.suOpen("daily", a.ref, nil)
	out = w.suClose(b)
	if out.code != cgOK {
		t.Fatalf("the second close: %d %s", out.code, out.stderr)
	}
	suHas(t, out.stderr, "was finishing an earlier set-up", a.ref.Path, "3 tries")
	if got := w.suListed(b); !slices.Equal(got, []files.FileRef{*a.ref}) {
		t.Errorf("artifacts %v, want %v", got, a.ref)
	}
	w.clean("after the second close")
	p, _ = w.suPlan()
	if p.CardSetup.Finishes == nil || *p.CardSetup.Finishes != *a.ref {
		t.Errorf("finishes %+v, want %+v", p.CardSetup.Finishes, a.ref)
	}

	out = w.suClose(b)
	suHas(t, out.stderr, "is settled by a record", "a set-up of the card daily, which a closing record settled")
}

func TestCloseOfASetUpThatLeftNoSealedFile(t *testing.T) {
	w := suNew(t)
	w.suCard("daily", suSerial, "")
	a := w.suOpen("daily", nil, nil)
	temp := "sealed/cards/" + fsx.TempPrefix + "cut"
	w.write(temp, "half a file")
	out := w.suClose(a)
	if out.code != cgOK {
		t.Fatalf("close: %d %s", out.code, out.stderr)
	}
	suHas(t, out.stderr, "no sealed file of this set-up stands", "the card has its old Admin PIN", "it makes a new set-up",
		temp+" "+files.Digest([]byte("half a file")))
	rcRestoreFirst(t, out.stderr)
	suHasNot(t, out.stderr, suNoKeyWords...)
	if got := w.suListed(a); len(got) != 0 {
		t.Errorf("artifacts %v", got)
	}
	w.clean("after the close")
	if p, _ := w.suPlan(); p.CardSetup.Finishes != nil {
		t.Errorf("finishes %+v", p.CardSetup.Finishes)
	}
	out = w.cli("", "status")
	suHasNot(t, out.stdout, "waits to be finished")
}

func TestCloseListsADamagedSealedFileAndSaysSo(t *testing.T) {
	w := suNew(t)
	w.suCard("daily", suSerial, "")
	a := w.suOpen("daily", nil, []byte("not a sealed file\n"))
	out := w.suClose(a)
	if out.code != cgOK {
		t.Fatalf("close: %d %s", out.code, out.stderr)
	}
	suHas(t, out.stderr, "it is damaged, and ritueel cannot open it", "raise admin_pin_generation in want/cards/daily.yaml")
	rcRestoreFirst(t, out.stderr)
	suHasNot(t, out.stderr, "3 tries")
	if got := w.suListed(a); !slices.Equal(got, []files.FileRef{*a.ref}) {
		t.Errorf("artifacts %v", got)
	}
	w.clean("after the close")
}

func TestCloseRefusesASetUpWithSealedFilesThatItCannotTell(t *testing.T) {
	refused := func(t *testing.T, w *cgW, a suAttempt, want ...string) {
		t.Helper()
		out := w.suClose(a)
		if out.code != cli.ExitRefused {
			t.Errorf("close: %d %s", out.code, out.stderr)
		}
		suHas(t, out.stderr, want...)
		suHas(t, out.stderr, "nothing was written")
		if w.exists("history/" + strings.Split(a.folder, "-")[0] + "-close-" + files.Digest(w.read("history/" + a.folder + "/attempt.json"))[:8]) {
			t.Error("a closing record was written")
		}
	}
	t.Run("two files and one attempt", func(t *testing.T) {
		w := suNew(t)
		a := w.suOpen("daily", nil, []byte("one\n"))
		other := files.SealedCardPath("daily", files.Digest([]byte("two\n")))
		w.write(other, "two\n")
		refused(t, w, a, "2 sealed files of the card daily", a.ref.Path, other)
	})
	t.Run("two files and two attempts", func(t *testing.T) {
		w := suNew(t)
		a := w.suOpen("daily", nil, []byte("one\n"))
		b := w.suOpen("daily", nil, []byte("two\n"))
		w.clean("two open set-ups")
		refused(t, w, a, "2 sealed files of the card daily", a.ref.Path, b.ref.Path)
	})
	t.Run("a file that does not fit its name", func(t *testing.T) {
		w := suNew(t)
		a := w.suOpen("daily", nil, []byte("one\n"))
		w.write(a.ref.Path, "changed\n")
		refused(t, w, a, a.ref.Path+" does not fit its name", "stopped at read-back, the card was not changed", "from a copy of the bundle",
			"only a reset of the card helps: it erases every OpenPGP key of the card", "raise admin_pin_generation in the card file before the next apply")
	})
}

func TestCloseOfASetUpAfterAnEarlierOne(t *testing.T) {
	t.Run("another candidate of the generation", func(t *testing.T) {
		w := suNew(t)
		w.suCard("daily", suSerial, "")
		w.suRecord("daily", suSerial, 1, true)
		a := w.suOpen("daily", nil, suSealed(t, "daily"))
		out := w.suClose(a)
		if out.code != cgOK {
			t.Fatalf("close: %d %s", out.code, out.stderr)
		}
		suHas(t, out.stderr, "may have either PIN", "raise admin_pin_generation")
		suHasNot(t, out.stderr, "3 tries")
		suHas(t, w.cli("", "status").stdout, "two sealed files wait")
	})
	t.Run("a set-up that is recorded", func(t *testing.T) {
		w := suNew(t)
		w.suCard("daily", suSerial, "")
		w.suRecord("daily", suSerial, 1, false)
		folder := w.now.UTC().Format("20060102T150405Z") + "-apply"
		out := w.cli("", "close", folder, "--reason", "the run stopped")
		suHas(t, out.stderr, "its own record stands: that ceremony set the Admin PIN in the sealed file that the record lists")
	})
}

// A file that changes while close waits for the person is not listed as it was shown.
func TestCloseOfASetUpReadsTheSealedFileAgain(t *testing.T) {
	w := suNew(t)
	a := w.suOpen("daily", nil, []byte("one\n"))
	next := []byte("two\n")
	in := &suReader{text: a.digest[:8] + "\n", before: func() {
		if err := os.Remove(filepath.Join(w.dir(), filepath.FromSlash(a.ref.Path))); err != nil {
			t.Fatal(err)
		}
		w.write(files.SealedCardPath("daily", files.Digest(next)), string(next))
	}}
	out := qwCLI(t, qwCall{now: w.now.Add(time.Minute), reader: in, terminal: true}, "--dir", w.dir(), "close", a.folder, "--reason", "the run stopped")
	if out.code != cli.ExitRefused {
		t.Fatalf("close: %d %s", out.code, out.stderr)
	}
	suHas(t, out.stderr, "what close showed changed while it waited")
}

// suReader gives text, and calls before at its first read.
type suReader struct {
	text   string
	before func()
}

func (r *suReader) Read(p []byte) (int, error) {
	if r.before != nil {
		r.before()
		r.before = nil
	}
	if r.text == "" {
		return 0, io.EOF
	}
	n := copy(p, r.text)
	r.text = r.text[n:]
	return n, nil
}
