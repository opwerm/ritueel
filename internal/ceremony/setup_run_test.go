package ceremony_test

import (
	"context"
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
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// The tests of the run of the set-up of a card. The names hold SetUpRun. The card is the model of package openpgpcardtest and the person is a fake.

const (
	suPass      = "sealed file phrase for the tests"
	suBadPass   = "another phrase that opens nothing"
	suHandPIN   = "hand-set-admin-pin"
	suThirdPIN  = "a-third-admin-pin"
	suFactory   = openpgpcardtest.FactoryAdminPIN
	suCardFile  = "daily"
	suSealedDir = "sealed/cards"
)

var errSuCut = errors.New("test: the exchange was cut")

// suHand is the card of a test. cut says whether the exchange of a command is lost, and whether the card gets the command.
type suHand struct {
	card  *openpgpcardtest.Card
	cut   func(command []byte) (lose, deliver bool)
	opens int
}

func suNewCard(o openpgpcardtest.Options) *suHand {
	if o.Serial == "" {
		o.Serial = suSerial
	}
	return &suHand{card: openpgpcardtest.New(o)}
}

type suWire struct {
	openpgpapp.Transport
	h *suHand
}

func (w suWire) Transmit(command []byte, budget time.Duration) ([]byte, error) {
	if w.h.cut != nil && len(command) > 3 {
		if lose, deliver := w.h.cut(command); lose {
			if deliver {
				_, _ = w.Transport.Transmit(command, budget)
			}
			return nil, errSuCut
		}
	}
	return w.Transport.Transmit(command, budget)
}

func (h *suHand) open(_ context.Context, serial openpgpapp.Serial) (daycard.Session, error) {
	h.opens++
	s, err := openpgpapp.Open(suWire{Transport: h.card.Transport(), h: h}, serial, openpgpapp.Options{})
	if err != nil {
		return nil, err
	}
	return s, nil
}

// sent is how many commands with the instruction reached the card: 0x20 is a VERIFY and 0x24 a change.
func (h *suHand) sent(ins byte) (n int) {
	for _, c := range h.card.Log() {
		if c.INS == ins {
			n++
		}
	}
	return n
}

// has says whether the card takes the Admin PIN. It spends a try of the model when it does not.
func (h *suHand) has(pin string) bool {
	s, err := openpgpapp.Open(h.card.Transport(), 12345678, openpgpapp.Options{})
	if err != nil {
		return false
	}
	defer func() { _ = s.Close() }()
	secret := apdu.NewSecret([]byte(pin))
	defer secret.Wipe()
	return s.VerifyPIN(openpgpapp.PINAdmin, secret, openpgpapp.PINOptions{}) == nil
}

func (h *suHand) tries(t testing.TB) int {
	t.Helper()
	s, err := openpgpapp.Open(h.card.Transport(), 12345678, openpgpapp.Options{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	tries, err := s.PINTries()
	if err != nil {
		t.Fatal(err)
	}
	return tries.Admin
}

// suAsk is the person. Each list gives the answers of one question in order, and its last one again.
type suAsk struct {
	news, sealed []string
	which        ceremony.AdminPINAnswer
	pin          string // "" is an empty line
	calls        []string
	hook         func(call string) error
}

func suPerson() *suAsk { return &suAsk{news: []string{suPass}, sealed: []string{suPass}} }

func (a *suAsk) called(name string) error {
	a.calls = append(a.calls, name)
	if a.hook != nil {
		return a.hook(name)
	}
	return nil
}

func (a *suAsk) count(name string) (n int) {
	for _, c := range a.calls {
		if c == name {
			n++
		}
	}
	return n
}

func (a *suAsk) NewPassphrase(context.Context) ([]byte, error) {
	if err := a.called("new"); err != nil {
		return nil, err
	}
	return []byte(a.news[min(a.count("new"), len(a.news))-1]), nil
}

func (a *suAsk) SealedPassphrase(_ context.Context, _ string, again bool) ([]byte, error) {
	name := "sealed"
	if again {
		name = "sealed again"
	}
	if err := a.called(name); err != nil {
		return nil, err
	}
	n := a.count("sealed") + a.count("sealed again")
	return []byte(a.sealed[min(n, len(a.sealed))-1]), nil
}

func (a *suAsk) WhichAdminPIN(_ context.Context, before bool) (ceremony.AdminPINAnswer, error) {
	if err := a.called(fmt.Sprintf("which %t", before)); err != nil {
		return 0, err
	}
	return a.which, nil
}

func (a *suAsk) CurrentAdminPIN(_ context.Context, before bool) (apdu.Secret, bool, error) {
	if err := a.called(fmt.Sprintf("current %t", before)); err != nil {
		return apdu.Secret{}, false, err
	}
	if a.pin == "" {
		return apdu.Secret{}, true, nil
	}
	return apdu.NewSecret([]byte(a.pin)), false, nil
}

// suWorld is an adopted bundle with one card that is to be set up.
func suWorld(t *testing.T) *cgW {
	t.Helper()
	w := suNew(t)
	w.suCard(suCardFile, suSerial, "")
	return w
}

// suRun plans what the bundle asks for now, a second later than the run before, and runs it on the card with the person.
func (w *cgW) suRun(h *suHand, a *suAsk) (*ceremony.PlanOut, *ceremony.Done, error) {
	w.t.Helper()
	w.now = w.now.Add(time.Second)
	p, found := w.suPlan()
	done, err := w.suRunPlan(p, found, h, a)
	return p, done, err
}

func (w *cgW) suRunPlan(p *ceremony.PlanOut, found *ceremony.Found, h *suHand, a *suAsk) (*ceremony.Done, error) {
	w.t.Helper()
	w.ride = func(in *ceremony.RunIn) {
		in.OpenCard = h.open
		in.Setup = ceremony.SetupIn{Prompts: a}
	}
	return w.run(p, found)
}

// suFiles are the sealed files of the bundle, by path.
func (w *cgW) suFiles() (out []string) {
	ents, err := os.ReadDir(filepath.Join(w.dir(), filepath.FromSlash(suSealedDir)))
	if err != nil {
		return nil
	}
	for _, e := range ents {
		if !strings.HasPrefix(e.Name(), ".rt-") {
			out = append(out, suSealedDir+"/"+e.Name())
		}
	}
	return out
}

// suPIN is the Admin PIN in a sealed file.
func (w *cgW) suPIN(path, pass string) string {
	w.t.Helper()
	c, err := software.OpenCardSecrets([]byte(pass), w.read(path), func(*software.CardSecrets) error { return nil })
	if err != nil {
		w.t.Fatalf("%s: %v", path, err)
	}
	defer c.Wipe()
	v, ok := c.Secret("openpgp", "admin-pin")
	if !ok {
		w.t.Fatal("no Admin PIN in " + path)
	}
	return string(v)
}

// suNoSecret looks for each secret in every file of the bundle, in every printed line and in every error.
func (w *cgW) suNoSecret(err error, secrets ...string) {
	w.t.Helper()
	texts := map[string]string{"standard error": w.console.String(), "standard output": w.out.String()}
	if err != nil {
		texts["the error"] = err.Error()
	}
	walkErr := filepath.WalkDir(w.dir(), func(path string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		texts[path] = string(b)
		return err
	})
	if walkErr != nil {
		w.t.Fatal(walkErr)
	}
	for name, text := range texts {
		for _, s := range secrets {
			if strings.Contains(text, s) {
				w.t.Errorf("%s holds a secret", name)
			}
		}
	}
}

// suClose writes the closing record of the stopped ceremony, as close does: it lists the sealed file of that ceremony when one stands.
func (w *cgW) suClose(name string) {
	w.t.Helper()
	insp, err := history.Inspect(context.Background(), w.fs())
	if err != nil || insp.State == nil {
		w.t.Fatalf("the history: %v", err)
	}
	attempt := w.read("history/" + name + "/attempt.json")
	var listed []string
	entries, err := os.ReadDir(filepath.Join(w.dir(), "history"))
	if err != nil {
		w.t.Fatal(err)
	}
	for _, e := range entries {
		if b, err := os.ReadFile(filepath.Join(w.dir(), "history", e.Name(), "record.json")); err == nil {
			listed = append(listed, string(b))
		}
	}
	plan, err := ceremony.ReadPlanOut(w.read("history/" + name + "/plan.json"))
	if err != nil {
		w.t.Fatal(err)
	}
	var artifacts []files.FileRef
	if f := plan.CardSetup.Finishes; f != nil {
		artifacts = []files.FileRef{*f}
	} else {
		for _, path := range w.suFiles() {
			if !slices.ContainsFunc(listed, func(r string) bool { return strings.Contains(r, path) }) {
				artifacts = append(artifacts, files.FileRef{Path: path, SHA256: files.Digest(w.read(path))})
			}
		}
	}
	w.now = w.now.Add(time.Second)
	closing := w.now.UTC().Format("20060102T150405Z") + "-close"
	transcript := "transcript of " + closing + "\n"
	rec := &files.Record{Version: 1, Ceremony: closing, Command: files.CommandClose, Outcome: files.OutcomeClosed, PrevRecordSHA256: insp.State.End,
		Artifacts: artifacts, TranscriptSHA256: files.Digest([]byte(transcript)),
		Closes: &files.Closes{Ceremony: name, AttemptSHA256: files.Digest(attempt), Reason: "the run stopped"}}
	out, err := rec.Canonical()
	if err != nil {
		w.t.Fatal(err)
	}
	w.write("history/"+closing+"/transcript.txt", transcript)
	w.write("history/"+closing+"/record.json", string(out))
	w.clean("after the close")
}

// suStopped holds an error to a stop at the step, with these words in it.
func suStopped(t testing.TB, what string, err error, step string, words ...string) {
	t.Helper()
	var stop *ceremony.StoppedError
	if !errors.As(err, &stop) || stop.Step != step {
		t.Errorf("%s: %v, want a stop at %s", what, err, step)
		return
	}
	for _, w := range words {
		if !strings.Contains(stop.Msg, w) {
			t.Errorf("%s: the stop does not say %q: %s", what, w, stop.Msg)
		}
	}
	if !pfPrintable(stop.Msg) {
		t.Errorf("%s: the text is not printable ASCII", what)
	}
}

// suSetUp holds the bundle and the card to a whole set-up: one record lists the sealed file, whose PIN the card has, and nothing is due.
func (w *cgW) suSetUp(what string, h *suHand, done *ceremony.Done) (path, pin string) {
	w.t.Helper()
	if done == nil || len(done.Artifacts) != 1 {
		w.t.Fatalf("%s: %+v", what, done)
	}
	path = done.Artifacts[0].Path
	pin = w.suPIN(path, suPass)
	if !h.has(pin) {
		w.t.Errorf("%s: the card does not have the sealed PIN", what)
	}
	w.clean(what)
	if found := w.suFind(); found.SetsUp() {
		w.t.Errorf("%s: the card is due again: %v", what, found.Applies)
	}
	return path, pin
}

func TestASetUpRunSetsTheFirstPIN(t *testing.T) {
	for name, c := range map[string]struct {
		card, typed string
		saved       bool
	}{
		"a factory card, direct":    {card: suFactory},
		"a hand-set card, by apply": {card: suHandPIN, typed: suHandPIN, saved: true},
	} {
		t.Run(name, func(t *testing.T) {
			w := suWorld(t)
			h := suNewCard(openpgpcardtest.Options{AdminPIN: c.card})
			a := suPerson()
			a.pin = c.typed
			w.now = w.now.Add(time.Second)
			p, found := w.suPlan()
			if c.saved {
				w.save(p, found)
				found = nil
			}
			done, err := w.suRunPlan(p, found, h, a)
			if err != nil {
				t.Fatal(err)
			}
			path, pin := w.suSetUp(name, h, done)
			if !slices.Equal(a.calls, []string{"new", "current false"}) {
				t.Errorf("asked %v", a.calls)
			}
			info, err := os.Stat(filepath.Join(w.dir(), filepath.FromSlash(path)))
			if err != nil || info.Mode().Perm() != 0o600 {
				t.Errorf("the mode of the sealed file: %v %v", info.Mode(), err)
			}
			rec := w.record(p.Name)
			if rec.TrustSequence != 0 || rec.Root != nil || rec.BirthsSHA256 != "" || rec.SignaturesSHA256 != "" || rec.LimitShown || rec.Confirmation == nil {
				t.Errorf("the record %+v", rec)
			}
			for _, f := range []string{"births.jsonl", "signatures.jsonl"} {
				if b := w.read("history/" + p.Name + "/" + f); len(b) != 0 {
					t.Errorf("%s holds %d bytes", f, len(b))
				}
			}
			if len(done.NextSteps) != 1 || !strings.Contains(w.console.String(), "commit the bundle and back it up now") || done.TrustSet != "" || len(done.Roots) != 0 {
				t.Errorf("%+v", done)
			}
			w.suNoSecret(nil, pin, suPass, suHandPIN)
		})
	}
}

func TestASetUpRunFindsAWrongOldPINBeforeAnythingIsWritten(t *testing.T) {
	for name, typed := range map[string]string{"another PIN": suThirdPIN, "an empty answer": ""} {
		t.Run(name, func(t *testing.T) {
			w := suWorld(t)
			h := suNewCard(openpgpcardtest.Options{AdminPIN: suHandPIN})
			a := suPerson()
			a.pin = typed
			p, done, err := w.suRun(h, a)
			cgRefused(t, name, err, ceremony.ReasonWrongPIN)
			if done != nil || !strings.Contains(err.Error(), "tries of it left: 2") || h.tries(t) != 2 || h.sent(0x20) != 1 || h.sent(0x24) != 0 {
				t.Errorf("%v, %d tries, %d verifications", err, h.tries(t), h.sent(0x20))
			}
			if w.exists("history/"+p.Name) || w.exists(suSealedDir) {
				t.Error("something was written")
			}
			w.suNoSecret(err, suPass, suHandPIN, suThirdPIN)
			a.pin = suHandPIN
			_, done, err = w.suRun(h, a)
			if err != nil {
				t.Fatal(err)
			}
			w.suSetUp("the next run", h, done)
		})
	}
}

func TestASetUpRunAsksNothingOfACardThatCannotRun(t *testing.T) {
	for name, c := range map[string]struct {
		options openpgpcardtest.Options
		tries   byte
		reason  string
	}{
		"one try":        {tries: 1, reason: ceremony.ReasonPINTriesLow},
		"old firmware":   {options: openpgpcardtest.Options{Firmware: [3]byte{5, 4, 3}}, tries: 3, reason: ceremony.ReasonFirmwareOld},
		"another serial": {options: openpgpcardtest.Options{Serial: "00000055"}, tries: 3, reason: ceremony.ReasonCardUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			w := suWorld(t)
			h := suNewCard(c.options)
			h.card.SetTries(3, 0, c.tries)
			a := suPerson()
			p, _, err := w.suRun(h, a)
			cgRefused(t, name, err, c.reason)
			if len(a.calls) != 0 || h.sent(0x20)+h.sent(0x24) != 0 || w.exists("history/"+p.Name) || strings.Contains(w.console.String(), "type the first") {
				t.Errorf("asked %v", a.calls)
			}
		})
	}
}

func TestASetUpRunRefusesATypedFactoryPIN(t *testing.T) {
	w := suWorld(t)
	h := suNewCard(openpgpcardtest.Options{})
	a := suPerson()
	a.pin = suFactory
	p, _, err := w.suRun(h, a)
	cgRefused(t, "typed", err, ceremony.ReasonPINDefault)
	if !strings.Contains(err.Error(), "press Enter alone") || h.sent(0x20) != 0 || w.exists("history/"+p.Name) {
		t.Errorf("%v", err)
	}
}

func TestASetUpRunAsksForThePassphraseAgain(t *testing.T) {
	w := suWorld(t)
	h := suNewCard(openpgpcardtest.Options{})
	a := suPerson()
	a.news = []string{"too short"}
	_, _, err := w.suRun(h, a)
	if err == nil || a.count("new") != 3 || h.sent(0x20) != 0 || w.exists(suSealedDir) {
		t.Fatalf("%v, asked %v", err, a.calls)
	}
	a = suPerson()
	a.news = []string{"too short", suPass}
	_, done, err := w.suRun(h, a)
	if err != nil || a.count("new") != 2 {
		t.Fatalf("%v, asked %v", err, a.calls)
	}
	w.suSetUp("the second passphrase", h, done)
}

func TestASetUpRunCancelledAtAQuestionWritesNothing(t *testing.T) {
	for _, c := range []struct {
		at    string
		again bool // a set-up of a higher generation
		which ceremony.AdminPINAnswer
	}{
		{at: "new"}, {at: "current false"},
		{at: "which false", again: true, which: ceremony.AdminPINTyped},
		{at: "sealed", again: true, which: ceremony.AdminPINSealed},
	} {
		for _, asError := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s %t", c.at, asError), func(t *testing.T) {
				w := suWorld(t)
				h := suNewCard(openpgpcardtest.Options{})
				if c.again {
					_, done, err := w.suRun(h, suPerson())
					if err != nil || done == nil {
						t.Fatal(err)
					}
					w.suCard(suCardFile, suSerial, "admin_pin_generation: 2\n")
				}
				before := len(w.suFiles())
				verified := h.sent(0x20)
				a := suPerson()
				a.which = c.which
				a.hook = func(call string) error {
					if call != c.at {
						return nil
					}
					w.cancel()
					if asError {
						return context.Canceled
					}
					return nil
				}
				p, _, err := w.suRun(h, a)
				if !errors.Is(err, context.Canceled) || a.count(c.at) != 1 {
					t.Fatalf("%v, asked %v", err, a.calls)
				}
				if w.exists("history/"+p.Name) || len(w.suFiles()) != before || h.sent(0x20) != verified {
					t.Error("something was written or sent")
				}
			})
		}
	}
}

func TestASetUpRunOfAHigherGenerationAsksWhichPINTheCardHas(t *testing.T) {
	for name, which := range map[string]ceremony.AdminPINAnswer{
		"the factory PIN": ceremony.AdminPINFactory,
		"the sealed one":  ceremony.AdminPINSealed,
		"a typed one":     ceremony.AdminPINTyped,
	} {
		t.Run(name, func(t *testing.T) {
			w := suWorld(t)
			h := suNewCard(openpgpcardtest.Options{})
			_, done, err := w.suRun(h, suPerson())
			if err != nil {
				t.Fatal(err)
			}
			first := done.Artifacts[0].Path
			pin := w.suPIN(first, suPass)
			w.suCard(suCardFile, suSerial, "admin_pin_generation: 2\n")
			a := suPerson()
			a.which = which
			switch which {
			case ceremony.AdminPINFactory:
				h = suNewCard(openpgpcardtest.Options{})
			case ceremony.AdminPINTyped:
				h = suNewCard(openpgpcardtest.Options{AdminPIN: suHandPIN})
				a.pin = suHandPIN
			case ceremony.AdminPINSealed:
				a.sealed = []string{suBadPass, suPass}
			}
			_, done, err = w.suRun(h, a)
			if err != nil {
				t.Fatal(err)
			}
			second, newPIN := w.suSetUp(name, h, done)
			if second == first || newPIN == pin || len(w.suFiles()) != 2 {
				t.Errorf("the files %v", w.suFiles())
			}
			if which == ceremony.AdminPINSealed && a.count("sealed again") != 1 {
				t.Errorf("asked %v", a.calls)
			}
			w.suNoSecret(nil, pin, newPIN, suPass, suBadPass, suHandPIN)
		})
	}
	t.Run("a passphrase that never opens the sealed one", func(t *testing.T) {
		w := suWorld(t)
		h := suNewCard(openpgpcardtest.Options{})
		if _, _, err := w.suRun(h, suPerson()); err != nil {
			t.Fatal(err)
		}
		w.suCard(suCardFile, suSerial, "admin_pin_generation: 2\n")
		verified := h.sent(0x20)
		a := suPerson()
		a.which, a.sealed = ceremony.AdminPINSealed, []string{suBadPass}
		p, _, err := w.suRun(h, a)
		cgRefused(t, "three times", err, ceremony.ReasonWrongPassphrase)
		if a.count("sealed") != 1 || a.count("sealed again") != 2 || h.sent(0x20) != verified || w.exists("history/"+p.Name) {
			t.Errorf("asked %v", a.calls)
		}
	})
}

// suSettle closes the stopped ceremony when its attempt is open, applies again and holds the result to a whole set-up.
func (w *cgW) suSettle(what, name string, h *suHand) {
	w.t.Helper()
	if w.exists("history/" + name + "/record.json") {
		w.clean(what)
		if !h.has(w.suPIN(w.suFiles()[0], suPass)) {
			w.t.Errorf("%s: recorded, and the card has not the PIN", what)
		}
		return
	}
	finishes := false
	if w.exists("history/" + name + "/attempt.json") {
		w.suClose(name)
		finishes = len(w.suFiles()) == 1
	}
	a := suPerson()
	w.now = w.now.Add(time.Second)
	p, found := w.suPlan()
	if got := p.CardSetup.Finishes != nil; got != finishes {
		w.t.Fatalf("%s: finishes %t, want %t", what, got, finishes)
	}
	done, err := w.suRunPlan(p, found, h, a)
	if err != nil {
		w.t.Fatalf("%s: the run after the stop: %v", what, err)
	}
	w.suSetUp(what, h, done)
}

// Every step of the writes of a set-up is cut once: each folder that is made, each rename to a name and each flush of a folder. Whatever stands then,
// the card has the old PIN or the sealed one, and close and apply finish the set-up. The cuts are shared out to several tests, since each one costs the
// sealing of a file several times over.
const suSlices = 3

func TestASetUpRunStoppedAtEveryWrite1(t *testing.T) { suCutWrites(t, 0) }
func TestASetUpRunStoppedAtEveryWrite2(t *testing.T) { suCutWrites(t, 1) }
func TestASetUpRunStoppedAtEveryWrite3(t *testing.T) { suCutWrites(t, 2) }

func suCutWrites(t *testing.T, slice int) {
	ceremony.PlanCardSetups(t, true)
	base := suWorld(t)
	if _, _, err := base.suRun(suNewCard(openpgpcardtest.Options{}), suPerson()); err != nil {
		t.Fatal(err)
	}
	var cuts []int
	writes := 0
	for _, op := range base.fsst.ops() {
		call, found := strings.CutPrefix(op, "write ")
		if !found {
			continue
		}
		writes++
		if kind, _, _ := strings.Cut(call, " "); kind == "mkdir" || kind == "rename" || kind == "sync-dir" {
			cuts = append(cuts, writes)
		}
	}
	if len(cuts) < 15 {
		t.Fatalf("the run has %d calls to cut", len(cuts))
	}
	for i := slice; i < len(cuts); i += suSlices {
		at := cuts[i]
		w := suWorld(t)
		h := suNewCard(openpgpcardtest.Options{})
		w.fsst.kind, w.fsst.at, w.fsst.err = "write", at, errors.New("test: the write was cut")
		p, _, err := w.suRun(h, suPerson())
		what := fmt.Sprintf("write %d, %s", at, w.fsst.fired)
		var stop *ceremony.StoppedError
		if w.fsst.fired == "" || !errors.As(err, &stop) {
			t.Fatalf("%s: %v", what, err)
		}
		t.Logf("%s stopped at %s", what, stop.Step)
		if stop.Attempt && !strings.Contains(stop.Msg, "ritueel close "+p.Name) {
			t.Errorf("%s: no word of close: %s", what, stop.Msg)
		}
		w.fsst.kind, w.ride = "", nil
		files := w.suFiles()
		if h.sent(0x24) > 0 && len(files) != 1 {
			t.Fatalf("%s: the card was changed, and the files are %v", what, files)
		}
		w.suNoSecret(err, suPass)
		w.suSettle(what, p.Name, h)
		if t.Failed() {
			t.Fatalf("%s: %s", what, stop.Msg)
		}
	}
}

func TestASetUpRunWithASealedFileThatChangedOnDiskDoesNotChangeTheCard(t *testing.T) {
	w := suWorld(t)
	h := suNewCard(openpgpcardtest.Options{})
	w.fsst.flip, w.fsst.flipAt = suSealedDir+"/", 1
	p, _, err := w.suRun(h, suPerson())
	suStopped(t, "changed", err, ceremony.StepReadBack, "the card was not changed", "do not fit its name", "delete that file, then close", "ritueel close "+p.Name, "makes a new set-up")
	if err != nil && (strings.Contains(err.Error(), "you may delete") || strings.Contains(err.Error(), "finishes it")) {
		t.Errorf("%v", err)
	}
	if h.sent(0x24) != 0 || !h.has(suFactory) || w.exists("history/"+p.Name+"/record.json") {
		t.Error("the card was changed, or a record was written")
	}
	w.fsst.flip, w.ride = "", nil
	for _, f := range w.suFiles() {
		if err := os.Remove(filepath.Join(w.dir(), filepath.FromSlash(f))); err != nil {
			t.Fatal(err)
		}
	}
	w.suSettle("after the delete", p.Name, h)
}

// suLose loses one exchange: that of the nth command with the instruction. The card gets it when deliver is true.
func suLose(ins byte, nth int, deliver bool) func([]byte) (bool, bool) {
	n := 0
	return func(command []byte) (bool, bool) {
		if command[1] != ins {
			return false, false
		}
		n++
		return n == nth, deliver
	}
}

func TestASetUpRunWithAChangeThatIsNotConfirmed(t *testing.T) {
	for name, c := range map[string]struct {
		cut       func([]byte) (bool, bool)
		candidate bool // the card has the new PIN
	}{
		"the change does not arrive": {cut: suLose(0x24, 1, false)},
		"the answer of it is lost":   {cut: suLose(0x24, 1, true), candidate: true},
		// The third verification is that of the new PIN: the first two are of the current one, before and in the change.
		"the check of the new one is lost": {cut: suLose(0x20, 3, false), candidate: true},
	} {
		t.Run(name, func(t *testing.T) {
			w := suWorld(t)
			h := suNewCard(openpgpcardtest.Options{})
			h.cut = c.cut
			p, _, err := w.suRun(h, suPerson())
			suStopped(t, name, err, ceremony.StepSetPIN, "may have either PIN", "ritueel close "+p.Name, "finishes this set-up with the same PIN")
			if w.exists("history/" + p.Name + "/record.json") {
				t.Error("a record was written")
			}
			h.cut, w.ride = nil, nil
			pin := w.suPIN(w.suFiles()[0], suPass)
			w.suNoSecret(err, pin, suPass)
			changes := h.sent(0x24)
			w.suClose(p.Name)
			a := suPerson()
			_, done, err := w.suRun(h, a)
			if err != nil {
				t.Fatal(err)
			}
			if path, _ := w.suSetUp(name, h, done); path != w.suFiles()[0] || len(w.suFiles()) != 1 || !slices.Equal(a.calls, []string{"sealed", "current true"}) {
				t.Errorf("the files %v, asked %v", w.suFiles(), a.calls)
			}
			if got := h.sent(0x24) - changes; (got == 0) != c.candidate {
				t.Errorf("%d changes", got)
			}
		})
	}
}

// suStoppedSetUp is a bundle with a set-up that stopped after its file was sealed and before the card was changed, and its closing record.
func suStoppedSetUp(t *testing.T, h *suHand) (w *cgW, sealed string) {
	t.Helper()
	w = suWorld(t)
	h.cut = suLose(0x24, 1, false)
	p, _, err := w.suRun(h, suPerson())
	suStopped(t, "the first run", err, ceremony.StepSetPIN)
	h.cut, w.ride = nil, nil
	h.card.SetTries(3, 0, 3)
	w.suClose(p.Name)
	return w, w.suFiles()[0]
}

func TestASetUpRunThatFinishesAndTheCardHasNeitherPIN(t *testing.T) {
	w, _ := suStoppedSetUp(t, suNewCard(openpgpcardtest.Options{}))
	h := suNewCard(openpgpcardtest.Options{AdminPIN: suThirdPIN})
	p, _, err := w.suRun(h, suPerson())
	suStopped(t, "neither", err, ceremony.StepSetPIN, "it has neither and was not changed", "left: 1", "if the card has 3 tries", suWayBack, suWayReset)
	cgRefusedNot(t, err)
	if h.tries(t) != 1 || h.sent(0x24) != 0 || w.exists("history/"+p.Name+"/record.json") {
		t.Errorf("%d tries", h.tries(t))
	}
	w.ride = nil
	w.suClose(p.Name)
	// The next run, with the tries as the stopped run left them, and then with one try more, which is still too few.
	for _, tries := range []int{1, 2} {
		h.card.SetTries(3, 0, byte(tries))
		a := suPerson()
		sent := h.sent(0x20)
		w.now = w.now.Add(time.Second)
		_, _, err = w.suRun(h, a)
		cgRefused(t, "too few tries", err, ceremony.ReasonPINTriesLow)
		if err == nil || !strings.Contains(err.Error(), suWayBack) || !strings.Contains(err.Error(), suWayReset) {
			t.Errorf("%v", err)
		}
		if len(a.calls) != 0 || h.sent(0x20) != sent || h.tries(t) != tries {
			t.Errorf("asked %v", a.calls)
		}
	}
}

// The way out that a text gives when the card has too few tries.
const (
	suWayBack  = "the right Admin PIN used once with another tool (gpg or ykman) gives them back"
	suWayReset = "only a reset of the card's OpenPGP application helps"
)

func TestASetUpRunThatFinishesAndLosesTheCardSaysWhatBecameOfTheTries(t *testing.T) {
	for name, c := range map[string]struct {
		cut   func([]byte) (bool, bool)
		words string
		tries int // of the model, after the run
	}{
		// The first verification is that of the PIN of the sealed file, the second that of the old one.
		"after the refusal of the new PIN": {suLose(0x20, 2, false), "a try of its Admin PIN is spent", 2},
		"at the answer about the new PIN":  {suLose(0x20, 1, true), "a try of its Admin PIN may be spent", 2},
	} {
		t.Run(name, func(t *testing.T) {
			h := suNewCard(openpgpcardtest.Options{})
			w, _ := suStoppedSetUp(t, h)
			w.now = w.now.Add(time.Second)
			h.cut = c.cut
			_, _, err := w.suRun(h, suPerson())
			suStopped(t, name, err, ceremony.StepSetPIN, "this run did not change the card", c.words, "if the card has 3 tries", suWayBack, suWayReset)
			if h.tries(t) != c.tries {
				t.Errorf("%d tries", h.tries(t))
			}
		})
	}
}

// cgRefusedNot holds that a stop is not taken for a refusal before the attempt.
func cgRefusedNot(t testing.TB, err error) {
	t.Helper()
	var stop *ceremony.StoppedError
	if !errors.As(err, &stop) || !stop.Attempt {
		t.Errorf("%v, want a stop with an open attempt", err)
	}
}

func TestASetUpRunThatCannotFinishStopsBeforeTheAttempt(t *testing.T) {
	for name, c := range map[string]struct {
		change func(t *testing.T, w *cgW, sealed string, a *suAsk)
		reason string
	}{
		"the file is gone": {reason: ceremony.ReasonSealedMissing, change: func(t *testing.T, w *cgW, sealed string, _ *suAsk) {
			if err := os.Remove(filepath.Join(w.dir(), filepath.FromSlash(sealed))); err != nil {
				t.Fatal(err)
			}
		}},
		"the file changed": {reason: ceremony.ReasonSealedWrong, change: func(_ *testing.T, w *cgW, sealed string, _ *suAsk) {
			w.write(sealed, "another content")
		}},
		"the passphrase": {reason: ceremony.ReasonWrongPassphrase, change: func(_ *testing.T, _ *cgW, _ string, a *suAsk) {
			a.sealed = []string{suBadPass}
		}},
		"a typed factory PIN": {reason: ceremony.ReasonPINDefault, change: func(_ *testing.T, _ *cgW, _ string, a *suAsk) {
			a.pin = suFactory
		}},
	} {
		t.Run(name, func(t *testing.T) {
			h := suNewCard(openpgpcardtest.Options{})
			w, sealed := suStoppedSetUp(t, h)
			w.now = w.now.Add(time.Second)
			p, found := w.suPlan()
			a := suPerson()
			c.change(t, w, sealed, a)
			verified := h.sent(0x20)
			_, err := w.suRunPlan(p, found, h, a)
			cgRefused(t, name, err, c.reason)
			if w.exists("history/"+p.Name) || h.sent(0x20) != verified {
				t.Error("something was written or sent")
			}
		})
	}
}

func TestASetUpRunHoldsTheFileThatItFinishesToItsContent(t *testing.T) {
	for name, content := range map[string]software.CardSecrets{
		"another serial":     {Card: suCardFile, Serial: "55", Generation: 1},
		"another generation": {Card: suCardFile, Serial: suSerial, Generation: 2},
		"another ceremony":   {Card: suCardFile, Serial: suSerial, Generation: 1, Ceremony: "20200101T000000Z-apply"},
	} {
		t.Run(name, func(t *testing.T) {
			// A stopped set-up whose file is written by the test: its content is not that of the ceremony.
			w := suWorld(t)
			h := suNewCard(openpgpcardtest.Options{})
			h.cut = suLose(0x24, 1, false)
			p, _, err := w.suRun(h, suPerson())
			suStopped(t, name, err, ceremony.StepSetPIN)
			h.cut, w.ride = nil, nil
			h.card.SetTries(3, 0, 3)
			old := w.suFiles()[0]
			if content.Ceremony == "" {
				content.Ceremony = p.Name
			}
			content.Secrets = []software.CardSecret{software.NewCardSecret("openpgp", "admin-pin", []byte("abcdefghijkmnpqrstuvwxyz"))}
			data, err := software.SealCardSecrets([]byte(suPass), &content)
			if err != nil {
				t.Fatal(err)
			}
			path, err := software.CardSecretsPath(suCardFile, data)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(w.dir(), filepath.FromSlash(old))); err != nil {
				t.Fatal(err)
			}
			w.write(path, string(data))
			w.suClose(p.Name)
			verified := h.sent(0x20)
			p, _, err = w.suRun(h, suPerson())
			cgRefused(t, name, err, ceremony.ReasonSealedWrong)
			if w.exists("history/"+p.Name) || h.sent(0x20) != verified {
				t.Error("something was written or sent")
			}
		})
	}
}
