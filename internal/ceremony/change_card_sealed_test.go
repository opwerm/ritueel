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
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// The tests of the Admin PIN of a run in which a card makes keys: it is read from the sealed file of the card. Their names hold SealedPIN.

const (
	cdSealedPass = "another passphrase for the sealed file"
	cdWrongPass  = "not the passphrase of it"
)

// cdOwn is cdOne with a sealed file that another passphrase than the one of the key file opens.
func cdOwn(t *testing.T) (*cgW, *cdCard) {
	t.Helper()
	w := cgNew(t)
	w.asNew = true
	w.cbWant("daily", "sign", "on", "day", "0"+cbSerial)
	w.cdSetUp(software.CardSecrets{Card: "day", Serial: cbSerial, Generation: 1}, cdSealedPass, 1)
	k := cdNewCard(t, w.now, openpgpcardtest.Options{})
	k.sealed = []string{cdSealedPass}
	w.ride = k.inputs
	return w, k
}

// cdSetUp records a completed set-up of the card day of the generation recorded, whose sealed file holds the content: the folder of the set-up is
// its ceremony.
func (w *cgW) cdSetUp(content software.CardSecrets, pass string, recorded int64) string {
	w.t.Helper()
	now := w.now
	w.now = now.Add(-3 * 3600e9)
	ref := w.suRecordWith("day", cbSerial, recorded, false, func(folder string) []byte {
		content.Ceremony = folder
		return cgSealed(w.t, content, cdAdminPIN, pass)
	})
	w.now = now
	return ref.Path
}

// cdAdminSent counts the Admin PINs that reached the card.
func cdAdminSent(k *cdCard) (n int) {
	for _, c := range k.card.Log() {
		if c.INS == 0x20 && c.P2 == 0x83 && c.Lc > 0 {
			n++
		}
	}
	return n
}

func (w *cgW) cdPath() string {
	w.t.Helper()
	files := w.suFiles()
	if len(files) != 1 {
		w.t.Fatalf("sealed files: %v", files)
	}
	return files[0]
}

func TestTheSealedPINIsOpenedByThePassphraseOfTheKeyFile(t *testing.T) {
	t.Parallel()
	w, k := cdOne(t)
	k.noTerminal = false
	path := w.cdPath()
	p, _ := w.mustRun()
	w.bound("after the run", k, cdSlotOne)
	if len(k.sealedAsks) != 0 || w.asks != 1 || k.asks != 1 || cdAdminSent(k) != 1 {
		t.Errorf("sealed asked %v, key file asked %d times, user PIN %d times, Admin PIN sent %d times", k.sealedAsks, w.asks, k.asks, cdAdminSent(k))
	}
	line := "the Admin PIN of the card is not typed: it is read from the sealed file at " + path
	if !strings.Contains(w.console.String(), line+"\n") || !strings.Contains(string(w.read("history/"+p.Name+"/transcript.txt")), line) {
		t.Errorf("the words lack %q:\n%s", line, w.console.String())
	}
	w.noPINs()
}

func TestTheSealedPINNeedsNoTerminalWhenTheKeyPassphraseOpensIt(t *testing.T) {
	t.Parallel()
	w, k := cdOne(t)
	k.noTerminal = true
	w.mustRun()
	w.bound("after the run", k, cdSlotOne)
}

func TestTheSealedPINFileWithItsOwnPassphraseIsAskedFor(t *testing.T) {
	t.Parallel()
	w, k := cdOwn(t)
	k.sealed = []string{cdWrongPass, cdSealedPass}
	path := w.cdPath()
	w.mustRun()
	w.bound("after the run", k, cdSlotOne)
	if !slices.Equal(k.sealedAsks, []string{path, path}) || cdAdminSent(k) != 1 {
		t.Errorf("asked %v, sent %d", k.sealedAsks, cdAdminSent(k))
	}
	if !strings.Contains(w.console.String(), "that passphrase did not open the sealed file "+path+"; 2 tries left") {
		t.Errorf("the words:\n%s", w.console.String())
	}
	w.noPINs()
}

// cdRefusedBeforeTheCard holds a run that was refused at the sealed file: nothing was written and no PIN was sent or asked for.
func (w *cgW) cdRefused(what string, k *cdCard, p *ceremony.PlanOut, err error, reason string, words ...string) {
	w.t.Helper()
	w.nothingWritten(what, p, err)
	cgRefused(w.t, what, err, reason)
	for _, s := range words {
		if !strings.Contains(err.Error(), s) {
			w.t.Errorf("%s: the text lacks %q: %v", what, s, err)
		}
	}
	if cdVerifies(k) != 0 || k.asks != 0 {
		w.t.Errorf("%s: %d PINs sent, the user PIN asked %d times", what, cdVerifies(k), k.asks)
	}
	w.noPINs(err)
}

func TestThreeWrongPassphrasesOfTheSealedPINStopBeforeTheAttempt(t *testing.T) {
	t.Parallel()
	w, k := cdOwn(t)
	k.sealed = []string{cdWrongPass}
	p, found := w.mustPlan()
	_, err := w.run(p, found)
	w.cdRefused("three wrong", k, p, err, "wrong-passphrase", "did not open the sealed file "+w.cdPath())
	if len(k.sealedAsks) != 3 || cdTries(t, k).Admin != 3 {
		t.Errorf("asked %d times, tries %+v", len(k.sealedAsks), cdTries(t, k))
	}
}

func TestTheSealedPINWithNoTerminalStopsBeforeAnythingIsWritten(t *testing.T) {
	t.Parallel()
	w, k := cdOwn(t)
	k.noTerminal = true
	p, found := w.mustPlan()
	_, err := w.run(p, found)
	w.cdRefused("no terminal", k, p, err, "wrong-passphrase", "there is no terminal to ask for its passphrase", w.cdPath())
}

func TestASealedPINFileThatIsNotRightIsRefused(t *testing.T) {
	t.Parallel()
	for name, x := range map[string]struct {
		// change is made before the run, and late after the confirmation.
		content software.CardSecrets
		change  func(t *testing.T, full string)
		late    bool
		reason  string
		words   string
		asked   int // questions for the passphrase of the key file
	}{
		// a file that is not right before the run fails the check of the history, which comes first
		"missing":      {change: cdRemove, reason: "file-missing", words: "fails its own check"},
		"changed":      {change: cdFlip, reason: "file-digest", words: "fails its own check"},
		"changed late": {change: cdFlip, late: true, reason: "sealed-secret-wrong", words: "does not hold the bytes that its record lists", asked: 1},
		"missing late": {change: cdRemove, late: true, reason: "sealed-secret-missing", words: "is not in the bundle", asked: 1},
		"another card": {content: software.CardSecrets{Card: "other", Serial: cbSerial, Generation: 1}, reason: "sealed-secret-wrong", words: "does not open as the sealed file of this card", asked: 1},
		"another serial": {content: software.CardSecrets{Card: "day", Serial: "999", Generation: 1}, reason: "sealed-secret-wrong", words: "does not open as the sealed file of this card",
			asked: 1},
		"a lower generation": {content: software.CardSecrets{Card: "day", Serial: cbSerial, Generation: 1}, reason: "sealed-secret-wrong", words: "of this generation", asked: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := cgNew(t)
			w.asNew = true
			w.cbWant("daily", "sign", "on", "day", "0"+cbSerial)
			content, recorded := x.content, int64(1)
			if content.Card == "" {
				content = software.CardSecrets{Card: "day", Serial: cbSerial, Generation: 1}
			}
			if name == "a lower generation" {
				recorded = 2
				w.write("want/cards/day.yaml", string(w.read("want/cards/day.yaml"))+"admin_pin_generation: 2\n")
			}
			path := w.cdSetUp(content, mgNewPass, recorded)
			full := filepath.Join(w.dir(), filepath.FromSlash(path))
			k := cdNewCard(t, w.now, openpgpcardtest.Options{})
			w.ride = k.inputs
			p, found := w.mustPlan()
			switch {
			case x.late:
				// the confirmation is read before the passphrase of the key file is asked, so the file changes between the check and the opening
				done := false
				w.lineHook = func() error {
					if !done && strings.Contains(w.console.String(), "it is read from the sealed file at") {
						done = true
						x.change(t, full)
					}
					return nil
				}
			case x.change != nil:
				x.change(t, full)
			}
			_, err := w.run(p, found)
			w.cdRefused(name, k, p, err, x.reason, x.words)
			if w.asks != x.asked || len(k.sealedAsks) != 0 {
				t.Errorf("the key file was asked %d times, the sealed file %d times", w.asks, len(k.sealedAsks))
			}
		})
	}
}

func cdRemove(t *testing.T, full string) {
	if err := os.Remove(full); err != nil {
		t.Error(err)
	}
}

func cdFlip(t *testing.T, full string) {
	b, err := os.ReadFile(full)
	if err != nil {
		t.Error(err)
		return
	}
	b[len(b)-1] ^= 1
	if err := os.WriteFile(full, b, 0o600); err != nil {
		t.Error(err)
	}
}

func TestACardThatRefusesTheSealedPINGetsItOnce(t *testing.T) {
	t.Parallel()
	for name, x := range map[string]struct {
		before byte // the tries of the Admin PIN before the run
		words  []string
		lacks  string
	}{
		"three tries": {before: 3, words: []string{"tries of its Admin PIN left: 2, and a set-up needs 2; raise"}, lacks: "gives them back"},
		"two tries":   {before: 2, words: []string{"tries of its Admin PIN left: 1, and a set-up needs 2: ", "used once with another tool (gpg or ykman) gives them back", "; then raise"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := cgNew(t)
			w.cbWant("daily", "sign", "on", "day", "0"+cbSerial)
			k := cdNewCard(t, w.now, openpgpcardtest.Options{AdminPIN: "set-with-another-tool"})
			k.card.SetTries(3, 0, x.before)
			w.ride = k.inputs
			path := w.cdPath()
			p, found := w.mustPlan()
			_, err := w.run(p, found)
			w.nothingWritten("refused", p, err)
			cgRefused(t, "refused", err, "wrong-pin")
			var backend *ceremony.BackendError
			if !errors.As(err, &backend) {
				t.Fatalf("not a refusal of the card (exit code 4): %v", err)
			}
			words := append([]string{"does not have the Admin PIN of the sealed file " + path, "another tool", "another bundle", "was reset",
				"do not run this apply again: it sends the same PIN and spends another try", "raise admin_pin_generation in the card file of day and run apply",
				"which PIN the card has"}, x.words...)
			for _, s := range words {
				if !strings.Contains(err.Error(), s) {
					t.Errorf("the text lacks %q: %v", s, err)
				}
			}
			if x.lacks != "" && strings.Contains(err.Error(), x.lacks) {
				t.Errorf("the text holds %q: %v", x.lacks, err)
			}
			if cdAdminSent(k) != 1 || cdTries(t, k).Admin != int(x.before)-1 || k.asks != 1 || k.wire.Closed() != 1 {
				t.Errorf("sent %d times, tries %+v, asked %d, closed %d", cdAdminSent(k), cdTries(t, k), k.asks, k.wire.Closed())
			}
			for _, c := range k.card.Log() {
				if c.INS == 0x47 || c.INS == 0xDA || c.INS == 0x24 {
					t.Errorf("the card was written after the check: %v", c)
				}
			}
			w.noPINs(err)
		})
	}
}

func TestARunCancelledWhileTheUserPINIsTypedSendsNoSealedPIN(t *testing.T) {
	t.Parallel()
	w, k := cdOne(t)
	k.pinHook = w.cancel
	p, found := w.mustPlan()
	_, err := w.run(p, found)
	w.nothingWritten("cancelled", p, err)
	if !errors.Is(err, context.Canceled) || cdVerifies(k) != 0 {
		t.Errorf("got %v, %d PINs sent", err, cdVerifies(k))
	}
	w.noPINs(err)
}
