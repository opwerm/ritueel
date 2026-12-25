package ceremony

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

// The rules of the sealed file of a run that no run from outside reaches: the check of the history or the planning stops such a run first.

const soPath = "sealed/cards/day-00000000.age"

// soRun is a run with a plan that makes a key on the card day, on a bundle whose records say sealed of that card.
func soRun(t *testing.T, sealed personalstate.CardSealed, file []byte) *run {
	t.Helper()
	dir := t.TempDir()
	if file != nil {
		full := filepath.Join(dir, filepath.FromSlash(soPath))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, file, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w, err := fsx.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close() })
	return &run{
		ctx:  context.Background(),
		in:   RunIn{Writer: w},
		plan: &PlanOut{Bindings: &Bindings{CardSerial: "1", Subkeys: []PlanSubkey{{Card: "day"}}}},
		changeFacts: &personalstate.Facts{Cards: map[personalstate.CardID]personalstate.CardSealed{
			{Name: "day", Serial: wanted.SerialKey("1")}: sealed,
		}},
	}
}

// soRefused holds a refusal of findCardSealed with the one reason and the words.
func soRefused(t *testing.T, err error, reason, words string) {
	t.Helper()
	var refusal *RefusedError
	if !errors.As(err, &refusal) || len(refusal.Reasons) != 1 || refusal.Reasons[0] != reason {
		t.Fatalf("got %v", err)
	}
	if !strings.Contains(refusal.Msg, words) || strings.Count(refusal.Msg, "nothing was written") != 1 {
		t.Errorf("words: %s", refusal.Msg)
	}
}

// A plan with births for a card whose records name no sealed file is refused: there is no Admin PIN to read.
func TestARunWithNoRecordOfASealedFileIsRefused(t *testing.T) {
	t.Parallel()
	soRefused(t, soRun(t, personalstate.CardSealed{}, nil).findCardSealed(&changePrep{}), ReasonSealedMissing, "no record of the bundle")
}

// The file is read before the confirmation: one that is gone or does not hold the bytes of its record stops the run there.
func TestASealedFileThatIsGoneOrChangedStopsARunBeforeTheConfirmation(t *testing.T) {
	t.Parallel()
	record := personalstate.CardSealed{Current: &personalstate.SealedCard{Path: soPath, SHA256: files.Digest([]byte("the file")), Generation: 1}}
	soRefused(t, soRun(t, record, nil).findCardSealed(&changePrep{}), ReasonSealedMissing, "is not in the bundle")
	soRefused(t, soRun(t, record, []byte("another file")).findCardSealed(&changePrep{}), ReasonSealedWrong, "does not hold the bytes")
}

// A stopped set-up that left a file may have put its PIN on the card, so the run does not send the PIN of the completed one.
func TestARunForACardWithAStoppedSetUpIsRefused(t *testing.T) {
	t.Parallel()
	old := &personalstate.SealedCard{Path: soPath, SHA256: files.Digest([]byte("the file")), Generation: 1}
	err := soRun(t, personalstate.CardSealed{Current: old, Candidates: []*personalstate.SealedCard{old}}, []byte("the file")).findCardSealed(&changePrep{})
	var fault *wanted.Error
	if !errors.As(err, &fault) || fault.Path != "want/cards/day.yaml" || !strings.Contains(fault.Msg, "may hold either PIN: raise admin_pin_generation") {
		t.Fatalf("got %v", err)
	}
}

func soSealed(t *testing.T, pass string) []byte {
	t.Helper()
	data, err := software.SealCardSecrets([]byte(pass), &software.CardSecrets{Card: "day", Serial: "1", Generation: 1, Ceremony: "20261120T100000Z-apply",
		Secrets: []software.CardSecret{software.NewCardSecret(software.ApplicationOpenPGP, software.SecretAdminPIN, []byte("vk3jhn9pvk3jhn9pvk3jhn9p"))}})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// A run that is cancelled while the passphrase that it has is tried stops there, whether that one opens the file or not.
func TestARunCancelledWhileTheKnownPassphraseIsTriedStops(t *testing.T) {
	t.Parallel()
	const pass = "the passphrase of the sealed file of the test"
	data := soSealed(t, pass)
	for name, known := range map[string]string{"opens it": pass, "does not open it": "x"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r := &run{ctx: ctx}
			pin, err := r.openSealedPIN(soPath, data, func(*software.CardSecrets) error { return nil }, sealedPassphraseSource{
				known: func(try func([]byte)) { cancel(); try([]byte(known)) },
				ask: func(context.Context, string, bool) ([]byte, error) {
					t.Error("the person was asked")
					return nil, errors.New("no answer")
				},
			})
			if !errors.Is(err, context.Canceled) {
				t.Errorf("got %v", err)
			}
			pin.Use(func(b []byte) {
				if len(b) != 0 {
					t.Error("a PIN came back")
				}
			})
		})
	}
}

// The typed passphrase is cleared also when the opening of the file panics.
func TestTheTypedPassphraseIsClearedWhenTheOpeningPanics(t *testing.T) {
	t.Parallel()
	const pass = "the passphrase of the sealed file of the test"
	data := soSealed(t, pass)
	typed := []byte(pass)
	r := &run{ctx: context.Background()}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("no panic")
			}
		}()
		_, _ = r.openSealedPIN(soPath, data, func(*software.CardSecrets) error { panic("check") }, sealedPassphraseSource{
			ask: func(context.Context, string, bool) ([]byte, error) { return typed, nil },
		})
	}()
	if string(typed) != string(make([]byte, len(pass))) {
		t.Error("the passphrase was not cleared")
	}
}
