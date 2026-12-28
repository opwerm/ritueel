package prompt

import (
	"context"
	"errors"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/smartcard/apdu"
)

const (
	cardUser  = "zq7xw4"
	cardAdmin = "vk3jhn9p"

	userQuestion = "The user PIN of the day-to-day card day-a, serial 7, in its OpenPGP application (it is not shown).\nA wrong PIN spends a try: "
)

// noPIN fails the test when a secret is held, a buffer is not cleared, or the entry reached a text.
func noPIN(t *testing.T, term *pmTerm, pin apdu.Secret, err error, typed string) {
	t.Helper()
	if pin.Len() != 0 {
		t.Error("a PIN is returned with an error")
	}
	if !pmZero(term.handed) {
		t.Error("a typed line is not cleared")
	}
	text := strings.Join(term.written(), "")
	if err != nil {
		text += err.Error()
	}
	if typed != "" && strings.Contains(text, typed) {
		t.Error("an entry reached a text")
	}
}

// In a run that also uses a root card, the question says that the PIN is not that card's.
func TestTheCardUserPINSaysThatItIsNotTheRootCards(t *testing.T) {
	term := newPM(cardUser)
	pin, err := pmSource(t, term).CardUserPIN(context.Background(), "day-a", "7", true)
	if err != nil {
		t.Fatal(err)
	}
	pin.Wipe()
	said := strings.Join(term.written(), "")
	if !strings.Contains(said, "day-to-day card day-a, serial 7,") || !strings.Contains(said, "This is not the PIN of the root card.\n") {
		t.Errorf("the question is %q", said)
	}
}

func TestTheCardUserPINIsAskedOnceWithTheEchoOff(t *testing.T) {
	for _, typed := range []string{cardUser, strings.Repeat("z", 127)} {
		term := newPM(typed, "unread")
		pin, err := pmSource(t, term).CardUserPIN(context.Background(), "day-a", "7", false)
		if err != nil || value(pin) != typed || term.reads != 1 {
			t.Fatalf("%v", err)
		}
		if want := "H,W" + userQuestion + ",R,W\n,X"; strings.Join(term.log, ",") != want {
			t.Errorf("the calls were %q", term.log)
		}
		if !pmZero(term.handed) {
			t.Error("a typed line is not cleared")
		}
		pin.Wipe()
	}
}

func TestACardUserPINOfAnotherLengthOrWithAControlCharacterIsRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		typed string
		want  error
		text  string
	}{
		"a short PIN": {"zq7xw", ErrPINLength, "the user PIN has 6 to 127 characters"},
		"a long PIN":  {strings.Repeat("z", 128), ErrPINLength, "6 to 127"},
		"a tab":       {"zq7\txw4", ErrPINCharacter, "cannot be seen"},
		"a NUL":       {"zq7\x00xw4", ErrPINCharacter, "cannot be seen"},
		"nothing":     {"", ErrPINLength, "6 to 127"},
	} {
		term := newPM(tc.typed)
		pin, err := pmSource(t, term).CardUserPIN(context.Background(), "day-a", "7", false)
		if !errors.Is(err, tc.want) || !strings.Contains(err.Error(), tc.text) || term.reads != 1 || term.restores != 1 {
			t.Errorf("%s: %v, %d reads, %d restores", name, err, term.reads, term.restores)
		}
		noPIN(t, term, pin, err, tc.typed)
	}
}

func TestACardUserPINIsClearedOnEveryPathThatFails(t *testing.T) {
	fault := errors.New("a fault")
	for name, tc := range map[string]struct {
		set  func(*pmTerm)
		want error
	}{
		"the read fails":               {func(p *pmTerm) { p.readErr = map[int]error{0: fault} }, ErrRead},
		"no entry":                     {func(p *pmTerm) { p.readErr = map[int]error{0: ErrNoEntry} }, ErrNoEntry},
		"a signal at the read":         {func(p *pmTerm) { p.readErr = map[int]error{0: ErrInterrupted} }, ErrInterrupted},
		"a signal after the read":      {func(p *pmTerm) { p.interrupted = true }, ErrInterrupted},
		"the terminal is not put back": {func(p *pmTerm) { p.restoreErr = ErrRestore }, ErrRestore},
		"the question is unshown":      {func(p *pmTerm) { p.writeErr = map[int]error{0: fault} }, ErrWrite},
	} {
		term := newPM(cardUser)
		tc.set(term)
		pin, err := pmSource(t, term).CardUserPIN(context.Background(), "day-a", "7", false)
		if !errors.Is(err, tc.want) || term.restores != 1 {
			t.Errorf("%s: %v, %d restores", name, err, term.restores)
		}
		noPIN(t, term, pin, err, cardUser)
	}
}

func TestNoCardUserPINWithoutATerminalOrWithAContextThatEnded(t *testing.T) {
	term := newPM(cardUser)
	term.terminal = false
	pin, err := pmSource(t, term).CardUserPIN(context.Background(), "day-a", "7", false)
	const words = "prompt: standard input is not a terminal, so no PIN can be typed: a person types it, and no flag, environment variable or file gives it"
	if !errors.Is(err, ErrPINNotTerminal) || err.Error() != words || len(term.log) != 0 {
		t.Errorf("%v, calls %q", err, term.log)
	}
	noPIN(t, term, pin, err, cardUser)

	term = newPM(cardUser)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	pin, err = pmSource(t, term).CardUserPIN(ctx, "day-a", "7", false)
	if !errors.Is(err, context.Canceled) || len(term.log) != 0 {
		t.Errorf("%v, calls %q", err, term.log)
	}
	noPIN(t, term, pin, err, cardUser)
}
