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

	userQuestion  = "The user PIN of the card's OpenPGP application (a wrong PIN spends a try): "
	adminQuestion = "The Admin PIN of the card's OpenPGP application (a wrong PIN spends a try): "
)

// noPINs fails the test when a secret is held, a buffer is not cleared, or an entry reached a text.
func noPINs(t *testing.T, term *pmTerm, user, admin apdu.Secret, err error, typed ...string) {
	t.Helper()
	if user.Len() != 0 || admin.Len() != 0 {
		t.Error("a PIN is returned with an error")
	}
	if !pmZero(term.handed) {
		t.Error("a typed line is not cleared")
	}
	text := strings.Join(term.written(), "")
	if err != nil {
		text += err.Error()
	}
	for _, pin := range typed {
		if pin != "" && strings.Contains(text, pin) {
			t.Error("an entry reached a text")
		}
	}
}

func TestCardPINsAreAskedOnceEachWithTheEchoOffOnce(t *testing.T) {
	for _, tc := range []struct{ user, admin string }{
		{cardUser, cardAdmin},
		{strings.Repeat("z", 127), strings.Repeat("k", 127)},
	} {
		term := newPM(tc.user, tc.admin, "unread")
		user, admin, err := pmSource(t, term).CardPINs(context.Background())
		if err != nil || value(user) != tc.user || value(admin) != tc.admin {
			t.Fatalf("%v", err)
		}
		want := "H,W" + userQuestion + ",R,W\n,W" + adminQuestion + ",R,W\n,X"
		if got := strings.Join(term.log, ","); got != want {
			t.Errorf("the calls were %q", got)
		}
		if !pmZero(term.handed) {
			t.Error("a typed line is not cleared")
		}
		user.Wipe()
		admin.Wipe()
	}
}

func TestCardPINsOfAnotherLengthOrWithAControlCharacterAreRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		user, admin string
		want        error
		text        string
		reads       int
	}{
		"a short user PIN":        {"zq7xw", cardAdmin, ErrPINLength, "the user PIN has 6 to 127 characters", 1},
		"a long user PIN":         {strings.Repeat("z", 128), cardAdmin, ErrPINLength, "6 to 127", 1},
		"a short Admin PIN":       {cardUser, "vk3jhn9", ErrPINLength, "the Admin PIN has 8 to 127 characters", 2},
		"a long Admin PIN":        {cardUser, strings.Repeat("k", 128), ErrPINLength, "8 to 127", 2},
		"a tab in the user PIN":   {"zq7\txw4", cardAdmin, ErrPINCharacter, "cannot be seen", 1},
		"a tab in the Admin PIN":  {cardUser, "vk3j\thn9p", ErrPINCharacter, "cannot be seen", 2},
		"a NUL in the Admin PIN":  {cardUser, "vk3j\x00hn9p", ErrPINCharacter, "cannot be seen", 2},
		"nothing as the user PIN": {"", cardAdmin, ErrPINLength, "6 to 127", 1},
	} {
		term := newPM(tc.user, tc.admin)
		user, admin, err := pmSource(t, term).CardPINs(context.Background())
		if !errors.Is(err, tc.want) || !strings.Contains(err.Error(), tc.text) || term.reads != tc.reads || term.restores != 1 {
			t.Errorf("%s: %v, %d reads, %d restores", name, err, term.reads, term.restores)
		}
		noPINs(t, term, user, admin, err, tc.user, tc.admin)
	}
}

func TestCardPINsAreClearedOnEveryPathThatFails(t *testing.T) {
	fault := errors.New("a fault")
	for name, tc := range map[string]struct {
		set  func(*pmTerm)
		want error
	}{
		"the second read fails":          {func(p *pmTerm) { p.readErr = map[int]error{1: fault} }, ErrRead},
		"no second entry":                {func(p *pmTerm) { p.readErr = map[int]error{1: ErrNoEntry} }, ErrNoEntry},
		"a signal at the second read":    {func(p *pmTerm) { p.readErr = map[int]error{1: ErrInterrupted} }, ErrInterrupted},
		"a signal after the last read":   {func(p *pmTerm) { p.interrupted = true }, ErrInterrupted},
		"the terminal is not put back":   {func(p *pmTerm) { p.restoreErr = ErrRestore }, ErrRestore},
		"the second question is unshown": {func(p *pmTerm) { p.writeErr = map[int]error{2: fault} }, ErrWrite},
		"the first question is unshown":  {func(p *pmTerm) { p.writeErr = map[int]error{0: fault} }, ErrWrite},
	} {
		term := newPM(cardUser, cardAdmin)
		tc.set(term)
		user, admin, err := pmSource(t, term).CardPINs(context.Background())
		if !errors.Is(err, tc.want) || term.restores != 1 {
			t.Errorf("%s: %v, %d restores", name, err, term.restores)
		}
		noPINs(t, term, user, admin, err, cardUser, cardAdmin)
	}
}

func TestCardPINsAreClearedWhenTheSecondReadPanics(t *testing.T) {
	term := newPM(cardUser, cardAdmin)
	term.duringRead = map[int]func(){1: func() { panic("scripted panic") }}
	src := pmSource(t, term)
	func() {
		defer func() {
			if recover() == nil {
				t.Error("no panic")
			}
		}()
		_, _, _ = src.CardPINs(context.Background())
	}()
	if len(term.handed) != 1 || !pmZero(term.handed) || term.restores != 1 {
		t.Errorf("%d lines handed over, %d restores, or one is not cleared", len(term.handed), term.restores)
	}
}

func TestNoCardPINsWithoutATerminalOrWithAContextThatEnded(t *testing.T) {
	term := newPM(cardUser, cardAdmin)
	term.terminal = false
	user, admin, err := pmSource(t, term).CardPINs(context.Background())
	const words = "prompt: standard input is not a terminal, so no PIN can be typed: a person types it, and no flag, environment variable or file gives it"
	if !errors.Is(err, ErrPINNotTerminal) || err.Error() != words || len(term.log) != 0 {
		t.Errorf("%v, calls %q", err, term.log)
	}
	noPINs(t, term, user, admin, err, cardUser, cardAdmin)

	term = newPM(cardUser, cardAdmin)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	user, admin, err = pmSource(t, term).CardPINs(ctx)
	if !errors.Is(err, context.Canceled) || len(term.log) != 0 {
		t.Errorf("%v, calls %q", err, term.log)
	}
	noPINs(t, term, user, admin, err, cardUser, cardAdmin)
}
