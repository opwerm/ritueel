package prompt

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestTheCurrentAdminPINIsTypedOrAnEmptyAnswer(t *testing.T) {
	for _, tc := range []struct {
		typed string
		empty bool
	}{{"", true}, {cardAdmin, false}, {strings.Repeat("k", 127), false}, {"12345678", false}} {
		term := newPM(tc.typed, "unread")
		pin, empty, err := pmSource(t, term).CurrentAdminPIN(context.Background())
		if err != nil || empty != tc.empty || value(pin) != tc.typed || term.reads != 1 || term.restores != 1 {
			t.Errorf("%d characters: %v, empty %v, %d reads", len(tc.typed), err, empty, term.reads)
		}
		if want := "H,W" + currentAdminQuestion + ",R,W\n,X"; strings.Join(term.log, ",") != want {
			t.Errorf("the calls were %q", term.log)
		}
		if !pmZero(term.handed) {
			t.Error("a typed line is not cleared")
		}
		pin.Wipe()
	}
}

// The caller that finishes a set-up asks for another PIN than the current one, by the same rules.
func TestTheAdminPINBeforeASetUp(t *testing.T) {
	for _, tc := range []struct {
		typed string
		empty bool
		want  error
	}{{"", true, nil}, {cardAdmin, false, nil}, {"vk3jhn9", false, ErrPINLength}, {"vk3j\thn9p", false, ErrPINCharacter}} {
		term := newPM(tc.typed)
		pin, empty, err := pmSource(t, term).AdminPINBeforeSetUp(context.Background())
		typed := tc.typed
		if tc.want != nil {
			typed = ""
		}
		if !errors.Is(err, tc.want) || empty != tc.empty || value(pin) != typed || term.restores != 1 || !pmZero(term.handed) {
			t.Errorf("%d characters: %v, empty %v", len(tc.typed), err, empty)
		}
		if want := "H,W" + beforeSetUpQuestion + ",R,W\n,X"; strings.Join(term.log, ",") != want {
			t.Errorf("the calls were %q", term.log)
		}
		pin.Wipe()
	}
}

func TestOnePINThatNoCardTakesIsRefused(t *testing.T) {
	ask := map[string]func(*Source) (int, bool, error){
		"the current Admin PIN": func(s *Source) (int, bool, error) {
			pin, empty, err := s.CurrentAdminPIN(context.Background())
			return pin.Len(), empty, err
		},
		"the user PIN": func(s *Source) (int, bool, error) {
			pin, err := s.CardUserPIN(context.Background())
			return pin.Len(), false, err
		},
	}
	for name, tc := range map[string]struct {
		of, typed string
		want      error
	}{
		"a short Admin PIN": {"the current Admin PIN", "vk3jhn9", ErrPINLength},
		"a long Admin PIN":  {"the current Admin PIN", strings.Repeat("k", 128), ErrPINLength},
		"a space only":      {"the current Admin PIN", " ", ErrPINLength},
		"a tab only":        {"the current Admin PIN", "\t", ErrPINLength},
		"an arrow key":      {"the current Admin PIN", "vk3j\x1b[Ahn9p", ErrPINCharacter},
		"no user PIN":       {"the user PIN", "", ErrPINLength},
		"a short user PIN":  {"the user PIN", "zq7xw", ErrPINLength},
		"a tab in the user": {"the user PIN", "zq7\txw4", ErrPINCharacter},
	} {
		term := newPM(tc.typed)
		n, empty, err := ask[tc.of](pmSource(t, term))
		if !errors.Is(err, tc.want) || n != 0 || empty || term.restores != 1 || !pmZero(term.handed) {
			t.Errorf("%s: %v, %d bytes, empty %v", name, err, n, empty)
		}
		if tc.typed != "" && len(tc.typed) > 1 && strings.Contains(strings.Join(term.written(), "")+err.Error(), tc.typed) {
			t.Errorf("%s: the entry reached a text", name)
		}
	}
}

func TestTheUserPINAloneAsksAsCardPINsDoes(t *testing.T) {
	term := newPM(cardUser, "unread")
	pin, err := pmSource(t, term).CardUserPIN(context.Background())
	if err != nil || value(pin) != cardUser || term.reads != 1 {
		t.Fatal(err)
	}
	if want := "H,W" + userQuestion + ",R,W\n,X"; strings.Join(term.log, ",") != want {
		t.Errorf("the calls were %q", term.log)
	}
	if !pmZero(term.handed) {
		t.Error("a typed line is not cleared")
	}
}

func TestNoSinglePINWithoutATerminalOrAfterASignal(t *testing.T) {
	term := newPM("")
	term.terminal = false
	if _, empty, err := pmSource(t, term).CurrentAdminPIN(context.Background()); !errors.Is(err, ErrPINNotTerminal) || empty {
		t.Errorf("%v, empty %v", err, empty)
	}
	if _, err := pmSource(t, term).CardUserPIN(context.Background()); !errors.Is(err, ErrPINNotTerminal) {
		t.Error(err)
	}
	// An empty line that a signal ended is no answer.
	term = newPM("")
	term.interrupted = true
	if _, empty, err := pmSource(t, term).CurrentAdminPIN(context.Background()); !errors.Is(err, ErrInterrupted) || empty {
		t.Errorf("%v, empty %v", err, empty)
	}
	term = newPM("")
	term.readErr = map[int]error{0: ErrNoEntry}
	if _, empty, err := pmSource(t, term).CurrentAdminPIN(context.Background()); !errors.Is(err, ErrNoEntry) || empty {
		t.Errorf("%v, empty %v", err, empty)
	}
}
