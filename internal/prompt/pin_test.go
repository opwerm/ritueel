package prompt

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/smartcard/apdu"
)

func askPIN(t *testing.T, term *scripted, kind PINKind) (apdu.Secret, error) {
	t.Helper()
	src, err := NewSource(term)
	if err != nil {
		t.Fatal(err)
	}
	return src.PIN(context.Background(), kind)
}

// value reads a secret, for a comparison in a test.
func value(s apdu.Secret) (text string) {
	s.Use(func(b []byte) { text = string(b) })
	return text
}

func TestAPINIsAskedOnceAndIsASecret(t *testing.T) {
	for _, tc := range []struct {
		kind PINKind
		pin  string
		want string
	}{
		{UserPIN, "zq7xw4", "The user PIN of the card's OpenPGP application: \n"},
		{AdminPIN, "zq7xw4kd", "The Admin PIN of the card's OpenPGP application: \n"},
		{UserPIN, strings.Repeat("z", 127), "The user PIN of the card's OpenPGP application: \n"},
		{UserPIN, "zq 7~é", "The user PIN of the card's OpenPGP application: \n"},
	} {
		term := &scripted{terminal: true, entries: []string{tc.pin, tc.pin}}
		got, err := askPIN(t, term, tc.kind)
		if err != nil || value(got) != tc.pin {
			t.Fatalf("kind %d: %v", tc.kind, err)
		}
		if term.reads != 1 || term.hides != 1 || term.restores != 1 || term.wrote.String() != tc.want {
			t.Errorf("kind %d: %d reads, %d hides, %d restores, wrote %q", tc.kind, term.reads, term.hides, term.restores, term.wrote.String())
		}
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
			if strings.Contains(fmt.Sprintf(verb, got), tc.pin) {
				t.Errorf("%s shows the PIN", verb)
			}
		}
		if got.Wipe(); got.Len() != 0 {
			t.Error("the PIN outlives its wipe")
		}
	}
}

func TestAPINOfAnotherLengthIsRefusedWithoutItsLength(t *testing.T) {
	for _, tc := range []struct {
		kind PINKind
		pin  string
		want string
	}{
		{UserPIN, "", "6 to 127"},
		{UserPIN, "zq7xw", "6 to 127"},
		{UserPIN, strings.Repeat("z", 128), "6 to 127"},
		{AdminPIN, "zq7xw4k", "8 to 127"},
	} {
		term := &scripted{terminal: true, entries: []string{tc.pin}}
		got, err := askPIN(t, term, tc.kind)
		if !errors.Is(err, ErrPINLength) || got.Len() != 0 || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%d bytes: %v", len(tc.pin), err)
		}
		if tc.pin != "" && strings.Contains(err.Error()+term.wrote.String(), tc.pin) {
			t.Errorf("%d bytes: the PIN is in a text", len(tc.pin))
		}
		if term.restores != 1 {
			t.Errorf("%d restores", term.restores)
		}
	}
}

func TestAPINWithAControlCharacterIsRefusedWithoutSayingWhich(t *testing.T) {
	texts := map[string]bool{}
	for b := range 0x80 {
		if b >= 0x20 && b != 0x7F || b == '\n' || b == '\r' || b == 0 { // the reader of a line refuses the last three itself
			continue
		}
		for _, pin := range []string{"zq7xw4" + string(rune(b)), string(rune(b)) + "zq7xw4", "zq7" + string(rune(b)) + "xw4"} {
			term := &scripted{terminal: true, entries: []string{pin}}
			got, err := askPIN(t, term, UserPIN)
			if !errors.Is(err, ErrPINCharacter) || got.Len() != 0 || term.restores != 1 {
				t.Fatalf("%#x: %v", b, err)
			}
			texts[err.Error()+term.wrote.String()] = true
		}
	}
	if len(texts) != 1 {
		t.Errorf("%d texts, so they say which character it was or where", len(texts))
	}
}

func TestNoPINFromAnythingButATerminal(t *testing.T) {
	term := &scripted{entries: []string{"zq7xw4kd"}}
	got, err := askPIN(t, term, AdminPIN)
	if !errors.Is(err, ErrPINNotTerminal) || got.Len() != 0 || term.reads != 0 || term.wrote.Len() != 0 {
		t.Errorf("%v, %d reads, wrote %q", err, term.reads, term.wrote.String())
	}
	// The text for a passphrase names a flag, and a PIN has none.
	if strings.Contains(err.Error(), "--") || errors.Is(err, ErrNotTerminal) {
		t.Errorf("the text names a flag: %v", err)
	}
	// The terminal can be gone between the question and the switch of the echo.
	if _, err := askPIN(t, &scripted{terminal: true, hideErr: ErrNotTerminal}, UserPIN); !errors.Is(err, ErrPINNotTerminal) {
		t.Error(err)
	}
}

func TestAPINIsThrownAwayWhenTheEntryDoesNotEndWell(t *testing.T) {
	const pin = "zq7xw4kd"
	for name, tc := range map[string]struct {
		term *scripted
		want error
		dead bool
	}{
		"a signal after the read":   {&scripted{terminal: true, entries: []string{pin}, interrupted: true}, ErrInterrupted, true},
		"a signal at the read":      {&scripted{terminal: true, errs: []error{ErrInterrupted}}, ErrInterrupted, true},
		"the terminal is not back":  {&scripted{terminal: true, entries: []string{pin}, restoreErr: ErrRestore}, ErrRestore, true},
		"no entry":                  {&scripted{terminal: true, errs: []error{ErrNoEntry}}, ErrNoEntry, false},
		"the read fails":            {&scripted{terminal: true, errs: []error{errors.New("a fault")}}, ErrRead, false},
		"the question is not shown": {&scripted{terminal: true, writeErr: errors.New("a fault")}, ErrWrite, false},
	} {
		src, err := NewSource(tc.term)
		if err != nil {
			t.Fatal(err)
		}
		got, err := src.PIN(context.Background(), UserPIN)
		if !errors.Is(err, tc.want) || got.Len() != 0 || strings.Contains(err.Error(), pin) {
			t.Errorf("%s: %v", name, err)
		}
		// A source that is dead for a PIN is dead for a passphrase too.
		if hides := tc.term.hides; tc.dead {
			if _, err := src.Passphrase(context.Background(), software.Purpose{}); !errors.Is(err, tc.want) || tc.term.hides != hides {
				t.Errorf("%s: the source goes on: %v", name, err)
			}
		}
	}
}

func TestAPINThatNobodyAsksFor(t *testing.T) {
	term := &scripted{terminal: true, entries: []string{"zq7xw4kd"}}
	for _, kind := range []PINKind{0, 3, -1} {
		if _, err := askPIN(t, term, kind); !errors.Is(err, software.ErrParams) || term.hides != 0 {
			t.Errorf("kind %d: %v", kind, err)
		}
	}
	var none *Source
	if _, err := none.PIN(context.Background(), UserPIN); !errors.Is(err, software.ErrParams) {
		t.Error(err)
	}
}
