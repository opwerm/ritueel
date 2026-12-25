package prompt

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/smartcard/apdu"
)

var (
	// ErrPINNotTerminal marks an input that is not a terminal. Nothing was read and nothing was written. A
	// PIN has no other way in.
	ErrPINNotTerminal = errors.New("prompt: standard input is not a terminal, so no PIN can be typed: a person types it, and no flag, environment variable or file gives it")
	// ErrPINLength marks a PIN that is shorter or longer than a card takes. The text names the limits and not
	// the length that was typed. No card got it, so no try is spent.
	ErrPINLength = errors.New("prompt: the PIN has a length that no card takes")
	// ErrPINCharacter marks a PIN with a control character, such as a tab or the bytes of an arrow key. A person
	// does not see that they typed it. The text does not say which it was or where. No card got the PIN, so no try
	// is spent.
	ErrPINCharacter = errors.New("prompt: the PIN has a character that cannot be seen, such as a tab or an arrow key")
)

// PINKind says which PIN of the OpenPGP application of a card is asked for.
type PINKind int

// The PINs. The zero value is none of them.
const (
	// UserPIN is the PIN for the use of a key.
	UserPIN PINKind = iota + 1
	// AdminPIN is the PIN for a change of the card.
	AdminPIN
)

// maxPIN is the most bytes of a PIN: the PW status bytes state a length in seven bits (OpenPGP smart card
// application 3.4.1, section 4.4.1, C4). A card may take fewer, and package openpgpapp asks it.
const maxPIN = 127

// rule is the name of the PIN and its least length (section 7.2.2).
func (k PINKind) rule() (name string, least int) {
	switch k {
	case UserPIN:
		return "user PIN", 6
	case AdminPIN:
		return "Admin PIN", 8
	}
	return "", 0
}

// PIN asks for a PIN of the card, once, with the echo off, and returns it as a secret that the caller wipes.
//
// It checks the length in bytes, and refuses the control characters of ASCII. It does not check that the PIN is
// another one than the factory's: the code that sends it to the card refuses that. An input that is not a terminal
// is an [ErrPINNotTerminal]. The other errors, the restore of the terminal and the rules for asking again are those
// of [Source.Passphrase]; after an [ErrPINLength] or an [ErrPINCharacter] the caller may ask again. Whether a PIN
// that a card refused is asked for again is the caller's to decide, and each such PIN has cost a try.
func (s *Source) PIN(ctx context.Context, kind PINKind) (apdu.Secret, error) {
	name, least := kind.rule()
	if least == 0 {
		return apdu.Secret{}, fmt.Errorf("%w: no such PIN", software.ErrParams)
	}
	typed, err := s.ask(ctx, func(h Hidden) ([]byte, error) {
		return s.pinEntry(h, kind, "The "+name+" of the card's OpenPGP application: ")
	})
	if errors.Is(err, ErrNotTerminal) {
		return apdu.Secret{}, ErrPINNotTerminal
	}
	if err != nil {
		return apdu.Secret{}, err
	}
	defer clear(typed)
	return apdu.NewSecret(typed), nil
}

// CardPINs asks for the two PINs of the OpenPGP application of a day-to-day card: the user PIN, then the Admin PIN,
// each typed once, with the echo off from the first question to the end of the second entry. The caller wipes both
// secrets. After an error both are empty, and whatever was typed is cleared.
//
// Each entry is judged as [Source.PIN] judges it, before the next question. The errors are those of [Source.PIN].
// Nothing is asked again here: after an [ErrPINLength] or an [ErrPINCharacter] the caller may call again, and both
// PINs are then typed again.
func (s *Source) CardPINs(ctx context.Context) (user, admin apdu.Secret, err error) {
	var userLine, adminLine []byte
	// The secrets are made only when both entries ended well, so that these two lines are all that there is to clear.
	defer func() {
		clear(userLine)
		clear(adminLine)
	}()
	_, err = s.ask(ctx, func(h Hidden) ([]byte, error) {
		var err error
		if userLine, err = s.pinEntry(h, UserPIN, cardQuestion(UserPIN)); err != nil {
			return nil, err
		}
		adminLine, err = s.pinEntry(h, AdminPIN, cardQuestion(AdminPIN))
		return nil, err
	})
	if errors.Is(err, ErrNotTerminal) {
		return apdu.Secret{}, apdu.Secret{}, ErrPINNotTerminal
	}
	if err != nil {
		return apdu.Secret{}, apdu.Secret{}, err
	}
	return apdu.NewSecret(userLine), apdu.NewSecret(adminLine), nil
}

// CardUserPIN asks for the user PIN of the card alone, with the question of [Source.CardPINs]. The caller wipes the
// secret. The errors are those of [Source.PIN].
func (s *Source) CardUserPIN(ctx context.Context) (apdu.Secret, error) {
	typed, err := s.ask(ctx, func(h Hidden) ([]byte, error) {
		return s.pinEntry(h, UserPIN, cardQuestion(UserPIN))
	})
	if errors.Is(err, ErrNotTerminal) {
		return apdu.Secret{}, ErrPINNotTerminal
	}
	if err != nil {
		return apdu.Secret{}, err
	}
	defer clear(typed)
	return apdu.NewSecret(typed), nil
}

// currentAdminQuestion is the question of [Source.CurrentAdminPIN].
const currentAdminQuestion = "The current Admin PIN of the card's OpenPGP application (it is not shown; a wrong answer spends a try).\n" +
	"Press Enter alone if the card still has the factory PIN: "

// CurrentAdminPIN asks for the Admin PIN that the card has now, once, with the echo off. An empty line is the answer
// that the card has the factory PIN: empty is then true and the secret holds nothing. Any other line is judged as
// [Source.PIN] judges an Admin PIN. The caller wipes the secret. The errors are those of [Source.PIN].
//
// A caller that finishes a stopped set-up does not ask this: the card may have the new PIN by now. It calls
// [Source.AdminPINBeforeSetUp].
func (s *Source) CurrentAdminPIN(ctx context.Context) (pin apdu.Secret, empty bool, err error) {
	return s.adminPINOrEmpty(ctx, currentAdminQuestion)
}

// beforeSetUpQuestion is the question of [Source.AdminPINBeforeSetUp].
const beforeSetUpQuestion = "The Admin PIN that the card had before the stopped set-up (it is not shown; a wrong answer spends a try).\n" +
	"Press Enter alone if that was the factory PIN: "

// AdminPINBeforeSetUp asks for the Admin PIN that the card had before the set-up that stopped, for the caller that
// finishes it. It is otherwise [Source.CurrentAdminPIN].
func (s *Source) AdminPINBeforeSetUp(ctx context.Context) (pin apdu.Secret, empty bool, err error) {
	return s.adminPINOrEmpty(ctx, beforeSetUpQuestion)
}

// adminPINOrEmpty asks one question for an Admin PIN to which an empty line is an answer.
func (s *Source) adminPINOrEmpty(ctx context.Context, question string) (pin apdu.Secret, empty bool, err error) {
	typed, err := s.ask(ctx, func(h Hidden) ([]byte, error) {
		line, err := s.line(h, question)
		if err != nil || len(line) == 0 {
			return line, err
		}
		return judgePIN(AdminPIN, line)
	})
	if errors.Is(err, ErrNotTerminal) {
		return apdu.Secret{}, false, ErrPINNotTerminal
	}
	if err != nil {
		return apdu.Secret{}, false, err
	}
	defer clear(typed)
	if len(typed) == 0 {
		return apdu.Secret{}, true, nil
	}
	return apdu.NewSecret(typed), false, nil
}

// cardQuestion is the question of [Source.CardPINs] for one PIN. It names no card by its number.
func cardQuestion(kind PINKind) string {
	name, _ := kind.rule()
	return "The " + name + " of the card's OpenPGP application (a wrong PIN spends a try): "
}

// pinEntry asks for one line and judges it as a PIN of the kind. A line that fails is cleared here.
func (s *Source) pinEntry(h Hidden, kind PINKind, question string) ([]byte, error) {
	line, err := s.line(h, question)
	if err != nil {
		return nil, err
	}
	return judgePIN(kind, line)
}

// judgePIN returns a line that is a PIN of the kind. A line that fails is cleared here.
func judgePIN(kind PINKind, line []byte) ([]byte, error) {
	name, least := kind.rule()
	if len(line) < least || len(line) > maxPIN {
		clear(line)
		return nil, fmt.Errorf("%w: the %s has %d to %d characters", ErrPINLength, name, least, maxPIN)
	}
	if slices.ContainsFunc(line, func(b byte) bool { return b < 0x20 || b == 0x7F }) {
		clear(line)
		return nil, ErrPINCharacter
	}
	return line, nil
}
