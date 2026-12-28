package prompt

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"

	"ritueel.id/ritueel/internal/keystore/software"
)

// This file asks what the set-up of a card asks beside the Admin PIN: the passphrase of the sealed file, and which Admin PIN the card has.

// The first question of [Source.NewSealedPassphrase]: under the adopted key, and under the published key, which has no key file.
const (
	newSealedQuestion = "A new passphrase for the sealed file of the card (at least %d characters).\n" +
		"Choose one of its own: one that opens nothing else, not your key file's. Write it down apart from the bundle: "
	newSealedQuestionPublished = "A new passphrase for the sealed file of the card (at least %d characters).\n" +
		"Choose one of its own: one that opens nothing else. Write it down apart from the bundle: "
)

// NewSealedPassphrase asks for the passphrase of a new sealed file, twice, with the echo off. underPublished is true for a card of the published key.
// The rules, the errors and the clearing are those of [Source.Passphrase] for a new passphrase: two entries that differ are an [ErrMismatch].
func (s *Source) NewSealedPassphrase(ctx context.Context, underPublished bool) ([]byte, error) {
	question := newSealedQuestion
	if underPublished {
		question = newSealedQuestionPublished
	}
	return s.sealedTwice(ctx, fmt.Sprintf(question, software.MinPassphraseChars), "Again: ")
}

// sealedTwice asks the two questions for the passphrase of a new sealed file, after the notice.
func (s *Source) sealedTwice(ctx context.Context, question, again string) ([]byte, error) {
	return s.ask(ctx, func(h Hidden) ([]byte, error) {
		if err := s.t.Write(notice + "\n"); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrWrite, err)
		}
		first, err := s.entry(h, software.Choose, question)
		if err != nil {
			return nil, err
		}
		second, err := s.entry(h, software.Choose, again)
		if err != nil {
			clear(first)
			return nil, err
		}
		defer clear(second)
		if subtle.ConstantTimeCompare(first, second) != 1 {
			clear(first)
			return nil, ErrMismatch
		}
		return first, nil
	})
}

// SealedPassphrase asks for the passphrase of a sealed file that exists, once, with the echo off. name is the path of the file, fit to print. The
// entry is not held to the rules of a new passphrase: a wrong one does not open the file, and the caller asks again.
func (s *Source) SealedPassphrase(ctx context.Context, name string) ([]byte, error) {
	return s.ask(ctx, func(h Hidden) ([]byte, error) {
		return s.entry(h, software.Import, "Passphrase of the sealed file "+name+": ")
	})
}

// PINChoice is the answer to [Source.WhichAdminPIN].
type PINChoice int

// The choices. The zero value is none of them.
const (
	// ChoiceFactory: the card was reset, so it has the factory PIN.
	ChoiceFactory PINChoice = iota + 1
	// ChoiceSealed: the PIN is the one in the sealed file.
	ChoiceSealed
	// ChoiceOther: another PIN, which the person types.
	ChoiceOther
)

// choiceTries is how often the question of [Source.WhichAdminPIN] is asked.
const choiceTries = 3

const (
	whichNowQuestion    = "Which Admin PIN does the card's OpenPGP application have?"
	whichBeforeQuestion = "Which was the Admin PIN that the card had before the stopped set-up?"
	choiceList          = "\n  1: the factory PIN (the card was reset)\n  2: the one in the sealed file of its last set-up\n  3: another one, which you type\n" +
		"The one that you name is sent to the card once; a wrong one spends a try.\n"
	choiceAsk = "Type 1, 2 or 3 (it is not shown): "
)

// WhichAdminPIN asks which Admin PIN the card has, or had before the stopped set-up when before is true. A line that is not 1, 2 or 3 is asked for
// again, three times in all, and then the call is an [ErrNoEntry].
func (s *Source) WhichAdminPIN(ctx context.Context, before bool) (PINChoice, error) {
	question := whichNowQuestion
	if before {
		question = whichBeforeQuestion
	}
	var choice PINChoice
	_, err := s.ask(ctx, func(h Hidden) ([]byte, error) {
		if err := s.t.Write(question + choiceList); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrWrite, err)
		}
		for range choiceTries {
			line, err := s.line(h, choiceAsk)
			if err != nil {
				return nil, err
			}
			if len(line) == 1 && line[0] >= '1' && line[0] <= '3' {
				choice = PINChoice(line[0] - '0')
				clear(line)
				return nil, nil
			}
			clear(line)
		}
		return nil, fmt.Errorf("%w: the answer is not 1, 2 or 3", ErrNoEntry)
	})
	if errors.Is(err, ErrNotTerminal) {
		return 0, ErrPINNotTerminal
	}
	if err != nil {
		return 0, err
	}
	return choice, nil
}
