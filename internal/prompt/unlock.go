package prompt

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"

	"ritueel.id/ritueel/internal/keystore/software"
)

// This file asks what the unlock of a root card asks: the passphrase of its locked file, the new PIN and the yes.

const (
	unlockPassphraseQuestion = "The passphrase of the locked file (it is not shown): "
	unlockPassphraseAgain    = "That passphrase did not open the file. No try of the card is used.\n"
	unlockPINQuestion        = "The new PIN of %s, 6 to 8 characters. Digits are the safest choice, because every keyboard has them in the same place.\n" +
		"Type the new PIN (it is not shown): "
	unlockPINAgain        = "Type the same PIN again (it is not shown): "
	unlockConfirmQuestion = "ritueel now unlocks %[1]s with the new PIN. The keys stay.\n" +
		"Type the name of the card, %[1]s, to go on (it is not shown): "
)

// UnlockPassphrase says the words and asks for the passphrase of the locked file of a root card, once, with the echo off.
// again is true after one that did not open the file.
func (s *Source) UnlockPassphrase(ctx context.Context, words []string, again bool) ([]byte, error) {
	question := unlockPassphraseQuestion
	if len(words) > 0 {
		question = strings.Join(words, "\n") + "\n" + question
	}
	if again {
		question = unlockPassphraseAgain + question
	}
	return s.ask(ctx, func(h Hidden) ([]byte, error) { return s.entry(h, software.Import, question) })
}

// UnlockNewPIN asks for the new PIN of the root card, twice, with the echo off. why is what was wrong with the entry
// before, or empty. Two entries that differ are an [ErrMismatch]. The PIN is not judged here. The caller clears it.
func (s *Source) UnlockNewPIN(ctx context.Context, card, why string) ([]byte, error) {
	question := fmt.Sprintf(unlockPINQuestion, card)
	if why != "" {
		question = why + "\n" + question
	}
	pin, err := s.ask(ctx, func(h Hidden) ([]byte, error) {
		first, err := s.line(h, question)
		if err != nil {
			return nil, err
		}
		second, err := s.line(h, unlockPINAgain)
		defer clear(second)
		if err != nil {
			clear(first)
			return nil, err
		}
		if subtle.ConstantTimeCompare(first, second) != 1 {
			clear(first)
			return nil, ErrMismatch
		}
		return first, nil
	})
	if errors.Is(err, ErrNotTerminal) {
		return nil, ErrPINNotTerminal
	}
	return pin, err
}

// UnlockConfirm asks for the yes, which is the name of the card, and returns the line as typed. It does not judge it.
func (s *Source) UnlockConfirm(ctx context.Context, card string) ([]byte, error) {
	return s.rootCardLine(ctx, fmt.Sprintf(unlockConfirmQuestion, card))
}
