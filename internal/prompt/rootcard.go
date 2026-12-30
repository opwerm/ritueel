package prompt

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"ritueel.id/ritueel/internal/keystore/software"
)

// This file asks what the adoption of a root card asks: the passphrase of its sealed file, and the PUK and the management key that the card has.
// A person does this once in years, so each question says which value is meant, that it is not shown, and what happens next.

const (
	newRootCardQuestion = "The sealed file of this root card gets a passphrase of its own: not that of your key file, your backup or another card.\n" +
		"The file will hold the new PUK and management key of the card. If you lose the passphrase, both are lost.\n" +
		"Type the new passphrase (at least %d characters; it is not shown): "
	newRootCardAgain        = "Type the same passphrase again (it is not shown): "
	stoppedRootCardQuestion = "The passphrase of the sealed file %s, which the stopped adoption made (it is not shown).\n" +
		"It opens the new PUK and management key, so no new ones are made. A wrong one spends no try of the card: "
	pukNowQuestion = "The PUK that the root card has now (it is not shown). Press Enter alone if it is still the factory value.\n" +
		"After the last question it is sent once, to set the new PUK. A wrong one spends one of three tries: "
	pukBeforeQuestion = "The PUK that the root card had before the stopped adoption (it is not shown).\n" +
		"Press Enter alone if that was the factory value. The new PUK is tried first, and then this one, once.\n" +
		"Each value that the card refuses spends one of three tries: "
	keyNowQuestion = "The management key that the root card has now, as 48 hex digits (it is not shown).\n" +
		"Press Enter alone if it is still the factory key. It is used to set the new key, which you then check with a touch: "
	keyBeforeQuestion = "The management key that the root card had before the stopped adoption, as 48 hex digits (it is not shown).\n" +
		"Press Enter alone if that was the factory key. It is used only if the card does not have the new key: "
)

// NewRootCardPassphrase is [Source.NewSealedPassphrase] with the questions of the sealed file of a root card.
func (s *Source) NewRootCardPassphrase(ctx context.Context) ([]byte, error) {
	return s.sealedTwice(ctx, fmt.Sprintf(newRootCardQuestion, software.MinPassphraseChars), newRootCardAgain)
}

// StoppedRootCardPassphrase is [Source.SealedPassphrase] for the sealed file of a stopped adoption of a root card.
func (s *Source) StoppedRootCardPassphrase(ctx context.Context, name string) ([]byte, error) {
	return s.ask(ctx, func(h Hidden) ([]byte, error) {
		return s.entry(h, software.Import, fmt.Sprintf(stoppedRootCardQuestion, name))
	})
}

// RootCardPUK asks for the PUK that the card has, or had before the stopped adoption when before is true, once, with the echo off. An empty line
// is an empty slice. The line is not judged here. The caller clears it.
func (s *Source) RootCardPUK(ctx context.Context, before bool) ([]byte, error) {
	if before {
		return s.rootCardLine(ctx, pukBeforeQuestion)
	}
	return s.rootCardLine(ctx, pukNowQuestion)
}

// RootCardManagementKey is [Source.RootCardPUK] for the management key.
func (s *Source) RootCardManagementKey(ctx context.Context, before bool) ([]byte, error) {
	if before {
		return s.rootCardLine(ctx, keyBeforeQuestion)
	}
	return s.rootCardLine(ctx, keyNowQuestion)
}

// CheckRootCardPIN says the words and then asks for the PIN of the root card, once, with the echo off. The line is not
// judged here. The caller clears it. An input that is not a terminal is an [ErrPINNotTerminal].
func (s *Source) CheckRootCardPIN(ctx context.Context, words []string) ([]byte, error) {
	return s.rootCardLine(ctx, strings.Join(words, "\n")+"\nThe PIN of the root card (it is not shown): ")
}

func (s *Source) rootCardLine(ctx context.Context, question string) ([]byte, error) {
	line, err := s.ask(ctx, func(h Hidden) ([]byte, error) { return s.line(h, question) })
	if errors.Is(err, ErrNotTerminal) {
		return nil, ErrPINNotTerminal
	}
	return line, err
}
