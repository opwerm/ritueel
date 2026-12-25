package prompt

import (
	"context"
	"errors"
	"fmt"

	"ritueel.id/ritueel/internal/keystore/software"
)

// This file asks what the birth of two new main keys on two root cards asks. A person does this once in years, so each question names the card or
// the key file, says what the answer is for, and says that it is not shown.

const (
	birthKeyQuestion = "The passphrase of the key file %s, your main key of today (it is not shown).\n" +
		"It is used to certify both new keys: "
	birthSealedQuestion = "The passphrase of the sealed file of the root card %s, serial %s (it is not shown).\n" +
		"The file %s holds the management key of the card, which makes the new key on it: "
	birthSealedAgain = "That passphrase did not open the file. "
	birthPINQuestion = "The PIN of the root card %s, serial %s (it is not shown).\n" +
		"It is checked now, before any key is made, and used for the signatures of this card. A wrong one spends one of three tries: "
	birthYesQuestion = "Type yes to sign with the keys on the root cards %s, serial %s, and %s, serial %s (it is not shown): "
)

// BirthKeyPassphrase asks for the passphrase of the key file of the adopted key, whose label is label, once. p is what the key store asks for.
func (s *Source) BirthKeyPassphrase(ctx context.Context, p software.Purpose, label string) ([]byte, error) {
	return s.ask(ctx, func(h Hidden) ([]byte, error) {
		return s.entry(h, p.Role, fmt.Sprintf(birthKeyQuestion, label))
	})
}

// BirthSealedPassphrase asks for the passphrase of the sealed file of one of the two root cards, once. again is true after one that did not open
// the file.
func (s *Source) BirthSealedPassphrase(ctx context.Context, card, serial, path string, again bool) ([]byte, error) {
	question := fmt.Sprintf(birthSealedQuestion, card, serial, path)
	if again {
		question = birthSealedAgain + question
	}
	return s.ask(ctx, func(h Hidden) ([]byte, error) { return s.entry(h, software.Import, question) })
}

// BirthPIN asks for the PIN of one of the two root cards, once. The line is not judged here. The caller clears it.
func (s *Source) BirthPIN(ctx context.Context, card, serial string) ([]byte, error) {
	line, err := s.ask(ctx, func(h Hidden) ([]byte, error) { return s.line(h, fmt.Sprintf(birthPINQuestion, card, serial)) })
	if errors.Is(err, ErrNotTerminal) {
		return nil, ErrPINNotTerminal
	}
	return line, err
}

// BirthYes asks for the word yes after both fingerprints were shown, and returns the line as typed. The first card and serial are those of the
// first key, the second those of the second.
func (s *Source) BirthYes(ctx context.Context, card, serial, otherCard, otherSerial string) ([]byte, error) {
	return s.ask(ctx, func(h Hidden) ([]byte, error) {
		return s.line(h, fmt.Sprintf(birthYesQuestion, card, serial, otherCard, otherSerial))
	})
}
