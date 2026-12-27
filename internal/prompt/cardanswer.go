package prompt

import (
	"context"
	"fmt"

	"ritueel.id/ritueel/internal/keystore/software"
)

// This file asks what an answer to a request for card secrets asks: the passphrase of the sealed file that is opened, and the hand-over
// passphrase of the answer.

const (
	cardAnswerSourceQuestion = "The passphrase of the sealed file %s of this root card (it is not shown): "
	handOverQuestion         = "The answer gets a hand-over passphrase of its own, not that of the sealed file.\n" +
		"You give it only to the person who asked you. The answer holds the PUK and the management key of the card.\n" +
		"Type a new passphrase that is used for nothing else (at least %d characters; it is not shown): "
	handOverAgain = "Type the same passphrase again (it is not shown): "
)

// CardAnswerSourcePassphrase is [Source.SealedPassphrase] for the sealed file that an answer is made from. name is the path, fit to print.
func (s *Source) CardAnswerSourcePassphrase(ctx context.Context, name string) ([]byte, error) {
	return s.ask(ctx, func(h Hidden) ([]byte, error) {
		return s.entry(h, software.Import, fmt.Sprintf(cardAnswerSourceQuestion, name))
	})
}

// NewHandOverPassphrase is [Source.NewSealedPassphrase] with the questions of an answer.
func (s *Source) NewHandOverPassphrase(ctx context.Context) ([]byte, error) {
	return s.sealedTwice(ctx, fmt.Sprintf(handOverQuestion, software.MinPassphraseChars), handOverAgain)
}
