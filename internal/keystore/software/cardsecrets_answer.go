package software

import (
	"errors"

	"ritueel.id/ritueel/internal/wanted"
)

// The answer to a request for a copy of the secrets of a root card is an ordinary sealed file of them, made by [SealCardSecrets] with
// the card file name, the serial and the generation of the request, under a passphrase of its own.

var (
	// ErrAnswerOtherCard marks an answer that opened and holds the secrets of another serial than the request's.
	ErrAnswerOtherCard = errors.New("software: the answer holds the secrets of another card")
	// ErrAnswerOtherRequest marks an answer that opened and holds the secrets of the card of the request, under another card file
	// name or for another generation.
	ErrAnswerOtherRequest = errors.New("software: the answer was not made for this card file and generation")
)

// OpenCardSecretsAnswer opens the answer to a request and holds it to the card file name, the serial and the generation of that
// request. The caller wipes the result. The file does not name the request, and only the card can tell whether the secrets are
// still its own.
//
// A passphrase that the rules refuse is an [ErrPassphrase], and one that does not open the file an [ErrWrongPassphrase]. A file
// that is damaged, of another kind, or holds the factory values or a value of another form is an [ErrSealedFile]. An answer for
// another card is an [ErrAnswerOtherCard], and one for another card file name or generation an [ErrAnswerOtherRequest].
func OpenCardSecretsAnswer(pass, file []byte, card, serial string, generation int) (*CardSecrets, error) {
	key := wanted.SerialKey(serial)
	if wanted.ValidName(card) != nil || key == "" || key == "0" || generation < 1 {
		return nil, refuse(ErrParams, "the card, the serial or the generation of the request is not of its form")
	}
	return OpenPIVCardSecrets(pass, file, func(c *CardSecrets) error {
		switch {
		case wanted.SerialKey(c.Serial) != key:
			return ErrAnswerOtherCard
		case c.Card != card || c.Generation != generation:
			return ErrAnswerOtherRequest
		}
		return nil
	})
}
