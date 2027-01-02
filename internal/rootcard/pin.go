package rootcard

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"atoom.id/key/yubikey"
)

var (
	// ErrPINLength marks a PIN or a PUK that the PIV application of a card does not take. Its text names the limits and
	// not the length that was typed. Nothing was sent, so no try is spent.
	ErrPINLength = errors.New("rootcard: a PIN or a PUK of a card has 6 to 8 characters: the card accepts no other length, and no try is spent")
	// ErrPINCharacter marks a value with a character that a PIN or a PUK cannot have: a new PIN has only the plain
	// letters, digits and signs of a keyboard. Nothing was sent, so no try is spent.
	ErrPINCharacter = errors.New("rootcard: a PIN of a card has only digits, signs, spaces and letters without accents, and no try is spent")
	// ErrNotCalledNew marks a set-up of the PIN without the word of the person that this card is new. Nothing was
	// sent.
	ErrNotCalledNew = errors.New("rootcard: nobody said that this card is new, and the factory PIN is sent to no other card")
	// ErrNotNew marks a card that says that its PIN is not the factory one. Nothing was sent.
	ErrNotNew = errors.New("rootcard: the card has a PIN of its own already, and nothing was sent")
	// ErrPINUnchecked marks a change of the PIN that the card accepted, after which the check of the new PIN failed.
	ErrPINUnchecked = errors.New("rootcard: the card accepted the new PIN, and the check of it failed")
	// ErrPINRule marks a new PIN that the card refused under a rule of its own, such as one against simple PINs.
	ErrPINRule = errors.New("rootcard: the card refused the new PIN under a rule of its own")
)

// The lengths of a PIN that the card takes in its PIV application. The driver holds a new PIN to the same.
const (
	minPINLen = 6
	maxPINLen = 8
)

// CalledNew is the word of the person at the computer that one card is new. Without it the factory PIN is not sent,
// and it is good for the card with that serial number only. The zero value is the word of nobody.
type CalledNew struct{ serial uint32 }

// PersonCalledNew is that word for the card with the serial number. A caller makes it from the answer of a person,
// never from what the card says or from a guess.
func PersonCalledNew(serial uint32) CalledNew { return CalledNew{serial: serial} }

// PINFits judges a new PIN of a root card without a card, so that a question can be asked again before a try is at
// stake: [ErrPINLength], [ErrPINCharacter], or [ErrFactoryPIN] for the PIN that every card is made with.
func PINFits(pin []byte) error {
	switch {
	// The characters come first: a letter with an accent is more than one byte, and its length would be told wrong.
	case slices.ContainsFunc(pin, func(b byte) bool { return b < 0x20 || b > 0x7E }):
		return ErrPINCharacter
	case len(pin) < minPINLen || len(pin) > maxPINLen:
		return ErrPINLength
	case string(pin) == factoryPIN:
		return fmt.Errorf("%w: chosen as the new PIN", ErrFactoryPIN)
	}
	return nil
}

// SetPIN sets the PIN of a new card from the factory one, once, and then has the card check the new one, once. It is
// for [JobSetPIN] only and needs three tries left ([ErrTriesLow]). A PIN that does not fit ([PINFits]) is refused
// before the card is asked.
//
// The card itself says whether it has the factory PIN. One that has another PIN is [ErrNotNew], and is sent nothing.
//
// The Outcome [Unknown] is a change that was sent and not confirmed: the card has the factory PIN or the new one.
// [Changed] with [ErrPINUnchecked] is a change that the card accepted. After either, close the card, open it again and
// call [Card.ResumePIN] with the same PIN.
func (c *Card) SetPIN(ctx context.Context, said CalledNew, pin []byte) (Outcome, error) {
	const op = "set the PIN"
	d, err := c.beforePIN(ctx, op, said, pin)
	if err != nil {
		return Unchanged, err
	}
	if d.PIN.Factory != yubikey.CardYes {
		return Unchanged, refused(op, ErrNotNew)
	}
	return c.changeFactoryPIN(ctx, op, pin)
}

// ResumePIN finishes a set-up of the PIN that stopped, with the PIN that the person types again. Its rules are those of
// [Card.SetPIN].
//
// No try is spent to find out what the stop left, because the card says it. A card that has the factory PIN gets the
// change ([FoundCurrent]). A card that has another one gets the typed PIN, once: it takes it ([FoundNew], nothing is
// changed) or refuses it ([FoundNeither], [ErrNeither]). The factory PIN is not sent after that refusal: the card
// said that it is not its PIN, so it could only spend a second try.
func (c *Card) ResumePIN(ctx context.Context, said CalledNew, pin []byte) (Found, Outcome, error) {
	const op = "finish the set-up of the PIN"
	d, err := c.beforePIN(ctx, op, said, pin)
	if err != nil {
		return FoundUnknown, Unchanged, err
	}
	if d.PIN.Factory == yubikey.CardYes {
		out, err := c.changeFactoryPIN(ctx, op, pin)
		if err != nil {
			return FoundUnknown, out, err
		}
		return FoundCurrent, out, nil
	}
	if e := c.checkPIN(ctx, op, pin); e != nil {
		found := FoundUnknown
		if WrongSecret(e) {
			found, e.err = FoundNeither, fmt.Errorf("%w: %w", ErrNeither, e.err)
		}
		return found, Unchanged, e
	}
	return FoundNew, Unchanged, nil
}

// beforePIN is everything that is judged before a PIN is sent. It returns what the card says of itself.
func (c *Card) beforePIN(ctx context.Context, op string, said CalledNew, pin []byte) (yubikey.CardDescription, error) {
	var none yubikey.CardDescription
	if c.o.Job != JobSetPIN {
		return none, refused(op, ErrJob)
	}
	if said.serial != c.o.Serial {
		return none, refused(op, ErrNotCalledNew)
	}
	if err := PINFits(pin); err != nil {
		return none, refused(op, err)
	}
	d, err := c.describe(ctx)
	switch {
	case err != nil:
		return none, refused(op, err)
	case d.PIN.Factory != yubikey.CardYes && d.PIN.Factory != yubikey.CardNo:
		return none, refused(op, fmt.Errorf("%w: the PIN", ErrNotReported))
	case d.PIN.TriesLeft < minTries:
		e := refused(op, ErrTriesLow)
		e.TriesLeft = d.PIN.TriesLeft
		return none, e
	}
	return d, nil
}

// changeFactoryPIN sends the change from the factory PIN, once in a run, and then the check of the new one. The card
// has just said that it has the factory PIN.
func (c *Card) changeFactoryPIN(ctx context.Context, op string, pin []byte) (Outcome, error) {
	current := []byte(factoryPIN)
	if c.wasSent(kindPIN, current) {
		return Unchanged, refused(op, ErrSentBefore)
	}
	err := c.setup.ChangePin(ctx, current, pin, false)
	c.noteSent(kindPIN, current, err)
	if err != nil {
		e := fromCard(op, err)
		if errors.Is(err, yubikey.ErrCardValue) {
			e.err = fmt.Errorf("%w: %w", ErrPINRule, e.err)
		}
		return e.Outcome, e
	}
	if e := c.checkPIN(ctx, op, pin); e != nil {
		// The refusal is of the check. The change before it was accepted.
		e.Outcome, e.err = Changed, fmt.Errorf("%w: %w", ErrPINUnchecked, e.err)
		return Changed, e
	}
	return Changed, nil
}

// checkPIN has the card check a PIN once. The driver holds the PIN after that, and is told to wipe it.
func (c *Card) checkPIN(ctx context.Context, op string, pin []byte) *Error {
	defer func() { _ = c.svc.Unlocker().Lock(context.WithoutCancel(ctx)) }()
	return c.givePIN(ctx, op, pin, yubikey.PINHoldOperation, minTries, ErrTriesLow)
}
