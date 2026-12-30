package rootcard

import (
	"context"
	"errors"

	"atoom.id/key/yubikey"
)

// This file is the way back from a mistyped PIN. A job that sends a PIN needs three tries, so after one wrong PIN the
// card is refused. The person can type the PIN here once more: a right one gives the card all its tries again.

// CheckTries is the least number of tries of the PIN at a check. A card with one try is never sent a PIN.
const CheckTries = 2

// ErrCheckTries marks a card with fewer than [CheckTries] tries of its PIN, or one that does not say the number.
var ErrCheckTries = errors.New("rootcard: the card has fewer than two tries of its PIN left, or does not say how many, and nothing was sent")

// CheckPIN sends the PIN that the person typed to the card, once, and does nothing else. It is for [JobCheckPIN] only.
// It needs [CheckTries] tries ([ErrCheckTries]), holds the card to its serial number ([ErrWrongCard]) and does not
// send the factory PIN ([ErrFactoryPIN]). A PIN of a length that no card has is refused before the card is asked
// ([ErrPINLength]). An open card sends one PIN ([ErrSentBefore]), whatever came of it: the next one is typed for a run
// of its own.
//
// The PIN is the caller's: the caller wipes it. The card forgets that it was right before the call returns.
func (c *Card) CheckPIN(ctx context.Context, pin []byte) error {
	const op = "check the PIN"
	switch {
	case c.o.Job != JobCheckPIN:
		return refused(op, ErrJob)
	case len(pin) < minPINLen || len(pin) > maxPINLen:
		return refused(op, ErrPINLength)
	case string(pin) == factoryPIN:
		return refused(op, ErrFactoryPIN)
	case len(c.sent) > 0:
		return refused(op, ErrSentBefore)
	}
	defer func() { _ = c.svc.Unlocker().Lock(context.WithoutCancel(ctx)) }()
	if e := c.givePIN(ctx, op, pin, yubikey.PINHoldOperation, CheckTries, ErrCheckTries); e != nil {
		return e
	}
	return nil
}
