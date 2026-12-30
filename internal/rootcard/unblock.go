package rootcard

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"atoom.id/key/yubikey"
)

// This file is the way back from a PIN with no try left (record 0003, rule 21). The PUK that the adoption drew and sealed
// gives the card a new PIN. The keys, their certificates, the PUK and the management key stay as they are.

var (
	// ErrPINNotBlocked marks a card whose PIN has a try left, or that does not say how many. Nothing was sent.
	ErrPINNotBlocked = errors.New("rootcard: the PIN of the card is not blocked, or the card does not say, and nothing was sent")
	// ErrPUKBlocked marks a card whose PUK has no try left. Nothing was sent.
	ErrPUKBlocked = errors.New("rootcard: the PUK of the card is blocked, and nothing was sent")
)

// UnblockPIN gives a card whose PIN has no try left a new PIN with the PUK, once, and then has the card check the new PIN,
// once. It is for [JobUnblockPIN] only. It needs three tries of the PUK ([ErrTriesLow]); a PUK with none is
// [ErrPUKBlocked]. A PIN with a try left is [ErrPINNotBlocked]. A PIN that does not fit ([PINFits]) and a PUK of a form
// that no adoption seals ([ErrPUKForm]) are refused before the card is asked.
//
// An open card sends one PUK ([ErrSentBefore]), whatever came of it, and nothing is repeated. TriesLeft of an error is
// that of the PIN for ErrPINNotBlocked and [ErrPINUnchecked], and else that of the PUK.
//
// The Outcome [Unknown] is an unblock that was sent and not confirmed: the PIN is blocked as before, or the card has the
// new one. [Changed] with ErrPINUnchecked is an unblock that the card accepted, after which the check of the new PIN did
// not end well. After either, the card says which it is: a new run finds the PIN blocked, or finds its tries.
//
// The caller holds the card to its keys before the call, and wipes the PUK and the PIN.
func (c *Card) UnblockPIN(ctx context.Context, puk, pin []byte) (Outcome, error) {
	const op = "unblock the PIN"
	if c.o.Job != JobUnblockPIN {
		return Unchanged, refused(op, ErrJob)
	}
	if err := PINFits(pin); err != nil {
		return Unchanged, refused(op, err)
	}
	if len(puk) < minPINLen || len(puk) > maxPINLen || bytes.Equal(puk, factoryPUK) {
		return Unchanged, refused(op, ErrPUKForm)
	}
	if len(c.sent) > 0 {
		return Unchanged, refused(op, ErrSentBefore)
	}
	d, err := c.describe(ctx)
	if err != nil {
		return Unchanged, refused(op, err)
	}
	low := func(reason error, left int) (Outcome, error) {
		e := refused(op, reason)
		e.TriesLeft = left
		return Unchanged, e
	}
	switch {
	case d.PIN.TriesLeft != 0:
		return low(ErrPINNotBlocked, d.PIN.TriesLeft)
	case d.PUK.TriesLeft == 0:
		return low(ErrPUKBlocked, 0)
	case d.PUK.TriesLeft < minTries:
		return low(ErrTriesLow, d.PUK.TriesLeft)
	}
	err = c.setup.UnblockPin(ctx, puk, pin, false)
	c.noteSent(kindPUK, puk, err)
	if err != nil {
		e := fromCard(op, err)
		if errors.Is(err, yubikey.ErrCardValue) {
			e.err = fmt.Errorf("%w: %w", ErrPINRule, e.err)
		}
		return e.Outcome, e
	}
	if e := c.checkPIN(ctx, op, pin); e != nil {
		// The refusal is of the check. The unblock before it was accepted.
		e.Outcome, e.err = Changed, fmt.Errorf("%w: %w", ErrPINUnchecked, e.err)
		return Changed, e
	}
	return Changed, nil
}
