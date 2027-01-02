package rootcard

import (
	"errors"
	"fmt"

	"atoom.id/key/yubikey"
)

// The refusals of this package. A refusal of the driver stays in the chain: errors.Is also finds the errors of
// package yubikey, such as yubikey.ErrCardWrongSecret and yubikey.ErrCardGone.
var (
	// ErrOptions marks options of [Open] that are not whole.
	ErrOptions = errors.New("rootcard: the options are not whole")
	// ErrNoCard marks a search that found no card with the serial number. A card that another program holds is not
	// this error.
	ErrNoCard = errors.New("rootcard: no card with the serial number was found")
	// ErrWrongCard marks a card with another serial number than the one that was asked for.
	ErrWrongCard = errors.New("rootcard: the card is not the one that was asked for")
	// ErrFirmware marks a card whose firmware is below 5.7.4, or cannot be read (record 0003, rule 13).
	ErrFirmware = errors.New("rootcard: the firmware of the card is below 5.7.4")
	// ErrAbsent marks a slot that does not hold the key or the certificate that the call needs.
	ErrAbsent = errors.New("rootcard: the slot does not hold what the call needs")
	// ErrNotReported marks a card that does not say whether its PIN, PUK or management key is the factory one.
	ErrNotReported = errors.New("rootcard: the card does not say whether a secret is the factory value")
	// ErrFactory marks a factory value that the job does not accept: the PIN for every job but [JobSetPIN] and the jobs
	// of the acts by hand, and the PUK or the management key for a birth, a signature and an unblock (record 0003, rule
	// 14).
	ErrFactory = errors.New("rootcard: a secret of the card is the factory value")
	// ErrJob marks a call that the job of the card does not allow. Nothing was sent.
	ErrJob = errors.New("rootcard: the job does not allow this call")
	// ErrTriesLow marks fewer than three tries of the PIN or the PUK, or a number that the card does not give.
	ErrTriesLow = errors.New("rootcard: the card has fewer than three tries left, and nothing was sent")
	// ErrSentBefore marks a value that this run has sent already. It is not sent again.
	ErrSentBefore = errors.New("rootcard: this value was sent before in this run, and is not sent again")
	// ErrPUKForm marks two PUK values that no change can use. Nothing was sent.
	ErrPUKForm = errors.New("rootcard: the new PUK is not 6 to 8 printable characters, is the factory value or is the current one, or the current one has a wrong length")
	// ErrFactoryPIN marks a factory PIN that was typed, to unlock a card or as a new PIN. It is not sent.
	ErrFactoryPIN = errors.New("rootcard: the factory PIN is not sent")
	// ErrNeither marks a card that takes neither of two values.
	ErrNeither = errors.New("rootcard: the card takes neither value")
	// ErrNoTouch marks a refusal of the management key after ten seconds or more: no touch was given in time, or the
	// key is wrong.
	ErrNoTouch = errors.New("rootcard: no touch was given in time, or the management key is wrong")
	// ErrWrongKey marks a management key that the card refused.
	ErrWrongKey = errors.New("rootcard: the card refused the management key")
	// ErrNotAccepted marks a key that the card holds and whose attestation ritueel does not accept. The key is
	// half-born.
	ErrNotAccepted = errors.New("rootcard: the key was made, and its attestation is not accepted")
	// ErrBundleKey marks a delete of a key that the caller named as one that the bundle holds. Nothing was sent.
	ErrBundleKey = errors.New("rootcard: the bundle holds this key, and it is not deleted")
	// ErrOccupied marks a certificate in the slot that is not the placeholder of ritueel.
	ErrOccupied = errors.New("rootcard: the slot holds a certificate that is not the placeholder")
	// ErrLocked marks a signature before the PIN was accepted.
	ErrLocked = errors.New("rootcard: the card is not unlocked")
	// ErrOtherKey marks a slot whose key is not the attested key of the caller.
	ErrOtherKey = errors.New("rootcard: the key of the slot is not the attested key")
	// ErrDigest marks a digest that is not a SHA-384 digest. The card was not asked.
	ErrDigest = errors.New("rootcard: the key signs a SHA-384 digest only")
	// ErrTouchOrPIN is the answer of record 0003, rule 20: the card refused after ten seconds or more.
	ErrTouchOrPIN = errors.New("rootcard: no touch was given in time, or the card no longer holds the PIN as verified")
	// ErrSignRefused marks a signature that the card refused in less than ten seconds.
	ErrSignRefused = errors.New("rootcard: the card refused to sign")
	// ErrSignature marks a signature that the attested key does not verify.
	ErrSignature = errors.New("rootcard: the signature does not verify with the attested key")
	// ErrEnded marks a signer after a failed signature, and a card after [Card.Close].
	ErrEnded = errors.New("rootcard: the work with the card has ended")
)

// Outcome says what a call did to what the card holds: a secret, a key or a certificate. A counter of tries is not
// counted here: see [Error].
type Outcome int

// The outcomes. The zero value is the careful one.
const (
	// Unknown: nobody knows whether the card changed.
	Unknown Outcome = iota
	// Unchanged: the card holds what it held before the call.
	Unchanged
	// Changed: the card holds something else than before the call.
	Changed
)

// String says the outcome in words.
func (o Outcome) String() string {
	switch o {
	case Unchanged:
		return "this step changed nothing on the card"
	case Changed:
		return "the card is changed"
	}
	return "it is unknown whether the card changed"
}

// Error is the refusal of a call. It holds no secret.
type Error struct {
	// Op is the call.
	Op string
	// Outcome says what the call did to the card.
	Outcome Outcome
	// TryMayBeSpent is true when a try of the PIN or the PUK may be spent.
	TryMayBeSpent bool
	// TriesLeft is the number of tries left of the PIN or the PUK of the call, or -1 when it is not known.
	TriesLeft int
	err       error
}

// Error says the call, the reason, the outcome and the tries.
func (e *Error) Error() string {
	s := fmt.Sprintf("rootcard: %s: %v; %v", e.Op, e.err, e.Outcome)
	if e.TryMayBeSpent {
		s += "; a try may be spent"
	}
	if e.TriesLeft >= 0 {
		s += fmt.Sprintf("; tries left: %d", e.TriesLeft)
	}
	return s
}

// Unwrap gives the reason.
func (e *Error) Unwrap() error { return e.err }

// WrongSecret reports whether the card itself refused the PIN or the PUK that was sent to it. A try that only may
// have been used, as with a card that was pulled, is not this.
func WrongSecret(err error) bool { return errors.Is(err, yubikey.ErrCardWrongSecret) }

// refused is a refusal of this package before anything that changes the card was sent.
func refused(op string, reason error) *Error {
	return &Error{Op: op, Outcome: Unchanged, TriesLeft: -1, err: reason}
}

// named puts the reason of this package before an error of the driver that has one. Other errors stay as they are.
func named(err error) error {
	for _, m := range []struct{ driver, own error }{
		{yubikey.ErrNoCard, ErrNoCard},
		{yubikey.ErrFirmwareFloor, ErrFirmware},
		{yubikey.ErrCardAbsent, ErrAbsent},
	} {
		if errors.Is(err, m.driver) {
			return fmt.Errorf("%w: %w", m.own, err)
		}
	}
	return err
}

// fromCard turns an error of the driver into an [*Error]. An error that is not the driver's refusal of a card call
// leaves the outcome unknown.
func fromCard(op string, err error) *Error {
	e := &Error{Op: op, Outcome: Unknown, TriesLeft: -1, err: named(err)}
	var ce *yubikey.CardError
	if !errors.As(err, &ce) {
		return e
	}
	e.TryMayBeSpent = ce.MayHaveSpentTry()
	if n, ok := ce.TriesLeft(); ok {
		e.TriesLeft = n
	}
	switch {
	case !ce.MayHaveChanged():
		e.Outcome = Unchanged
	case ce.Change() == yubikey.CardAnswered:
		e.Outcome = Changed
	}
	switch {
	// The driver names the host's rule "caller".
	case ce.Reason() == "caller":
		e.err = fmt.Errorf("%w: %w", ErrJob, err)
	// A refused management key, in every call that sends one. The driver names it "management_key", or has one
	// answer for a wrong key and a missing touch.
	case ce.Reason() == "management_key" || errors.Is(err, yubikey.ErrCardNoTouch):
		e.err = fmt.Errorf("%w: %w", keyRefusal(ce.Waited()), err)
	}
	return e
}
