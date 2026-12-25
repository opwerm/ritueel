package daycard

import (
	"crypto/subtle"
	"errors"
	"fmt"

	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// FinishTries is the least number of tries of the Admin PIN that [Setup.Finish] asks for. It may send two PINs
// that the card refuses, and one try is then left.
const FinishTries = 3

// opChangeAdminPIN is the name that package openpgpapp gives the command that changes the Admin PIN, in its errors.
const opChangeAdminPIN = "change-admin-pin"

var (
	// ErrOldPINWrong marks an old Admin PIN that the card refused. It was not changed, and one try is spent. The
	// error is a [*WrongPINError].
	ErrOldPINWrong = errors.New("daycard: the card refused the old Admin PIN, and it was not changed")
	// ErrNeitherPIN marks a card that refused both the new Admin PIN of a stopped set-up and the old one. Two tries
	// are spent. The error is a [*WrongPINError].
	ErrNeitherPIN = errors.New("daycard: the card refused both Admin PINs, and nothing was changed")
	// ErrChangeUnknown marks a change of the Admin PIN that was sent and not confirmed. The card may have the old
	// PIN or the new one.
	ErrChangeUnknown = errors.New("daycard: the change of the Admin PIN was sent, and the card may have either PIN")
	// ErrNewPINUnchecked marks a change that the card accepted, after which the check of the new PIN failed.
	ErrNewPINUnchecked = errors.New("daycard: the Admin PIN was changed, and the check of the new one failed")
	// ErrSamePIN marks an old and a new Admin PIN that are equal. The new one was not sent as a change.
	ErrSamePIN = errors.New("daycard: the old and the new Admin PIN are the same")
)

// WrongPINError is a refusal of the card that spent a try. errors.Is finds [ErrOldPINWrong] or [ErrNeitherPIN], and
// [openpgpapp.ErrWrongPIN].
type WrongPINError struct {
	// Left is the number of tries of the Admin PIN that are left, or -1 when the card could not be asked.
	Left   int
	reason error
	cause  error
}

// Error says which PINs were refused and how many tries are left.
func (e *WrongPINError) Error() string {
	if e.Left < 0 {
		return e.reason.Error()
	}
	return fmt.Sprintf("%v; tries of the Admin PIN left: %d", e.reason, e.Left)
}

// Unwrap gives the reason and the error of the card.
func (e *WrongPINError) Unwrap() []error { return []error{e.reason, e.cause} }

// CurrentPIN is the Admin PIN that a card has now, as the caller knows it. Make it with [KnownPIN] or
// [EmptyAnswer]. The zero value holds no PIN and is refused.
type CurrentPIN struct {
	secret  apdu.Secret
	factory bool
}

// KnownPIN is a PIN that a person typed or that a sealed file holds. The factory PIN given this way is refused.
func KnownPIN(pin apdu.Secret) CurrentPIN { return CurrentPIN{secret: pin} }

// EmptyAnswer is the answer of a person who was asked for the current Admin PIN and typed nothing: the card has the
// factory PIN. It is the only way to have this package send that PIN.
func EmptyAnswer() CurrentPIN { return CurrentPIN{factory: true} }

// take returns the PIN to send. The caller wipes it.
func (p CurrentPIN) take() (apdu.Secret, error) {
	switch {
	case p.factory:
		return apdu.NewSecret([]byte(factoryAdminPIN)), nil
	case holds(p.secret, factoryAdminPIN):
		return p.secret, fmt.Errorf("%w: typed as the current Admin PIN", ErrFactoryPIN)
	}
	return p.secret, nil
}

// Found says which of the two Admin PINs a card had when [Setup.Finish] found out.
type Found int

// The answers.
const (
	// FoundNeither: it is not known, or the card has neither.
	FoundNeither Found = iota
	// FoundCandidate: the card had the new PIN, and nothing was changed.
	FoundCandidate
	// FoundOld: the card had the old PIN, and a change to the new one was sent. The error of [Setup.Finish] says
	// whether the change was confirmed and checked.
	FoundOld
)

// SetupState is what a card says about itself before its Admin PIN is set.
type SetupState struct {
	Serial   openpgpapp.Serial
	Firmware openpgpapp.Firmware
	Tries    openpgpapp.PINTries
}

// Setup is the work of setting the Admin PIN of one card. Make it with [NewSetup]. One call of [Setup.Change] or of
// [Setup.Finish] ends it, whatever that call returns, so that no PIN is sent again. It is not for several goroutines.
type Setup struct {
	s      Session
	phase  phase
	closed bool
}

// NewSetup returns the work with the card of a session. It owns the session from here on: [Setup.Done] closes it.
// It sends nothing.
func NewSetup(s Session) *Setup { return &Setup{s: s} }

// Check reads the card: the serial number is the expected one ([openpgpapp.ErrWrongSerial]) and the firmware is at
// least 5.7.4 ([ErrFirmwareOld]). It returns the tries that are left and does not judge them: [Setup.Change] and
// [Setup.Finish] do. It sends reads only, and no PIN.
func (c *Setup) Check(want openpgpapp.Serial) (SetupState, error) {
	if c.phase == ended {
		return SetupState{}, ErrEnded
	}
	c.phase = fresh
	st, err := identify(c.s, want)
	if err != nil {
		return st, err
	}
	c.phase = checked
	return st, nil
}

// Change sets a new Admin PIN from the old one, and then verifies the new one once. floor is the least number of
// tries that the card must have left, 2 or 3; with fewer the error is [ErrTriesLow] and nothing is sent.
//
// The old PIN is refused by the card: [ErrOldPINWrong]. The change was sent and not confirmed: [ErrChangeUnknown].
// The card took the change and the check failed: [ErrNewPINUnchecked].
//
// Both secrets belong to the work from the call on, and are wiped when Change ends.
func (c *Setup) Change(old CurrentPIN, replacement apdu.Secret, floor int) (err error) {
	defer func() {
		old.secret.Wipe()
		replacement.Wipe()
		c.phase = ended
	}()
	if floor != MinTries && floor != FinishTries {
		return fmt.Errorf("%w: the floor of tries is %d or %d", openpgpapp.ErrBadArgument, MinTries, FinishTries)
	}
	if err := c.ready(replacement); err != nil {
		return err
	}
	current, err := old.take()
	defer current.Wipe()
	if err != nil {
		return err
	}
	if samePIN(current, replacement) {
		return ErrSamePIN
	}
	before, err := c.tries(floor)
	if err != nil {
		return err
	}
	return c.changeAndVerify(current, replacement, before, ErrOldPINWrong)
}

// Finish ends a set-up that stopped, whose new PIN the candidate is. The card needs [FinishTries] tries left
// ([ErrTriesLow], nothing sent). The candidate is verified once. When the card takes it, the answer is
// [FoundCandidate] and old is not called. When the card refuses it, old is called once for the PIN that the card had
// before; that PIN is verified once and changed to the candidate, and the candidate is then verified once more, as
// [Setup.Change] does. The card took the old PIN just before, so that check cannot use the last try.
//
// Errors: [ErrNeitherPIN], [ErrChangeUnknown], [ErrNewPINUnchecked], or the error of old as it is. The candidate, and the PIN that old
// gives, belong to the work and are wiped when Finish ends.
func (c *Setup) Finish(candidate apdu.Secret, old func() (CurrentPIN, error)) (found Found, err error) {
	defer func() {
		candidate.Wipe()
		c.phase = ended
	}()
	if old == nil {
		return FoundNeither, fmt.Errorf("%w: no way to the old Admin PIN", openpgpapp.ErrBadArgument)
	}
	if err := c.ready(candidate); err != nil {
		return FoundNeither, err
	}
	before, err := c.tries(FinishTries)
	if err != nil {
		return FoundNeither, err
	}
	err = c.s.VerifyPIN(openpgpapp.PINAdmin, candidate, openpgpapp.PINOptions{})
	if err == nil {
		return FoundCandidate, nil
	}
	if !errors.Is(err, openpgpapp.ErrWrongPIN) {
		return FoundNeither, err
	}
	given, err := old()
	defer given.secret.Wipe()
	if err != nil {
		return FoundNeither, err
	}
	current, err := given.take()
	defer current.Wipe()
	if err != nil {
		return FoundNeither, err
	}
	if samePIN(current, candidate) {
		return FoundNeither, ErrSamePIN
	}
	err = c.changeAndVerify(current, candidate, before-1, ErrNeitherPIN)
	if err != nil && !errors.Is(err, ErrChangeUnknown) && !errors.Is(err, ErrNewPINUnchecked) {
		return FoundNeither, err
	}
	return FoundOld, err
}

// ready refuses a call out of order and a new PIN that is a factory one.
func (c *Setup) ready(replacement apdu.Secret) error {
	switch c.phase {
	case ended:
		return ErrEnded
	case checked:
	default:
		return ErrOrder
	}
	if holds(replacement, factoryAdminPIN) || holds(replacement, factoryUserPIN) {
		return fmt.Errorf("%w: given as the new Admin PIN", ErrFactoryPIN)
	}
	return nil
}

// tries reads the tries of the Admin PIN, without a PIN, and holds them to the floor.
func (c *Setup) tries(floor int) (int, error) {
	t, err := c.s.PINTries()
	if err != nil {
		return 0, err
	}
	if t.Admin < floor {
		return t.Admin, fmt.Errorf("%w: %d of the Admin PIN, and %d are needed", ErrTriesLow, t.Admin, floor)
	}
	return t.Admin, nil
}

// changeAndVerify changes the old PIN to the new one and then verifies the new one once. before and wrong are those
// of change. A check that fails is [ErrNewPINUnchecked].
func (c *Setup) changeAndVerify(old, replacement apdu.Secret, before int, wrong error) error {
	if err := c.change(old, replacement, before, wrong); err != nil {
		return err
	}
	if err := c.s.VerifyPIN(openpgpapp.PINAdmin, replacement, openpgpapp.PINOptions{}); err != nil {
		return fmt.Errorf("%w: %w", ErrNewPINUnchecked, err)
	}
	return nil
}

// change sends the change once and sorts its error. before is the number of tries before it, and wrong is the reason
// that a refusal of the old PIN gets.
func (c *Setup) change(old, replacement apdu.Secret, before int, wrong error) error {
	err := c.s.ChangeAdminPIN(old, replacement, openpgpapp.PINOptions{})
	var lost *openpgpapp.LostError
	var refused *openpgpapp.StatusError
	switch {
	case err == nil:
		return nil
	// Whatever went wrong with the command that changes: the card is not known to have kept the old PIN.
	case errors.As(err, &lost) && lost.Op == opChangeAdminPIN, errors.As(err, &refused) && refused.Op == opChangeAdminPIN:
		return fmt.Errorf("%w: %w", ErrChangeUnknown, err)
	case errors.Is(err, openpgpapp.ErrWrongPIN):
		left := -1
		if t, readErr := c.s.PINTries(); readErr == nil && t.Admin < before {
			left = t.Admin
		}
		return &WrongPINError{Left: left, reason: wrong, cause: err}
	}
	return err
}

// Done closes the session, which takes the power from the card and so ends its verifications. It is safe to call
// twice and at any time.
func (c *Setup) Done() error {
	c.phase = ended
	if c.closed {
		return nil
	}
	c.closed = true
	return c.s.Close()
}

// samePIN reports whether two secrets hold the same bytes.
func samePIN(a, b apdu.Secret) (same bool) {
	if a == b {
		return a.Len() != 0 // copies of one secret: a Use inside a Use would wait for itself
	}
	a.Use(func(x []byte) {
		b.Use(func(y []byte) { same = subtle.ConstantTimeCompare(x, y) == 1 })
	})
	return same
}
