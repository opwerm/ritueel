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

// The names that package openpgpapp gives, in its errors, to the command that changes the Admin PIN and to the
// command that fetches the rest of an answer.
const (
	opChangeAdminPIN = "change-admin-pin"
	opGetResponse    = "get-response"
)

// The lengths that an Admin PIN may have (OpenPGP smart card application 3.4.1, section 7.2.2). A card may take
// fewer, and package openpgpapp asks it.
const (
	minAdminPINLen = 8
	maxAdminPINLen = 127
)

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
	ErrNewPINUnchecked = errors.New("daycard: the card accepted the change of the Admin PIN, and the check of the new PIN failed")
	// ErrCandidateRefused marks an error of [Setup.Finish] that came after the card refused the candidate: a try of
	// the Admin PIN was spent on it, unless a change that followed gave the tries back.
	ErrCandidateRefused = errors.New("daycard: the card refused the new Admin PIN before this")
	// ErrCandidateUnanswered marks an error of [Setup.Finish] whose verification of the candidate was not answered: a
	// try may be spent.
	ErrCandidateUnanswered = errors.New("daycard: the verification of the new Admin PIN was not answered")
	// ErrSamePIN marks an old and a new Admin PIN that are equal. The new one was not sent as a change.
	ErrSamePIN = errors.New("daycard: the old and the new Admin PIN are the same")
)

// WrongPINError is a refusal of the card that spent a try. errors.Is finds [ErrOldPINWrong], [ErrNeitherPIN] or
// [ErrAdminPINRefused] for the Admin PIN, [ErrNotNew] or [ErrNeitherUserPIN] for the GPG PIN, and
// [openpgpapp.ErrWrongPIN].
type WrongPINError struct {
	// Left is the number of tries that are left of the PIN that was refused, or -1 when the card could not be asked.
	Left   int
	pin    string // the name of the PIN; empty is the Admin PIN
	reason error
	cause  error
}

// Error says which PINs were refused and how many tries are left.
func (e *WrongPINError) Error() string {
	if e.Left < 0 {
		return e.reason.Error()
	}
	name := e.pin
	if name == "" {
		name = "Admin PIN"
	}
	return fmt.Sprintf("%v; tries of the %s left: %d", e.reason, name, e.Left)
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
// factory PIN. It is the only way to have this package send the factory Admin PIN.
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

// Found says which of two PINs a card had when [Setup.Finish] or [PINSetup.Finish] found out: the new one, or the one of
// before, which for the GPG PIN is the factory one.
type Found int

// The answers.
const (
	// FoundNeither: it is not known, or the card has neither.
	FoundNeither Found = iota
	// FoundCandidate: the card had the new PIN, and nothing was changed.
	FoundCandidate
	// FoundOld: the card had the old PIN, and a change to the new one was sent. The error of the call says whether the
	// change was confirmed and checked.
	FoundOld
)

// SetupState is what a card says about itself before one of its PINs is set.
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
func (c *Setup) Change(old CurrentPIN, replacement apdu.Secret, floor int) error {
	defer func() {
		old.secret.Wipe()
		replacement.Wipe()
		c.phase = ended
	}()
	if floor != MinTries && floor != FinishTries {
		return fmt.Errorf("%w: the floor of tries is %d or %d", openpgpapp.ErrBadArgument, MinTries, FinishTries)
	}
	current, err := c.judge(old, replacement)
	defer current.Wipe()
	if err != nil {
		return err
	}
	before, err := c.tries(floor)
	if err != nil {
		return err
	}
	return c.changeAndVerify(current, replacement, before, ErrOldPINWrong)
}

// CheckOld verifies the current Admin PIN once, so that a wrong one is found before the caller writes anything that
// a stop would leave half done. floor is that of [Setup.Change]. It sends no change.
//
// When the card takes the PIN, the work goes on: the caller then calls [Setup.Change] with the same old PIN, and the
// secret still belongs to the caller until that call. On any error the secret is wiped and the work has ended, so
// that nothing is sent a second time. A PIN that the card refuses is [ErrOldPINWrong], with the tries that are left.
func (c *Setup) CheckOld(old CurrentPIN, floor int) error {
	ok := false
	defer func() {
		if !ok {
			old.secret.Wipe()
			c.phase = ended
		}
	}()
	switch {
	case c.phase == ended:
		return ErrEnded
	case c.phase != checked:
		return ErrOrder
	case floor != MinTries && floor != FinishTries:
		return fmt.Errorf("%w: the floor of tries is %d or %d", openpgpapp.ErrBadArgument, MinTries, FinishTries)
	}
	current, err := old.take()
	if old.factory {
		defer current.Wipe() // a copy that was made here; a known PIN is the caller's own secret
	}
	if err != nil {
		return err
	}
	if n := current.Len(); n < minAdminPINLen || n > maxAdminPINLen {
		return openpgpapp.ErrPINLength
	}
	before, err := c.tries(floor)
	if err != nil {
		return err
	}
	if err := c.s.VerifyPIN(openpgpapp.PINAdmin, current, openpgpapp.PINOptions{}); err != nil {
		if errors.Is(err, openpgpapp.ErrWrongPIN) {
			return c.wrongPIN(before, ErrOldPINWrong, err)
		}
		return err
	}
	ok = true
	return nil
}

// CheckFinish holds the two PINs of a [Setup.Finish] to everything that is known without the card, and sends nothing.
// A caller that must write something before Finish calls it first, so that an old PIN that cannot be used is found
// before the write. On success both secrets still belong to the caller. On an error both are wiped and the work has
// ended.
func (c *Setup) CheckFinish(candidate apdu.Secret, old CurrentPIN) error {
	current, err := c.judge(old, candidate)
	if old.factory {
		current.Wipe()
	}
	if err != nil {
		candidate.Wipe()
		old.secret.Wipe()
		c.phase = ended
	}
	return err
}

// Finish ends a set-up that stopped, whose new PIN the candidate is. The card needs [FinishTries] tries left
// ([ErrTriesLow], nothing sent). old is the PIN that the card had before the stopped run. Both PINs are judged
// before anything is sent, so that a try is not spent on a candidate when the old PIN cannot be used.
//
// The candidate is verified first, once. When the card takes it, the answer is [FoundCandidate] and old is not
// sent. When the card refuses it, old is verified once and changed to the candidate, and the candidate is then
// verified once more, as [Setup.Change] does. The card took the old PIN just before, so that check cannot use the
// last try.
//
// Errors: [ErrNeitherPIN], [ErrChangeUnknown], [ErrNewPINUnchecked]. An error after the card refused the candidate
// is also [ErrCandidateRefused], and one of a verification of the candidate that was not answered is also
// [ErrCandidateUnanswered], so that the caller can say what became of the tries. Both secrets belong to the work from
// the call on, and are wiped when Finish ends.
func (c *Setup) Finish(candidate apdu.Secret, old CurrentPIN) (Found, error) {
	defer func() {
		candidate.Wipe()
		old.secret.Wipe()
		c.phase = ended
	}()
	current, err := c.judge(old, candidate)
	defer current.Wipe()
	if err != nil {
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
		return FoundNeither, &markedError{err: err, mark: ErrCandidateUnanswered}
	}
	if err = c.changeAndVerify(current, candidate, before-1, ErrNeitherPIN); err == nil {
		return FoundOld, nil
	}
	found := FoundNeither
	if errors.Is(err, ErrChangeUnknown) || errors.Is(err, ErrNewPINUnchecked) {
		found = FoundOld
	}
	return found, &markedError{err: err, mark: ErrCandidateRefused}
}

// markedError is an error that is also the mark. Its text is that of the error.
type markedError struct{ err, mark error }

func (e *markedError) Error() string   { return e.err.Error() }
func (e *markedError) Unwrap() []error { return []error{e.err, e.mark} }

// judge holds a call and both PINs to everything that is known without the card: the order of the calls, no factory
// PIN as the new one or typed as the old one, the lengths of an Admin PIN and two different PINs. It returns the old
// PIN to send, which the caller wipes. The longest PIN that the card takes is asked by package openpgpapp.
func (c *Setup) judge(old CurrentPIN, replacement apdu.Secret) (apdu.Secret, error) {
	switch c.phase {
	case ended:
		return apdu.Secret{}, ErrEnded
	case checked:
	default:
		return apdu.Secret{}, ErrOrder
	}
	if holds(replacement, factoryAdminPIN) || holds(replacement, factoryUserPIN) {
		return apdu.Secret{}, fmt.Errorf("%w: given as the new Admin PIN", ErrFactoryPIN)
	}
	current, err := old.take()
	if err != nil {
		return current, err
	}
	for _, pin := range []apdu.Secret{current, replacement} {
		if n := pin.Len(); n < minAdminPINLen || n > maxAdminPINLen {
			return current, openpgpapp.ErrPINLength
		}
	}
	if samePIN(current, replacement) {
		return current, ErrSamePIN
	}
	return current, nil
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
	switch {
	case err == nil:
		return nil
	case unconfirmed(err, opChangeAdminPIN):
		return fmt.Errorf("%w: %w", ErrChangeUnknown, err)
	case errors.Is(err, openpgpapp.ErrWrongPIN):
		return c.wrongPIN(before, wrong, err)
	}
	return err
}

// unconfirmed reports whether an error leaves open which PIN the card has: whatever went wrong with the command op that
// changes it, the card is not known to have kept the old one. A lost fetch of the rest of an answer counts too: its
// error does not say which command the answer was of.
func unconfirmed(err error, op string) bool {
	var lost *openpgpapp.LostError
	var refused *openpgpapp.StatusError
	return errors.As(err, &lost) && (lost.Op == op || lost.Op == opGetResponse) ||
		errors.As(err, &refused) && refused.Op == op
}

// wrongPIN is the error of a PIN that the card refused. before is the number of tries before it was sent.
func (c *Setup) wrongPIN(before int, reason, cause error) error {
	left := -1
	if t, err := c.s.PINTries(); err == nil && t.Admin < before {
		left = t.Admin
	}
	return &WrongPINError{Left: left, reason: reason, cause: cause}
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
