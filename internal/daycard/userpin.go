package daycard

import (
	"errors"
	"fmt"
	"slices"

	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// The names that package openpgpapp gives, in its errors, to the commands that verify and that change the user PIN.
const (
	opVerifyUserPIN = "verify-user"
	opChangeUserPIN = "change-user-pin"
)

// The lengths of a GPG PIN. gpg refuses a shorter one before it asks the card (scd/app-openpgp.c, verify_a_chv), and
// the card states the longest one in seven bits. A card may take fewer, and package openpgpapp asks it.
const (
	minUserPINLen = 6
	maxUserPINLen = 127
)

var (
	// ErrUserPINLength marks a new GPG PIN that is too short or too long. Its text names the limits and not the length
	// that was typed. Nothing was sent, so no try is spent.
	ErrUserPINLength = errors.New("daycard: a GPG PIN has 6 to 127 characters: gpg itself accepts no shorter one, and the card no longer one, and no try is spent")
	// ErrUserPINCharacter marks a new GPG PIN with a character that is not one of the plain letters, digits and signs of
	// a keyboard. Nothing was sent, so no try is spent.
	ErrUserPINCharacter = errors.New("daycard: a GPG PIN has only digits, signs, spaces and letters without accents, and no try is spent")
	// ErrNotCalledNew marks a set-up of the GPG PIN without the word of the person that this card is new. Nothing was
	// sent.
	ErrNotCalledNew = errors.New("daycard: nobody said that this card is new, and the factory PIN is sent to no other card")
	// ErrNotNew marks a card that refused the factory GPG PIN, so it has another one. One try is spent. The error is a
	// [*WrongPINError].
	ErrNotNew = errors.New("daycard: the card refused the factory GPG PIN: it has another one, which was not changed")
	// ErrNeitherUserPIN marks a card that refused both the typed GPG PIN and the factory one. Two tries are spent. The
	// error is a [*WrongPINError].
	ErrNeitherUserPIN = errors.New("daycard: the card refused both the typed GPG PIN and the factory one, and nothing was changed")
	// ErrUserPINUnknown marks a change of the GPG PIN that was sent and not confirmed. The card has the factory PIN or
	// the new one.
	ErrUserPINUnknown = errors.New("daycard: the change of the GPG PIN was sent, and the card may have the factory PIN or the new one")
	// ErrUserPINUnchecked marks a change that the card accepted, after which the check of the new PIN failed.
	ErrUserPINUnchecked = errors.New("daycard: the card accepted the change of the GPG PIN, and the check of the new PIN failed")
	// ErrTypedRefused marks an error of [PINSetup.Finish] that came after the card refused the typed PIN: a try was
	// spent on it, unless a change that followed gave the tries back.
	ErrTypedRefused = errors.New("daycard: the card refused the typed GPG PIN before this")
	// ErrTypedUnanswered marks an error of [PINSetup.Finish] whose verification of the typed PIN was sent and not
	// answered: a try may be spent.
	ErrTypedUnanswered = errors.New("daycard: the verification of the typed GPG PIN was not answered")
)

// PINSession is what the set-up of the GPG PIN needs of an open session on the OpenPGP application of a card. It has no
// call that makes, loads or uses a key, and none that changes the Admin PIN.
type PINSession interface {
	Identity() openpgpapp.Identity
	Firmware() (openpgpapp.Firmware, error)
	PINTries() (openpgpapp.PINTries, error)
	VerifyPIN(openpgpapp.PINRef, apdu.Secret, openpgpapp.PINOptions) error
	ChangeUserPIN(old, replacement apdu.Secret, o openpgpapp.PINOptions) error
	Close() error
}

var _ PINSession = (*openpgpapp.Session)(nil)

// CalledNew is the word of the person at the computer that one card is new. It is the only way to have this package
// send the factory user PIN, and it is good for the card with that serial number only. The zero value is the word of
// nobody.
type CalledNew struct{ serial openpgpapp.Serial }

// PersonCalledNew is that word for the card with the serial number. A caller makes it from the answer of a person,
// never from what the card says or from a guess.
func PersonCalledNew(serial openpgpapp.Serial) CalledNew { return CalledNew{serial: serial} }

// UserPINFits judges a new GPG PIN without a card, so that a question can be asked again before a try is at stake:
// [ErrUserPINLength], [ErrUserPINCharacter], or [ErrFactoryPIN] for either of the two PINs that every card is made
// with. A card may take fewer characters than 127, and says so before a PIN is sent to it.
func UserPINFits(pin apdu.Secret) error {
	plain := true
	pin.Use(func(b []byte) {
		plain = !slices.ContainsFunc(b, func(c byte) bool { return c < 0x20 || c > 0x7E })
	})
	switch n := pin.Len(); {
	// The characters come first: a letter with an accent is more than one byte, and its length would be told wrong.
	case !plain:
		return ErrUserPINCharacter
	case n < minUserPINLen || n > maxUserPINLen:
		return ErrUserPINLength
	case holds(pin, factoryUserPIN), holds(pin, factoryAdminPIN):
		return fmt.Errorf("%w: chosen as the new GPG PIN", ErrFactoryPIN)
	}
	return nil
}

// PINSetup is the work of setting the GPG PIN of one new day-to-day card, which the card calls the user PIN. Make it
// with [NewPINSetup]. One call of [PINSetup.Set] or of [PINSetup.Finish] ends it, whatever that call returns, so that
// no PIN is sent again. It is not for several goroutines.
type PINSetup struct {
	s      PINSession
	phase  phase
	serial openpgpapp.Serial // the card that Check found
	closed bool
}

// NewPINSetup returns the work with the card of a session. It owns the session from here on: [PINSetup.Done] closes
// it. It sends nothing.
func NewPINSetup(s PINSession) *PINSetup { return &PINSetup{s: s} }

// Check reads the card as [Setup.Check] does, and sends no PIN. It returns the tries that are left and does not judge
// them: [PINSetup.Set] and [PINSetup.Finish] do.
func (c *PINSetup) Check(want openpgpapp.Serial) (SetupState, error) {
	if c.phase == ended {
		return SetupState{}, ErrEnded
	}
	c.phase = fresh
	st, err := identify(c.s, want)
	if err != nil {
		return st, err
	}
	c.phase, c.serial = checked, st.Serial
	return st, nil
}

// Set changes the GPG PIN of a new card from the factory one to pin, and then verifies pin once. The card needs
// [MinTries] tries left ([ErrTriesLow], nothing sent). A PIN that does not fit ([UserPINFits]) and a card that nobody
// called new ([ErrNotCalledNew]) are refused before the card is asked.
//
// The factory PIN is refused by the card: [ErrNotNew]. The change was sent and not confirmed: [ErrUserPINUnknown]. The
// card took the change and the check failed: [ErrUserPINUnchecked]. After any stop, open the card again and call
// [PINSetup.Finish] with the same PIN.
//
// The secret belongs to the work from the call on, and is wiped when Set ends.
func (c *PINSetup) Set(said CalledNew, pin apdu.Secret) error {
	defer c.end(pin)
	if err := c.judge(said, pin); err != nil {
		return err
	}
	before, err := c.tries(MinTries)
	if err != nil {
		return err
	}
	return c.replaceFactory(pin, before, ErrNotNew)
}

// Finish ends a set-up that stopped, with the PIN that the person types again. The card does not say which PIN it has,
// so it is asked with both: pin once, and after a refusal the factory PIN once, which is then changed to pin as
// [PINSetup.Set] does. The rules of Set hold, and the card needs [FinishTries] tries left ([ErrTriesLow], nothing
// sent), so that one is left when it refuses both.
//
// When the card takes pin, the answer is [FoundCandidate], and the factory PIN is not sent.
//
// Errors: [ErrNeitherUserPIN], [ErrUserPINUnknown], [ErrUserPINUnchecked]. An error after the card refused pin is also
// [ErrTypedRefused], and one of a verification of pin that was not answered is also [ErrTypedUnanswered].
//
// A stop of Finish can leave two tries, which are too few for a second Finish. The card has then refused pin, so it
// has the factory PIN if it is new, and Set ends the work. With three tries left, Finish is called again.
//
// The secret belongs to the work from the call on, and is wiped when Finish ends.
func (c *PINSetup) Finish(said CalledNew, pin apdu.Secret) (Found, error) {
	defer c.end(pin)
	if err := c.judge(said, pin); err != nil {
		return FoundNeither, err
	}
	before, err := c.tries(FinishTries)
	if err != nil {
		return FoundNeither, err
	}
	err = c.s.VerifyPIN(openpgpapp.PINSignature, pin, openpgpapp.PINOptions{})
	switch {
	case err == nil:
		return FoundCandidate, nil
	case unconfirmed(err, opVerifyUserPIN) && !errors.Is(err, openpgpapp.ErrWrongPIN):
		return FoundNeither, &markedError{err: err, mark: ErrTypedUnanswered}
	case !errors.Is(err, openpgpapp.ErrWrongPIN):
		return FoundNeither, err
	}
	if err = c.replaceFactory(pin, before-1, ErrNeitherUserPIN); err == nil {
		return FoundOld, nil
	}
	found := FoundNeither
	if errors.Is(err, ErrUserPINUnknown) || errors.Is(err, ErrUserPINUnchecked) {
		found = FoundOld
	}
	return found, &markedError{err: err, mark: ErrTypedRefused}
}

// Try asks the card with pin once, and never sends the factory PIN: for a set-up that stopped, when the person can have
// typed the PIN wrong. The rules of [PINSetup.Set] hold, and the card needs [MinTries] tries left ([ErrTriesLow], nothing
// sent), so that one is left when it refuses. A refusal is [ErrTypedRefused], and a verification that was not answered
// [ErrTypedUnanswered].
//
// The secret belongs to the work from the call on, and is wiped when Try ends.
func (c *PINSetup) Try(said CalledNew, pin apdu.Secret) error {
	defer c.end(pin)
	if err := c.judge(said, pin); err != nil {
		return err
	}
	before, err := c.tries(MinTries)
	if err != nil {
		return err
	}
	err = c.s.VerifyPIN(openpgpapp.PINSignature, pin, openpgpapp.PINOptions{})
	switch {
	case err == nil:
		return nil
	case errors.Is(err, openpgpapp.ErrWrongPIN):
		return c.wrongPIN(before, ErrTypedRefused, err)
	case unconfirmed(err, opVerifyUserPIN):
		return &markedError{err: err, mark: ErrTypedUnanswered}
	}
	return err
}

// Done closes the session, which takes the power from the card and so ends its verifications. It is safe to call
// twice and at any time.
func (c *PINSetup) Done() error {
	c.phase = ended
	if c.closed {
		return nil
	}
	c.closed = true
	return c.s.Close()
}

// end wipes the PIN of the person and ends the work.
func (c *PINSetup) end(pin apdu.Secret) {
	pin.Wipe()
	c.phase = ended
}

// judge holds a call to everything that is known without the card: the order of the calls, the word of the person
// about this very card, and the new PIN.
func (c *PINSetup) judge(said CalledNew, pin apdu.Secret) error {
	switch {
	case c.phase == ended:
		return ErrEnded
	case c.phase != checked:
		return ErrOrder
	case said.serial == 0 || said.serial != c.serial:
		return ErrNotCalledNew
	}
	return UserPINFits(pin)
}

// tries reads the tries of the user PIN, without a PIN, and holds them to the floor.
func (c *PINSetup) tries(floor int) (int, error) {
	t, err := c.s.PINTries()
	if err != nil {
		return 0, err
	}
	if t.User < floor {
		return t.User, fmt.Errorf("%w: %d of the GPG PIN, and %d are needed", ErrTriesLow, t.User, floor)
	}
	return t.User, nil
}

// replaceFactory sends the factory PIN once, to change it to pin, and then verifies pin once. before is the number of
// tries before it, and wrong is the reason that a refusal of the factory PIN gets.
func (c *PINSetup) replaceFactory(pin apdu.Secret, before int, wrong error) error {
	factory := apdu.NewSecret([]byte(factoryUserPIN))
	defer factory.Wipe()
	err := c.s.ChangeUserPIN(factory, pin, openpgpapp.PINOptions{})
	switch {
	case err == nil:
	case unconfirmed(err, opChangeUserPIN):
		return fmt.Errorf("%w: %w", ErrUserPINUnknown, err)
	case errors.Is(err, openpgpapp.ErrWrongPIN):
		return c.wrongPIN(before, wrong, err)
	default:
		return err
	}
	if err := c.s.VerifyPIN(openpgpapp.PINSignature, pin, openpgpapp.PINOptions{}); err != nil {
		return fmt.Errorf("%w: %w", ErrUserPINUnchecked, err)
	}
	return nil
}

// wrongPIN is the error of a PIN that the card refused. before is the number of tries before it was sent.
func (c *PINSetup) wrongPIN(before int, reason, cause error) error {
	left := -1
	if t, err := c.s.PINTries(); err == nil && t.User < before {
		left = t.User
	}
	return &WrongPINError{Left: left, pin: "GPG PIN", reason: reason, cause: cause}
}
