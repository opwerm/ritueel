package daycard

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"sync"

	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// This file is the test and the change of one PIN of one card by the person who holds it, outside of any ceremony.

// The names that package openpgpapp gives, in its errors, to the command that verifies the Admin PIN.
const opVerifyAdminPIN = "verify-admin"

var (
	// ErrSentBefore marks a typed PIN that this run sent to this card already and that the card did not accept, or did
	// not answer. It is not sent again.
	ErrSentBefore = errors.New("daycard: this value was sent before in this run, and is not sent again")
	// ErrPINRefused marks a PIN that the card refused at a test. The error is a [*WrongPINError].
	ErrPINRefused = errors.New("daycard: the card refused the PIN")
	// ErrOldUserPINWrong marks an old GPG PIN that the card refused at a change. It was not changed, and one try is
	// spent. The error is a [*WrongPINError].
	ErrOldUserPINWrong = errors.New("daycard: the card refused the old GPG PIN, and it was not changed")
	// ErrPINUnanswered marks a verification of a typed PIN that was sent and not answered: a try may be spent.
	ErrPINUnanswered = errors.New("daycard: the PIN was sent and not answered: a try may be spent")
	// ErrUserPINChangeUnknown marks a change of the GPG PIN by hand that was sent and not confirmed. The card may have
	// the old PIN or the new one.
	ErrUserPINChangeUnknown = errors.New("daycard: the change of the GPG PIN was sent, and the card may have either PIN")
	// ErrSameUserPIN marks an old and a new GPG PIN that are equal. Nothing was sent.
	ErrSameUserPIN = errors.New("daycard: the old and the new GPG PIN are the same")
	// ErrAdminPINKept marks a change by hand of an Admin PIN that is kept in a sealed file: the file would no longer
	// open the card. Nothing was sent.
	ErrAdminPINKept = errors.New("daycard: the Admin PIN of this card is kept in a sealed file, and is not changed by hand")
	// ErrAdminPINCharacter marks a new Admin PIN with a character that is not one of the plain letters, digits and
	// signs of a keyboard. Nothing was sent, so no try is spent.
	ErrAdminPINCharacter = errors.New("daycard: a new Admin PIN has only digits, signs, spaces and letters without accents, and no try is spent")
)

// AdminPINFits judges a new Admin PIN without a card, as [UserPINFits] does a new GPG PIN: [ErrAdminPINCharacter],
// [openpgpapp.ErrPINLength] (8 to 127), or [ErrFactoryPIN] for either of the two PINs that every card is made with.
func AdminPINFits(pin apdu.Secret) error {
	plain := true
	pin.Use(func(b []byte) {
		plain = !slices.ContainsFunc(b, func(c byte) bool { return c < 0x20 || c > 0x7E })
	})
	switch n := pin.Len(); {
	case !plain:
		return ErrAdminPINCharacter
	case n < minAdminPINLen || n > maxAdminPINLen:
		return openpgpapp.ErrPINLength
	case holds(pin, factoryUserPIN), holds(pin, factoryAdminPIN):
		return fmt.Errorf("%w: chosen as the new Admin PIN", ErrFactoryPIN)
	}
	return nil
}

// The letters that the one-time codes of the maker are made of, and the length from which an entry of only these is
// taken for one.
const (
	typedLetters = "cbdefghijklnrtuv"
	typedLength  = 32
)

// TypedByAYubiKey reports whether an entry looks like what a touched YubiKey types: 32 characters or more, all of the
// 16 letters of the maker's one-time codes, in either case. Such an entry is long enough to be a GPG PIN, and sending
// it would spend a try. It sends nothing and keeps nothing.
func TypedByAYubiKey(entry apdu.Secret) bool {
	if entry.Len() < typedLength {
		return false
	}
	all := true
	entry.Use(func(b []byte) {
		for _, c := range b {
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			found := false
			for i := range len(typedLetters) {
				found = found || typedLetters[i] == c
			}
			all = all && found
		}
	})
	return all
}

// PINMemory is what one run of the program remembers of the PINs that a card did not accept: a salted digest of each,
// never the PIN. The caller makes one for the run, as new(PINMemory), and gives it to every [PINAct]. It is safe for
// use from several goroutines.
type PINMemory struct {
	mu   sync.Mutex
	salt []byte
	seen map[[sha256.Size]byte]struct{}
}

// digest is the digest of a PIN of one card. m.mu is held. The buffer that is digested is wiped.
func (m *PINMemory) digest(serial openpgpapp.Serial, admin bool, pin apdu.Secret) (d [sha256.Size]byte) {
	if m.salt == nil {
		salt := make([]byte, 32)
		_, _ = rand.Read(salt) // it does not fail: the program stops instead
		m.salt = salt
		m.seen = map[[sha256.Size]byte]struct{}{}
	}
	head := fmt.Appendf(nil, "%s|%t|", serial, admin)
	pin.Use(func(b []byte) {
		// The room is made at once, so that no copy of the PIN is left in a buffer that grew.
		buf := make([]byte, 0, len(m.salt)+len(head)+len(b))
		buf = append(append(append(buf, m.salt...), head...), b...)
		d = sha256.Sum256(buf)
		clear(buf)
	})
	return d
}

func (m *PINMemory) has(serial openpgpapp.Serial, admin bool, pin apdu.Secret) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	d := m.digest(serial, admin, pin)
	_, ok := m.seen[d]
	return ok
}

func (m *PINMemory) note(serial openpgpapp.Serial, admin bool, pin apdu.Secret) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d := m.digest(serial, admin, pin)
	m.seen[d] = struct{}{}
}

// forget drops a value, for a PIN that a change may have made the right one.
func (m *PINMemory) forget(serial openpgpapp.Serial, admin bool, pin apdu.Secret) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d := m.digest(serial, admin, pin)
	delete(m.seen, d)
}

// PINOutcome says what a call did to the PIN that the card has.
type PINOutcome int

// The outcomes. The zero value is the careful one.
const (
	// PINUnknown: the change was sent and not confirmed. The card has the old PIN or the new one.
	PINUnknown PINOutcome = iota
	// PINUnchanged: the card has the PIN that it had.
	PINUnchanged
	// PINChanged: the card accepted the new PIN.
	PINChanged
)

// PINReport is what a test or a change says, with its error or without one.
type PINReport struct {
	// Before and After are the tries of the PIN of the call, read before and after it, or -1 when not known: a call
	// that is refused without the card reads neither, and after a lost answer the card cannot be asked.
	Before, After int
	// Outcome is what became of the PIN. A test is always [PINUnchanged].
	Outcome PINOutcome
}

// PINActSession is what a test or a change of a PIN needs of an open session on the OpenPGP application of a card. It
// has no call that makes, loads or uses a key.
type PINActSession interface {
	Identity() openpgpapp.Identity
	Firmware() (openpgpapp.Firmware, error)
	PINTries() (openpgpapp.PINTries, error)
	VerifyPIN(openpgpapp.PINRef, apdu.Secret, openpgpapp.PINOptions) error
	ChangeUserPIN(old, replacement apdu.Secret, o openpgpapp.PINOptions) error
	ChangeAdminPIN(old, replacement apdu.Secret, o openpgpapp.PINOptions) error
	Close() error
}

var _ PINActSession = (*openpgpapp.Session)(nil)

// PINAct is one test or one change of one PIN of one card. Make it with [NewPINAct], call [PINAct.Check] and then one
// act. The act ends the work and closes the session, whatever it returns. It is not for several goroutines.
type PINAct struct {
	s      PINActSession
	memory *PINMemory
	phase  phase
	serial openpgpapp.Serial // the card that Check found
	closed bool
}

// NewPINAct returns the work with the card of a session. It owns the session from here on. memory is that of the run
// and is not nil. It sends nothing.
func NewPINAct(s PINActSession, memory *PINMemory) *PINAct { return &PINAct{s: s, memory: memory} }

// Check reads the card as [Setup.Check] does, and sends no PIN. It returns the tries that are left and does not judge
// them: the act does.
func (c *PINAct) Check(want openpgpapp.Serial) (SetupState, error) {
	if c.phase == ended {
		return SetupState{}, ErrEnded
	}
	c.phase = fresh
	if c.memory == nil {
		return SetupState{}, fmt.Errorf("%w: no memory of the run", openpgpapp.ErrBadArgument)
	}
	st, err := identify(c.s, want)
	if err != nil {
		return st, err
	}
	c.phase, c.serial = checked, st.Serial
	return st, nil
}

// Done closes the session, which takes the power from the card and so ends its verifications. It is safe to call twice
// and at any time.
func (c *PINAct) Done() error {
	c.phase = ended
	if c.closed {
		return nil
	}
	c.closed = true
	return c.s.Close()
}

// pinOf is what differs between the two PINs.
type pinOf struct {
	admin              bool
	ref                openpgpapp.PINRef
	name               string
	verifyOp, changeOp string
	// oldWrong, unknown and unchecked are the reasons of a change.
	oldWrong, unknown, unchecked error
}

var (
	userAct = pinOf{
		ref: openpgpapp.PINSignature, name: "GPG PIN", verifyOp: opVerifyUserPIN, changeOp: opChangeUserPIN,
		oldWrong: ErrOldUserPINWrong, unknown: ErrUserPINChangeUnknown, unchecked: ErrUserPINUnchecked,
	}
	adminAct = pinOf{
		admin: true, ref: openpgpapp.PINAdmin, name: "Admin PIN", verifyOp: opVerifyAdminPIN, changeOp: opChangeAdminPIN,
		oldWrong: ErrOldPINWrong, unknown: ErrChangeUnknown, unchecked: ErrNewPINUnchecked,
	}
)

func (p pinOf) tries(t openpgpapp.PINTries) int {
	if p.admin {
		return t.Admin
	}
	return t.User
}

// TestUserPIN asks the card whether pin is its GPG PIN. It sends a verification only, once, and closes the session,
// which ends the verified state. The card needs [MinTries] tries ([ErrTriesLow], nothing sent). A length that no card
// takes is [openpgpapp.ErrPINLength] and a factory PIN is [ErrFactoryPIN], both without the card.
//
// A refusal is [ErrPINRefused]. A verification that was not answered is [ErrPINUnanswered]. A value that the card
// refused or did not answer is not sent again in this run ([ErrSentBefore]).
//
// The secret belongs to the work from the call on, and is wiped when the call ends.
func (c *PINAct) TestUserPIN(pin apdu.Secret) (PINReport, error) { return c.test(userAct, pin) }

// TestAdminPIN is [PINAct.TestUserPIN] for the Admin PIN. It may test an Admin PIN that a sealed file holds.
func (c *PINAct) TestAdminPIN(pin apdu.Secret) (PINReport, error) { return c.test(adminAct, pin) }

func (c *PINAct) test(p pinOf, pin apdu.Secret) (PINReport, error) {
	judge := func() error {
		least := minUserPINLen
		if p.admin {
			least = minAdminPINLen
		}
		// Both PINs have the same largest length. One factory PIN typed for the other is refused too.
		switch n := pin.Len(); {
		case n < least || n > maxUserPINLen:
			return openpgpapp.ErrPINLength
		case holds(pin, factoryUserPIN), holds(pin, factoryAdminPIN):
			return fmt.Errorf("%w: typed to be tested", ErrFactoryPIN)
		}
		return nil
	}
	return c.act(p, pin, ErrPINRefused, judge, func() (PINOutcome, error) {
		err := c.s.VerifyPIN(p.ref, pin, openpgpapp.PINOptions{})
		return PINUnchanged, c.verified(p, pin, err)
	})
}

// ChangeUserPIN changes the GPG PIN from old to replacement, with the command of the card, and then verifies the new
// one once. The card needs [MinTries] tries ([ErrTriesLow], nothing sent). Without the card it refuses: an old PIN of
// a length that no card takes, a new one that does not fit ([UserPINFits], so no factory PIN) and two equal ones
// ([ErrSameUserPIN]). The old PIN is sent as typed, the factory one too: changing it is what the person asks for.
//
// A refusal of the old PIN is [ErrOldUserPINWrong], and [PINUnchanged]; one that was not answered is
// [ErrPINUnanswered], and [PINUnchanged] too, since the change was not sent. The change was sent and not confirmed:
// [ErrUserPINChangeUnknown] and [PINUnknown]. The card took the change and the check failed: [ErrUserPINUnchecked] and
// [PINChanged]. An old PIN that the card refused or did not answer is not sent again in this run.
//
// Both secrets belong to the work from the call on, and are wiped when the call ends.
func (c *PINAct) ChangeUserPIN(old, replacement apdu.Secret) (PINReport, error) {
	return c.change(userAct, old, replacement, false)
}

// ChangeAdminPIN is [PINAct.ChangeUserPIN] for the Admin PIN, with [AdminPINFits], [ErrSamePIN], [ErrOldPINWrong],
// [ErrChangeUnknown] and [ErrNewPINUnchecked]. keptInFile is the word of the caller that ritueel keeps the Admin PIN
// of this card in a sealed file: then the call is [ErrAdminPINKept] and nothing is sent.
func (c *PINAct) ChangeAdminPIN(old, replacement apdu.Secret, keptInFile bool) (PINReport, error) {
	return c.change(adminAct, old, replacement, keptInFile)
}

func (c *PINAct) change(p pinOf, old, replacement apdu.Secret, kept bool) (PINReport, error) {
	defer replacement.Wipe()
	judge := func() error {
		least, fits, same := minUserPINLen, UserPINFits, ErrSameUserPIN
		if p.admin {
			least, fits, same = minAdminPINLen, AdminPINFits, ErrSamePIN
		}
		if kept {
			return ErrAdminPINKept
		}
		if n := old.Len(); n < least || n > maxUserPINLen {
			return openpgpapp.ErrPINLength
		}
		if err := fits(replacement); err != nil {
			return err
		}
		if samePIN(old, replacement) {
			return same
		}
		return nil
	}
	return c.act(p, old, p.oldWrong, judge, func() (PINOutcome, error) {
		send := c.s.ChangeUserPIN
		if p.admin {
			send = c.s.ChangeAdminPIN
		}
		err := send(old, replacement, openpgpapp.PINOptions{})
		switch {
		case err == nil:
		case unconfirmed(err, p.changeOp):
			c.memory.forget(c.serial, p.admin, replacement)
			return PINUnknown, fmt.Errorf("%w: %w", p.unknown, err)
		default:
			return PINUnchanged, c.verified(p, old, err)
		}
		c.memory.forget(c.serial, p.admin, replacement)
		if err := c.s.VerifyPIN(p.ref, replacement, openpgpapp.PINOptions{}); err != nil {
			return PINChanged, fmt.Errorf("%w: %w", p.unchecked, err)
		}
		return PINChanged, nil
	})
}

// verified sorts the error of a verification of a typed PIN, and remembers one that the card did not accept.
func (c *PINAct) verified(p pinOf, pin apdu.Secret, err error) error {
	if !unconfirmed(err, p.verifyOp) {
		return err // none, or nothing was sent
	}
	c.memory.note(c.serial, p.admin, pin)
	if errors.Is(err, openpgpapp.ErrWrongPIN) {
		return err
	}
	return &markedError{err: err, mark: ErrPINUnanswered}
}

// act is what every test and change has in common: the order of the calls, what is judged without the card, the tries
// before and after, the floor, the memory of the run, and the end of the work. typed is the PIN that the card has to
// accept, and refusal the reason that a refusal of it gets.
func (c *PINAct) act(p pinOf, typed apdu.Secret, refusal error, judge func() error, send func() (PINOutcome, error)) (report PINReport, err error) {
	report = PINReport{Before: -1, After: -1, Outcome: PINUnchanged}
	defer func() {
		typed.Wipe()
		// Closing takes the power from the card, and so ends what was verified.
		if e := c.Done(); e != nil {
			err = errors.Join(err, e)
		}
	}()
	switch c.phase {
	case ended:
		return report, ErrEnded
	case checked:
	default:
		return report, ErrOrder
	}
	if err := judge(); err != nil {
		return report, err
	}
	t, err := c.s.PINTries()
	if err != nil {
		return report, err
	}
	report.Before, report.After = p.tries(t), p.tries(t)
	switch {
	case report.Before < MinTries:
		return report, fmt.Errorf("%w: %d of the %s, and %d are needed", ErrTriesLow, report.Before, p.name, MinTries)
	case c.memory.has(c.serial, p.admin, typed):
		return report, ErrSentBefore
	}
	report.Outcome, err = send()
	report.After = -1
	if t, e := c.s.PINTries(); e == nil {
		report.After = p.tries(t)
	}
	// A refusal of the typed PIN; one after the card accepted a change is not that.
	if report.Outcome == PINUnchanged && errors.Is(err, openpgpapp.ErrWrongPIN) {
		left := -1
		if report.After >= 0 && report.After < report.Before {
			left = report.After
		}
		err = &WrongPINError{Left: left, pin: p.name, reason: refusal, cause: err}
	}
	return report, err
}
