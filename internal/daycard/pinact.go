package daycard

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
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
	// ErrPINNotChecked marks a verification of a typed PIN that the card answered with neither a yes nor a no, such as
	// a command that it says is not possible. A blocked PIN is [openpgpapp.ErrPINBlocked] instead.
	ErrPINNotChecked = errors.New("daycard: the card answered and did not check the PIN")
	// ErrPINChangeRefused marks a change that the card answered with a refusal: blocked, not possible, or a new value
	// that it does not take. The PIN was not changed.
	ErrPINChangeRefused = errors.New("daycard: the card refused the change, and the PIN was not changed")
	// ErrUserPINChangeUnknown marks a change of the GPG PIN by hand that was sent and not confirmed. The card may have
	// the old PIN or the new one.
	ErrUserPINChangeUnknown = errors.New("daycard: the change of the GPG PIN was sent, and the card may have either PIN")
	// ErrSameUserPIN marks an old and a new GPG PIN that are equal. Nothing was sent.
	ErrSameUserPIN = errors.New("daycard: the old and the new GPG PIN are the same")
	// ErrAdminPINKept marks a change by hand of an Admin PIN of which nobody said, for this card, that no sealed file
	// keeps it: such a file would no longer open the card. Nothing was sent.
	ErrAdminPINKept = errors.New("daycard: nobody said that the Admin PIN of this card is in no sealed file, and it is not changed by hand")
	// ErrAdminPINCharacter marks a new Admin PIN with a character that is not one of the plain letters, digits and
	// signs of a keyboard. Nothing was sent, so no try is spent.
	ErrAdminPINCharacter = errors.New("daycard: a new Admin PIN has only digits, signs, spaces and letters without accents, and no try is spent")
	// ErrTypedByAYubiKey marks an entry that a touched YubiKey typed, not a person ([TypedByAYubiKey]). Nothing was
	// sent.
	ErrTypedByAYubiKey = errors.New("daycard: a YubiKey typed this, and nothing was sent")
)

// NotKept is the word of the caller that ritueel keeps the Admin PIN of one card in no sealed file: the list of the
// person was read, and no bundle has such a file for the card. Without it the Admin PIN is not changed by hand, and it
// is good for the card with that serial number only. The zero value is the word of nobody, so a caller that does not
// know says nothing.
type NotKept struct{ serial openpgpapp.Serial }

// NotKeptByRitueel is that word for the card with the serial number.
func NotKeptByRitueel(serial openpgpapp.Serial) NotKept { return NotKept{serial: serial} }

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

// The letters that the one-time codes of the maker are made of, the length from which an entry of only these is taken
// for a touch, the length of a code, and the most that a person may have typed before they touched the key.
const (
	typedLetters = "cbdefghijklnrtuv"
	typedLength  = 32
	codeLength   = 44
	typedBefore  = 8
)

// TypedByAYubiKey reports whether an entry looks like what a touched YubiKey types. It sends nothing and keeps nothing.
//
// The rule, with the 16 letters of the maker's one-time codes in either case: the entry has 32 characters or more, all
// of them of these letters; or it has 44 to 52 characters and its last 44 are of these letters, which is a code after
// up to 8 characters that a person typed first.
//
// A passphrase of a person is hit by chance only if it has no other character in those places. For random small letters
// the chance is (16/26)^32, about 1 in 5 million, by the first half of the rule and (16/26)^44, about 1 in 2 thousand
// million, by the second. Words of a language use a, o and s, which are not among the 16, far too often to be hit.
//
// One real entry is hit on purpose: a PIN that a program made for a YubiKey to type, such as the 38 letters of the maker's
// tool for a static password. Such a PIN can be neither tested nor changed by these acts, and the page has to say so. The
// person is not locked out: gpg and the maker's tool change it, and [Card.Unlock] sends it.
func TypedByAYubiKey(entry apdu.Secret) (typed bool) {
	entry.Use(func(b []byte) {
		other := func(c byte) bool {
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			return strings.IndexByte(typedLetters, c) < 0
		}
		n := len(b)
		typed = n >= typedLength && !slices.ContainsFunc(b, other) ||
			n >= codeLength && n <= codeLength+typedBefore && !slices.ContainsFunc(b[n-codeLength:], other)
	})
	return typed
}

// PINMemory is what one run of the program remembers of the PINs that a card did not accept: a salted digest of each,
// never the PIN. The caller makes one for the run, as new(PINMemory), gives it to every [PINAct] and calls
// [PINMemory.Wipe] at the end of the run. It prints as a fixed word. It is safe for use from several goroutines.
type PINMemory struct {
	mu    sync.Mutex
	state *pinState // behind a pointer, so that a copy that is printed shows an address and no more
	wiped bool
}

type pinState struct {
	salt [32]byte
	// seen has the card beside each digest, for [PINMemory.ForgetCard].
	seen map[[sha256.Size]byte]openpgpapp.Serial
}

const pinMemoryWord = "daycard.PINMemory(not shown)"

// String gives the fixed word.
func (*PINMemory) String() string { return pinMemoryWord }

// GoString gives the fixed word, for the %#v verb.
func (*PINMemory) GoString() string { return pinMemoryWord }

// Format writes the fixed word for every verb.
func (*PINMemory) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(pinMemoryWord)) }

// Wipe overwrites the salt and the digests. The memory is not used again: a later [PINAct.Check] refuses it.
func (m *PINMemory) Wipe() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state != nil {
		clear(m.state.salt[:])
		clear(m.state.seen)
		m.state = nil
	}
	m.wiped = true
}

// ForgetCard drops every PIN of the card with the serial number. It is for one moment only: the GPG part of the card was
// emptied and read again, so its PINs are others now, and a value that was wrong before can be right. What is remembered
// of another card stays, and a wiped memory goes on refusing everything.
func (m *PINMemory) ForgetCard(serial openpgpapp.Serial) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state != nil {
		maps.DeleteFunc(m.state.seen, func(_ [sha256.Size]byte, of openpgpapp.Serial) bool { return of == serial })
	}
}

func (m *PINMemory) ended() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.wiped
}

// digest is the digest of a PIN of one card. m.mu is held. The buffer that is digested is wiped.
func (m *PINMemory) digest(serial openpgpapp.Serial, admin bool, pin apdu.Secret) (d [sha256.Size]byte) {
	if m.state == nil {
		m.state = &pinState{seen: map[[sha256.Size]byte]openpgpapp.Serial{}}
		_, _ = rand.Read(m.state.salt[:]) // it does not fail: the program stops instead
	}
	head := fmt.Appendf(nil, "%s|%t|", serial, admin)
	pin.Use(func(b []byte) {
		// The room is made at once, so that no copy of the PIN is left in a buffer that grew.
		buf := make([]byte, 0, len(m.state.salt)+len(head)+len(b))
		buf = append(append(append(buf, m.state.salt[:]...), head...), b...)
		d = sha256.Sum256(buf)
		clear(buf)
	})
	return d
}

// has reports whether a value is remembered. A wiped memory remembers everything.
func (m *PINMemory) has(serial openpgpapp.Serial, admin bool, pin apdu.Secret) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.wiped {
		return true
	}
	d := m.digest(serial, admin, pin)
	_, ok := m.state.seen[d]
	return ok
}

func (m *PINMemory) note(serial openpgpapp.Serial, admin bool, pin apdu.Secret) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.wiped {
		d := m.digest(serial, admin, pin)
		m.state.seen[d] = serial
	}
}

// forget drops a value: one that the card accepted, one that was not sent, or one that a change may have made right.
func (m *PINMemory) forget(serial openpgpapp.Serial, admin bool, pin apdu.Secret) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.wiped {
		d := m.digest(serial, admin, pin)
		delete(m.state.seen, d)
	}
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
	// TakeOut is true when a PIN was sent and the work could not be shown to have ended at the card: it may still hold
	// the PIN as verified until it is taken out. It can be true with no error.
	TakeOut bool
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
	if c.memory == nil || c.memory.ended() {
		return SetupState{}, fmt.Errorf("%w: no memory of the run", openpgpapp.ErrBadArgument)
	}
	st, err := identify(c.s, want)
	if err != nil {
		return st, err
	}
	c.phase, c.serial = checked, st.Serial
	return st, nil
}

// Done closes the session. A session that is alive takes the power from the card and so ends its verifications. One
// that lost an answer is dead and cannot: see [PINReport.TakeOut]. It is safe to call twice and at any time.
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

// TestUserPIN asks the card whether pin is its GPG PIN. It sends a verification only, once, and closes the session.
// The card needs [MinTries] tries ([ErrTriesLow], nothing sent). Without the card it refuses a length that no card
// takes ([openpgpapp.ErrPINLength]), a factory PIN ([ErrFactoryPIN]) and what a YubiKey typed
// ([ErrTypedByAYubiKey]).
//
// A refusal is [ErrPINRefused]. A verification that was not answered is [ErrPINUnanswered], and one that the card
// answered without a check is [openpgpapp.ErrPINBlocked] or [ErrPINNotChecked]. A value that the card did not accept
// is not sent again in this run ([ErrSentBefore]).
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
		case TypedByAYubiKey(pin):
			return ErrTypedByAYubiKey
		case n < least || n > maxUserPINLen:
			return openpgpapp.ErrPINLength
		case holds(pin, factoryUserPIN), holds(pin, factoryAdminPIN):
			return fmt.Errorf("%w: typed to be tested", ErrFactoryPIN)
		}
		return nil
	}
	return c.act(p, pin, ErrPINRefused, judge, func() (PINOutcome, error) {
		return PINUnchanged, c.verified(p, pin, c.s.VerifyPIN(p.ref, pin, openpgpapp.PINOptions{}))
	})
}

// ChangeUserPIN changes the GPG PIN from old to replacement, with the command of the card, and then verifies the new
// one once. The card needs [MinTries] tries ([ErrTriesLow], nothing sent). Without the card it refuses: what a YubiKey
// typed, old or new ([ErrTypedByAYubiKey]), an old PIN of a length that no card takes, a new one that does not fit
// ([UserPINFits], so no factory PIN) and two equal ones ([ErrSameUserPIN]). The old PIN is sent as typed, the factory
// one too: changing it is what the person asks for.
//
// A refusal of the old PIN is [ErrOldUserPINWrong], and [PINUnchanged]; one that was not answered is
// [ErrPINUnanswered], and [PINUnchanged] too, since the change was not sent. A change that the card refused is
// [ErrPINChangeRefused] and [PINUnchanged]. The change was sent and not confirmed: [ErrUserPINChangeUnknown] and
// [PINUnknown]. The card took the change and the check failed: [ErrUserPINUnchecked] and [PINChanged]; a caller asks
// for that error first, since a refused check is also [openpgpapp.ErrWrongPIN]. An old PIN that the card did not
// accept, and a new one that it refused at the check, are not sent again in this run.
//
// Both secrets belong to the work from the call on, and are wiped when the call ends.
func (c *PINAct) ChangeUserPIN(old, replacement apdu.Secret) (PINReport, error) {
	return c.change(userAct, old, replacement, func() error { return nil })
}

// ChangeAdminPIN is [PINAct.ChangeUserPIN] for the Admin PIN, with [AdminPINFits], [ErrSamePIN], [ErrOldPINWrong],
// [ErrChangeUnknown] and [ErrNewPINUnchecked]. It needs the word of the caller that ritueel keeps the Admin PIN of
// this card in no sealed file ([NotKeptByRitueel]); without it the call is [ErrAdminPINKept]. The old PIN is a
// [CurrentPIN], as of a set-up: a factory Admin PIN that was typed is [ErrFactoryPIN], and a card that still has it is
// asked with [EmptyAnswer] (record 0003, rule 14).
func (c *PINAct) ChangeAdminPIN(old CurrentPIN, replacement apdu.Secret, said NotKept) (PINReport, error) {
	current, taken := old.take()
	defer old.secret.Wipe()
	return c.change(adminAct, current, replacement, func() error {
		if said.serial == 0 || said.serial != c.serial {
			return ErrAdminPINKept
		}
		return taken
	})
}

// change is the change of either PIN. first is what is judged of the call before the two values.
func (c *PINAct) change(p pinOf, old, replacement apdu.Secret, first func() error) (PINReport, error) {
	defer replacement.Wipe()
	judge := func() error {
		least, fits, same := minUserPINLen, UserPINFits, ErrSameUserPIN
		if p.admin {
			least, fits, same = minAdminPINLen, AdminPINFits, ErrSamePIN
		}
		if err := first(); err != nil {
			return err
		}
		if TypedByAYubiKey(old) || TypedByAYubiKey(replacement) {
			return ErrTypedByAYubiKey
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
		if errors.Is(err, openpgpapp.ErrChangeNotSent) {
			return PINUnchanged, c.verified(p, old, err)
		}
		// From here on the old PIN was accepted, or nothing was sent.
		c.memory.forget(c.serial, p.admin, old)
		switch {
		case err == nil:
		case refusedChange(err, p.changeOp):
			return PINUnchanged, fmt.Errorf("%w: %w", ErrPINChangeRefused, err)
		case unconfirmed(err, p.changeOp):
			// A value that was refused before may be the PIN now: the person has to be able to find out.
			c.memory.forget(c.serial, p.admin, replacement)
			return PINUnknown, fmt.Errorf("%w: %w", p.unknown, err)
		default:
			return PINUnchanged, err
		}
		// The card said that it took the new PIN. It is noted before it is sent, as every value.
		c.memory.note(c.serial, p.admin, replacement)
		err = c.s.VerifyPIN(p.ref, replacement, openpgpapp.PINOptions{})
		// A lost answer is not a refusal: the person has to be able to test the new PIN.
		var lost *openpgpapp.LostError
		if !unconfirmed(err, p.verifyOp) || errors.As(err, &lost) {
			c.memory.forget(c.serial, p.admin, replacement)
		}
		if err != nil {
			return PINChanged, fmt.Errorf("%w: %w", p.unchecked, err)
		}
		return PINChanged, nil
	})
}

// refusedChange reports whether the card answered the command that changes a PIN with a word that says that it did not
// carry it out: blocked (6983), conditions not satisfied (6985), wrong data (6A80) or no such instruction (6D00).
func refusedChange(err error, op string) bool {
	var refused *openpgpapp.StatusError
	var lost *openpgpapp.LostError
	if errors.As(err, &lost) || !errors.As(err, &refused) || refused.Op != op {
		return false
	}
	return slices.Contains([]uint16{0x6983, 0x6985, 0x6A80, 0x6D00}, refused.SW)
}

// verified sorts the error of a verification of a typed PIN, which was noted before it was sent. It is forgotten when
// the card accepted it or when nothing was sent.
func (c *PINAct) verified(p pinOf, pin apdu.Secret, err error) error {
	if !unconfirmed(err, p.verifyOp) {
		c.memory.forget(c.serial, p.admin, pin)
		return err
	}
	var lost *openpgpapp.LostError
	switch {
	case errors.As(err, &lost):
		return &markedError{err: err, mark: ErrPINUnanswered}
	case errors.Is(err, openpgpapp.ErrWrongPIN), errors.Is(err, openpgpapp.ErrPINBlocked):
		return err
	}
	return &markedError{err: err, mark: ErrPINNotChecked}
}

// act is what every test and change has in common: the order of the calls, what is judged without the card, the tries
// before and after, the floor, the memory of the run, and the end of the work. typed is the PIN that the card has to
// accept, and refusal the reason that a refusal of it gets. typed is noted before send is called, so that it is
// remembered also when send panics; send forgets it.
func (c *PINAct) act(p pinOf, typed apdu.Secret, refusal error, judge func() error, send func() (PINOutcome, error)) (report PINReport, err error) {
	report = PINReport{Before: -1, After: -1, Outcome: PINUnchanged}
	sent := false
	defer func() {
		typed.Wipe()
		closed := c.Done()
		if closed != nil {
			err = errors.Join(err, closed)
		}
		report.TakeOut = sent && (report.After < 0 || closed != nil)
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
	c.memory.note(c.serial, p.admin, typed)
	sent = true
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
