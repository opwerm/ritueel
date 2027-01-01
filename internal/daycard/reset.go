package daycard

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// The reset of the GPG part of a card. It deletes its keys for ever. This file does not decide whether a card may be
// emptied: the caller does, and hands over what the person saw ([Part]). What is done here is to hold the card to that, to
// do the steps in an order that leaves the best card after a cut, and to say what the card holds at the end.
//
// # The steps
//
//  1. Read the card and compare it with what the person saw. Nothing was sent that changes it.
//  2. Spend the tries of the Admin PIN, one by one, and read the counter after each.
//  3. Spend the tries of the user PIN in the same way.
//  4. Switch the application off and on again. This deletes everything.
//  5. Take the power from the card, open it again and read what is there.
//
// Where the steps come from, with links, is in package openpgpapp, file reset.go.
//
// # Why the Admin PIN goes first
//
// A cut can come between step 2 and step 3, and the keys are then still there. With the Admin PIN blocked and the user
// PIN alive they go on working at once: they sign, decrypt and sign in with the PIN that the person knows. What is lost is
// the administration: no new key, no change of a touch setting, and no help for a user PIN that gets blocked later. The
// other way round every key stands still, until somebody unblocks the user PIN with the Admin PIN. That one is in a locked
// file that the caller marks as old before a reset, and ritueel has no command that unblocks. So the order of the maker's
// library, the user PIN first, leaves the worse card. Both orders end in the same state before step 4, and no source asks
// for one of them.
//
// # Where a stop can be asked for
//
// A context that ends is looked at before each try and at no other place. After the last try of the two PINs nothing can
// use the keys any more, so from there the work goes on to the end of step 5, whatever the context says. A card that was
// found with both PINs blocked can be left as it is, until the first command of step 4.

// PartState is what the GPG part of a card is, as the card itself says it. No note is needed for it, and it does not say
// who brought the card there: another program can have blocked a PIN.
//
//	state             how a reset leaves it          do the keys still work?
//	PartWorking       before the first blocked PIN   yes, and a right PIN gives its tries back
//	PartAdminBlocked  a cut between the two PINs     yes, with the user PIN; nobody can change the card any more
//	PartUserBlocked   never; somebody else did it    not until the Admin PIN, or a reset code, unblocks the user PIN
//	PartBothBlocked   a cut before the termination   no; only a reset code that was set before could unblock the user PIN
//	PartOff           a cut before the activation    no, and nothing is left to lose
//	PartEmpty         the reset is done              there are none
//	PartUnknown       an answer was lost             nobody knows: open the card again and read it
//
// From each state a later [Reset.Empty] goes on with the steps that are left, and nothing else of this package takes a card
// out of PartAdminBlocked, PartBothBlocked or PartOff. To leave the card as it is stays possible in every state.
type PartState int

// The states. The zero value is the careful one.
const (
	PartUnknown PartState = iota
	PartWorking
	PartAdminBlocked
	PartUserBlocked
	PartBothBlocked
	PartOff
	// PartEmpty: no key, no fingerprint, no time, and both PINs have tries. It does not say that the PINs are the factory
	// ones: a card does not tell.
	PartEmpty
)

// String says the state in words.
func (s PartState) String() string {
	switch s {
	case PartWorking:
		return "both PINs have tries left, and a key is there"
	case PartAdminBlocked:
		return "the Admin PIN is blocked, and the keys still work with the user PIN"
	case PartUserBlocked:
		return "the user PIN is blocked, and the Admin PIN has tries left"
	case PartBothBlocked:
		return "both PINs are blocked"
	case PartOff:
		return "the GPG part is switched off and not yet on again, and its keys are gone"
	case PartEmpty:
		return "the GPG part holds no key"
	}
	return "it is unknown what the GPG part holds"
}

// PartKey is one key place of the GPG part.
type PartKey struct {
	openpgpapp.KeySlot
	// Public is the public key. It is the zero value for an empty place, and for a key of a kind that the layer does not
	// read, such as RSA: of such a key only the origin, the fingerprint and the time can be compared.
	Public openpgpapp.PublicKey
}

// Part is the GPG part of one card, as it was read: what a person is shown before a reset, and what the card is held to
// just before the first step. Make it with [Reset.Look].
type Part struct {
	Serial   openpgpapp.Serial
	Firmware openpgpapp.Firmware
	// Off says that the part is switched off. A card then says nothing else, and the members below are zero.
	Off   bool
	Tries openpgpapp.PINTries
	// Keys are the key places in the order signature, decryption, authentication.
	Keys [3]PartKey
	// FactoryCertificate is the card's own certificate, in DER, or nil when the card says that it has none. It is not
	// checked.
	FactoryCertificate []byte
}

// State says what the part is.
func (p Part) State() PartState {
	switch {
	case p.Serial == 0:
		return PartUnknown
	case p.Off:
		return PartOff
	case p.Tries.Admin == 0 && p.Tries.User == 0:
		return PartBothBlocked
	case p.Tries.Admin == 0:
		return PartAdminBlocked
	case p.Tries.User == 0:
		return PartUserBlocked
	}
	for _, k := range p.Keys {
		if !k.Empty() {
			return PartWorking
		}
	}
	return PartEmpty
}

// same reports whether two readings are of one card with the same content.
func (p Part) same(q Part) bool {
	if p.Serial != q.Serial || p.Firmware != q.Firmware || p.Off != q.Off || p.Tries != q.Tries ||
		!bytes.Equal(p.FactoryCertificate, q.FactoryCertificate) {
		return false
	}
	for i, k := range p.Keys {
		o := q.Keys[i]
		if k.Slot != o.Slot || k.Origin != o.Origin || k.Fingerprint != o.Fingerprint || !k.Created.Equal(o.Created) ||
			!sameKey(k.Public, o.Public) {
			return false
		}
	}
	return true
}

var (
	// ErrPartChanged marks a card that is not as the person saw it: a key, a counter, the certificate of the factory or the
	// serial number differs, or nothing was handed over. Nothing was sent that changes the card.
	ErrPartChanged = errors.New("daycard: the card is not as it was shown, and nothing was changed on it")
	// ErrKeyNotReported marks a card that does not say of each place whether it holds a key. Nothing was sent that changes
	// the card.
	ErrKeyNotReported = errors.New("daycard: the card does not say of every place whether it holds a key")
	// ErrResetBlocked marks a card whose device information says that the reset of a part is blocked.
	ErrResetBlocked = errors.New("daycard: the card says that the reset of one of its parts is blocked")
	// ErrConfigurationLock marks a card with a configuration lock.
	ErrConfigurationLock = errors.New("daycard: a configuration lock is set on the card")
	// ErrFIPSCard marks a card of the FIPS series.
	ErrFIPSCard = errors.New("daycard: the card is one of the FIPS series")
	// ErrTryNotCounted marks a wrong value after which the counter of the PIN did not go down. The work stopped there.
	ErrTryNotCounted = errors.New("daycard: the card did not count a wrong value, and the work stopped")
	// ErrStoppedEarly marks a context that ended before both PINs were blocked. The error of the context is in the chain.
	ErrStoppedEarly = errors.New("daycard: the work was stopped before both PINs were blocked")
	// ErrResetUnchecked marks a reset that the card said it had done, after which the card could not be read.
	ErrResetUnchecked = errors.New("daycard: the card said that the GPG part was emptied, and reading it again failed")
	// ErrNotEmptied marks a card that said that it did the reset and that still shows a key, or no try of a PIN.
	ErrNotEmptied = errors.New("daycard: the card said that the GPG part was emptied, and it does not look so")
	// ErrFactoryKeyChanged marks a card that shows another certificate of the factory after the reset than before it.
	ErrFactoryKeyChanged = errors.New("daycard: the certificate of the factory is not the same after the reset")
)

// ResetSession is what a reset needs of an open session. It has no call that takes a PIN, or that makes or uses a key.
type ResetSession interface {
	Off() bool
	Identity() openpgpapp.Identity
	Firmware() (openpgpapp.Firmware, error)
	PINTries() (openpgpapp.PINTries, error)
	KeySlots() ([3]openpgpapp.KeySlot, error)
	PublicKey(openpgpapp.Slot) (openpgpapp.PublicKey, error)
	FactoryCertificate() ([]byte, error)
	SpendTry(openpgpapp.PINRef) error
	Renew() error
	Reopen() error
	Close() error
}

var _ ResetSession = (*openpgpapp.ResetSession)(nil)

// FactoryCheck is what became of the factory certificate in a reset.
type FactoryCheck int

// The answers. The zero value is that nobody knows, which is also so when the part was off before the reset.
const (
	FactoryNotCompared FactoryCheck = iota
	FactorySame
	FactoryChanged
)

// ResetResult is what a [Reset.Empty] did, whatever its error is.
type ResetResult struct {
	// State is what the part is now. PartUnknown asks the caller to open the card again and look.
	State PartState
	// Sent says that this work came to a command that changes the card, and the card may have got it. False means that
	// this work changed nothing, whatever State is.
	Sent bool
	// Part is the last reading, the one that State comes from, or the zero value when State is PartUnknown. In the middle of
	// the work only its tries were read again.
	Part Part
	// Factory says whether the certificate of the factory is the one of before.
	Factory FactoryCheck
}

// Reset is the work of emptying the GPG part of one card. Make it with [NewReset]. One call of [Reset.Empty] ends it,
// whatever that call returns. It is not for several goroutines.
type Reset struct {
	s      ResetSession
	info   mgmtapp.Info
	ended  bool
	closed bool
}

// NewReset returns the work with the card of a session. info and the session are of one [mgmtapp.OpenForReset], so of one
// card that was held all the time. It owns the session from here on: [Reset.Done] closes it. It sends nothing.
func NewReset(s ResetSession, info mgmtapp.Info) *Reset { return &Reset{s: s, info: info} }

// Look reads the GPG part, for the page that a person reads before they say yes. It sends reads only. It does not judge
// the card, and an error comes with the zero value, so that a part that was read by half is never shown.
func (c *Reset) Look() (Part, error) {
	if c.ended {
		return Part{}, ErrEnded
	}
	return c.read()
}

func (c *Reset) read() (Part, error) {
	f := c.info.Firmware
	p := Part{
		Serial:   c.info.Serial,
		Firmware: openpgpapp.Firmware{Major: int(f[0]), Minor: int(f[1]), Patch: int(f[2])},
	}
	if c.s.Off() {
		p.Off = true
		return p, nil
	}
	if p.Serial == 0 || c.s.Identity().Serial != p.Serial {
		return Part{}, fmt.Errorf("%w: its two applications name two cards", openpgpapp.ErrWrongSerial)
	}
	firmware, err := c.s.Firmware()
	if err != nil {
		return Part{}, err
	}
	if firmware != p.Firmware {
		return Part{}, fmt.Errorf("%w: its two applications name two versions of the firmware", openpgpapp.ErrUnexpectedData)
	}
	if p.Tries, err = c.s.PINTries(); err != nil {
		return Part{}, err
	}
	keys, err := c.s.KeySlots()
	if err != nil {
		return Part{}, err
	}
	for i, k := range keys {
		p.Keys[i].KeySlot = k
		if k.Origin != openpgpapp.KeyGenerated && k.Origin != openpgpapp.KeyImported {
			continue
		}
		public, err := c.s.PublicKey(k.Slot)
		if errors.Is(err, openpgpapp.ErrUnexpectedData) {
			continue // a key of a kind that the layer does not read, such as RSA
		}
		if err != nil {
			return Part{}, err
		}
		p.Keys[i].Public = public
	}
	if p.FactoryCertificate, err = c.s.FactoryCertificate(); err != nil {
		return Part{}, err
	}
	return p, nil
}

// permitted holds the card to what its device information says. Nothing is sent.
func (c *Reset) permitted() error {
	i := c.info
	firmware := openpgpapp.Firmware{Major: int(i.Firmware[0]), Minor: int(i.Firmware[1]), Patch: int(i.Firmware[2])}
	switch {
	case older(firmware, minFirmware):
		return fmt.Errorf("%w: it is %s, and the oldest allowed is %s", ErrFirmwareOld, firmware, minFirmware)
	case i.ResetBlocked != 0:
		return ErrResetBlocked
	case i.Locked:
		return ErrConfigurationLock
	case i.FIPSSeries || i.FIPSCapable != 0 || i.FIPSApproved != 0:
		return ErrFIPSCard
	}
	return nil
}

// Empty deletes everything in the GPG part of the card, when the part is still as seen, the reading that the person was
// shown. It also goes on with a reset that was cut: seen is then a reading of the card as the cut left it, and only the steps
// that are left are done.
//
// Before the first step it refuses, and the card is as it was: another serial number, a key, a counter or a certificate
// that differs ([ErrPartChanged]), a card that cannot be read, a place that is not reported ([ErrKeyNotReported]), firmware
// below 5.7.4 ([ErrFirmwareOld]), [ErrResetBlocked], [ErrConfigurationLock] and [ErrFIPSCard].
//
// Later errors: [ErrTryNotCounted], [openpgpapp.ErrSpentValueTaken], [ErrStoppedEarly], [ErrResetUnchecked],
// [ErrNotEmptied], [ErrFactoryKeyChanged], and the errors of the session. Nothing is sent a second time to repair a
// failure. The result is filled in with every error, and the caller reads it first: it says what the card holds now.
func (c *Reset) Empty(ctx context.Context, seen Part) (ResetResult, error) {
	if c.ended {
		return ResetResult{}, ErrEnded
	}
	c.ended = true
	var r ResetResult
	err := c.empty(ctx, seen, &r)
	r.State = r.Part.State()
	return r, err
}

// empty does the steps and keeps in r.Part the last thing that is known: the zero value while nobody knows.
func (c *Reset) empty(ctx context.Context, seen Part, r *ResetResult) error {
	now, err := c.read()
	if err != nil {
		return err
	}
	r.Part = now
	if err := c.permitted(); err != nil {
		return err
	}
	if seen.Serial == 0 || !now.same(seen) {
		return ErrPartChanged
	}
	if !now.Off {
		for _, k := range now.Keys {
			if k.Origin == openpgpapp.KeyNotReported {
				return ErrKeyNotReported
			}
		}
		for _, ref := range []openpgpapp.PINRef{openpgpapp.PINAdmin, openpgpapp.PINSignature} {
			if err := c.block(ctx, ref, r); err != nil {
				return err
			}
		}
	}
	// The one look at the context for a part that was blocked or off already. When this work sent a try, both PINs are
	// blocked by it now, and it does not stop any more.
	if !r.Sent {
		if err := stopped(ctx); err != nil {
			return err
		}
	}
	return c.renew(now, r)
}

// block spends the tries of one PIN until the counter is at zero.
func (c *Reset) block(ctx context.Context, ref openpgpapp.PINRef, r *ResetResult) error {
	for {
		before := r.Part.Tries
		if *counter(&before, ref) == 0 {
			return nil
		}
		if err := stopped(ctx); err != nil {
			return err
		}
		known := r.Part
		r.Part, r.Sent = Part{}, true // until the counter was read again nobody knows
		spent := c.s.SpendTry(ref)
		after, err := c.s.PINTries() // in a session that was lost this sends nothing
		if err != nil {
			if spent != nil {
				err = spent
			}
			return err
		}
		known.Tries = after
		r.Part = known
		if spent != nil {
			return spent
		}
		// Exactly the one counter goes down, and no other one moves.
		lower := *counter(&after, ref) < *counter(&before, ref)
		*counter(&before, ref), *counter(&after, ref) = 0, 0
		if !lower || before != after {
			return ErrTryNotCounted
		}
	}
}

// counter is the counter of a PIN.
func counter(t *openpgpapp.PINTries, ref openpgpapp.PINRef) *int {
	if ref == openpgpapp.PINAdmin {
		return &t.Admin
	}
	return &t.User
}

func stopped(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", ErrStoppedEarly, err)
	}
	return nil
}

// renew switches the part off and on again, and reads the card. before is the reading before the first step.
func (c *Reset) renew(before Part, r *ResetResult) error {
	known := r.Part
	r.Part, r.Sent = Part{}, true
	if err := c.s.Renew(); err != nil {
		r.Part = c.afterRefusal(known, err)
		return err
	}
	if err := c.s.Reopen(); err != nil {
		return fmt.Errorf("%w: %w", ErrResetUnchecked, err)
	}
	now, err := c.read()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrResetUnchecked, err)
	}
	r.Part = now
	if !before.Off && !now.Off {
		r.Factory = FactoryChanged
		if bytes.Equal(before.FactoryCertificate, now.FactoryCertificate) {
			r.Factory = FactorySame
		}
	}
	switch {
	case now.State() != PartEmpty:
		return ErrNotEmptied
	case r.Factory == FactoryChanged:
		return ErrFactoryKeyChanged
	}
	return nil
}

// afterRefusal is what is known of the part after a step of the reset that did not succeed. known is the reading before
// it. A lost answer leaves nothing known. When the card answered, it is asked again, with reads alone: after the
// termination it is opened anew, because an answer such as 6F00 does not say whether the activation was done, and
// otherwise its counters are read.
func (c *Reset) afterRefusal(known Part, err error) Part {
	var lost *openpgpapp.LostError
	if errors.As(err, &lost) {
		return Part{}
	}
	if c.s.Off() {
		if c.s.Reopen() != nil {
			return Part{}
		}
		now, err := c.read()
		if err != nil {
			return Part{}
		}
		return now
	}
	tries, err := c.s.PINTries()
	if err != nil {
		return Part{}
	}
	known.Tries = tries
	return known
}

// Done closes the session, which takes the power from the card and gives the reader back. It is safe to call twice and at
// any time.
func (c *Reset) Done() error {
	c.ended = true
	if c.closed {
		return nil
	}
	c.closed = true
	return c.s.Close()
}
