package daycard

import (
	"bytes"
	"context"
	"crypto/sha256"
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
//  1. Read the card, judge it again ([JudgeReset]) and compare it with what the person saw. Nothing was sent that changes it.
//  2. Spend the tries of the Admin PIN, one by one, and read the counter after each. No more are sent than it showed.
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
//	state             how a reset leaves it          do the keys, when there are any, still work?
//	PartWorking       before the first blocked PIN   yes, and a right PIN gives its tries back
//	PartAdminBlocked  a cut between the two PINs     yes, with the user PIN; nobody can change the keys any more
//	PartUserBlocked   never; somebody else did it    not until the Admin PIN, or a reset code, unblocks the user PIN
//	PartBothBlocked   a cut before the termination   not until a reset code unblocks the user PIN; without one, never again
//	PartOff           a cut before the activation    no, and nothing is left to lose ([Part.Unread] is the one doubt)
//	PartEmpty         the reset is done              there are none
//	PartUnknown       an answer was lost             nobody knows: open the card again and read it
//
// A reset code is one that was set before and has tries left ([openpgpapp.PINTries]). Its holder can unblock the user PIN
// in PartAdminBlocked too, when that PIN is blocked later. A state alone says nothing about keys and reset codes:
// [Part.Words] does.
//
// From each state a later [Reset.Empty] goes on with the steps that are left, and nothing else of this package takes a card
// out of PartAdminBlocked or PartBothBlocked. PartOff with [Part.Unread] is the exception: [Reset.SwitchOn] is the one act
// for it. To leave the card as it is stays possible in every state.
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

// String says the state in words, without a word about keys that the state does not know of.
func (s PartState) String() string {
	switch s {
	case PartWorking:
		return "no PIN is blocked"
	case PartAdminBlocked:
		return "the Admin PIN is blocked, and the user PIN is not"
	case PartUserBlocked:
		return "the user PIN is blocked, and the Admin PIN is not"
	case PartBothBlocked:
		return "the Admin PIN and the user PIN are blocked"
	case PartOff:
		return "the GPG part is switched off and not yet on again"
	case PartEmpty:
		return "the GPG part holds no key"
	}
	return "it is unknown what the GPG part holds"
}

// PartKey is one key place of the GPG part.
type PartKey struct {
	openpgpapp.KeySlot
	// Attributes are the algorithm attributes of the place, as the card gives them, and Digest is the SHA-256 of the whole
	// answer with its public key. They are there for a key of every kind, and zero for an empty place. A key that was made
	// anew has another digest, also when the old fingerprint and time still stand beside it.
	Attributes []byte
	Digest     [sha256.Size]byte
	// Public is the public key when it is of a kind that the layer knows, and the zero value for any other, such as RSA or
	// P-256.
	Public openpgpapp.PublicKey
}

// Part is the GPG part of one card, as it was read: what a person is shown before a reset, and what the card is held to
// just before the first step. Make it with [Reset.Look].
type Part struct {
	Serial   openpgpapp.Serial
	Firmware openpgpapp.Firmware
	// Off says that the part is switched off. A card then says nothing else, and the members below are zero.
	Off bool
	// Unread says, of a part with Off, that the card did not say so in its own words: it only refused the selection or the
	// first read. Its keys are then not called gone ([openpgpapp.ResetSession.OffByRead]), and [Reset.SwitchOn] is the one
	// act for it.
	Unread bool
	Tries  openpgpapp.PINTries
	// Renewable says that the card says that the part can be switched off and on again, which the last step needs.
	Renewable bool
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

// Words says which PINs are blocked, and what that means for the keys: whether any is there, and whether they work, also by
// way of a reset code. It is true in every state. It names no card.
func (p Part) Words() string {
	state := p.State()
	switch {
	case state == PartUnknown || state == PartEmpty:
		return state.String()
	case state == PartOff && p.Unread:
		return "the GPG part answers as if it is switched off; ritueel could not read whether its keys are still there"
	case state == PartOff:
		return state.String() + "; its keys are gone"
	}
	some, unsaid := false, false
	for _, k := range p.Keys {
		some = some || k.Origin == openpgpapp.KeyGenerated || k.Origin == openpgpapp.KeyImported
		unsaid = unsaid || k.Origin == openpgpapp.KeyNotReported
	}
	code := p.Tries.ResetCode > 0
	keys := ""
	switch {
	case !some && unsaid:
		keys = "the card does not say whether a key is there"
	case !some:
		keys = "no key is there"
	case state == PartWorking:
		keys = "the keys work with the user PIN"
	case state == PartAdminBlocked && code:
		keys = "the keys still work with the user PIN, and the reset code can unblock that PIN later"
	case state == PartAdminBlocked:
		keys = "the keys still work with the user PIN, and nothing can unblock that PIN later"
	case state == PartUserBlocked && code:
		keys = "the keys do not work until the Admin PIN or the reset code unblocks the user PIN"
	case state == PartUserBlocked:
		keys = "the keys do not work until the Admin PIN unblocks the user PIN"
	case code:
		keys = "the keys do not work until the reset code unblocks the user PIN"
	default:
		keys = "the keys can never be used again"
	}
	return state.String() + "; " + keys
}

// same reports whether two readings are of one card with the same content.
func (p Part) same(q Part) bool {
	if p.Serial != q.Serial || p.Firmware != q.Firmware || p.Off != q.Off || p.Unread != q.Unread || p.Tries != q.Tries || p.Renewable != q.Renewable ||
		!bytes.Equal(p.FactoryCertificate, q.FactoryCertificate) {
		return false
	}
	for i, k := range p.Keys {
		o := q.Keys[i]
		if k.Slot != o.Slot || k.Origin != o.Origin || k.Fingerprint != o.Fingerprint || !k.Created.Equal(o.Created) ||
			!bytes.Equal(k.Attributes, o.Attributes) || k.Digest != o.Digest || !sameKey(k.Public, o.Public) {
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
	// ErrFactsNotReported marks a card that leaves out of its device information whether it is one of the FIPS series, or
	// whether the reset of a part is blocked. That is not taken for a no.
	ErrFactsNotReported = errors.New("daycard: the card does not say whether it is one of the FIPS series, or whether a reset is blocked")
	// ErrNotRenewable marks a card that does not say that its GPG part can be switched off and on again. Blocked PINs would
	// stay blocked on it for ever.
	ErrNotRenewable = errors.New("daycard: the card does not say that its GPG part can be switched off and on again")
	// ErrTryNotCounted marks a wrong value after which the counters are not what they have to be: the counter of the PIN did
	// not go down, or another one moved. The work stopped there.
	ErrTryNotCounted = errors.New("daycard: after a wrong value the counters of the card are not what they have to be, and the work stopped")
	// ErrStoppedEarly marks a context that ended before the last try was spent, or, on a card that had none left, before the
	// part was switched off and on. The text says which PINs are blocked, and the error of the context is in the chain.
	ErrStoppedEarly = errors.New("daycard: the work was stopped before the GPG part was emptied")
	// ErrResetUnchecked marks a reset that the card said it had done, after which the card could not be read.
	ErrResetUnchecked = errors.New("daycard: the card said that it did the last step, and reading it again failed")
	// ErrNotEmptied marks a card that said that it did the reset and that still shows a key, or no try of a PIN.
	ErrNotEmptied = errors.New("daycard: the card said that the GPG part was emptied, and it does not look so")
	// ErrFactoryKeyChanged marks a card that shows another certificate of the factory after the reset than before it.
	ErrFactoryKeyChanged = errors.New("daycard: the certificate of the factory is not the same after the reset")
	// ErrOnlySwitchOn marks a [Reset.Empty] of a part that only answers as if it is switched off ([Part.Unread]). Nobody
	// knows its keys, so there is no yes to their deletion. Nothing was sent, and [Reset.SwitchOn] is the act for it.
	ErrOnlySwitchOn = errors.New("daycard: the GPG part answers as if it is switched off, and it can only be switched on")
	// ErrNotOff marks a [Reset.SwitchOn] of a part that is not switched off. Nothing was sent.
	ErrNotOff = errors.New("daycard: the GPG part is not switched off")
	// ErrStillOff marks a part that answers as if it is switched off after a [Reset.SwitchOn] too.
	ErrStillOff = errors.New("daycard: the GPG part was switched on, and it still answers as if it is switched off")
)

// ResetSession is what a reset needs of an open session. It has no call that takes a PIN, or that makes or uses a key.
type ResetSession interface {
	Off() bool
	OffByRead() bool
	Identity() openpgpapp.Identity
	Firmware() (openpgpapp.Firmware, error)
	PINTries() (openpgpapp.PINTries, error)
	KeySlots() ([3]openpgpapp.KeySlot, error)
	Key(openpgpapp.Slot) (openpgpapp.KeyRecord, error)
	CanRenew() (bool, error)
	FactoryCertificate() ([]byte, error)
	SpendTry(openpgpapp.PINRef) error
	Renew() error
	SwitchOn() error
	Reopen() error
	Close() error
}

var _ ResetSession = (*openpgpapp.ResetSession)(nil)

// FactoryCheck is what became of the factory certificate in a reset.
type FactoryCheck int

// The answers. The zero value is that nobody knows, which is also so when the part was off before the reset, and when the
// card gave no certificate before and none after it.
const (
	FactoryNotCompared FactoryCheck = iota
	FactorySame
	FactoryChanged
)

// ResetResult is what a [Reset.Empty] or a [Reset.SwitchOn] did, whatever its error is.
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

// Reset is the work of emptying the GPG part of one card, or of switching it on. Make it with [NewReset]. One call of
// [Reset.Empty] or of [Reset.SwitchOn] ends it, whatever that call returns. It is not for several goroutines.
type Reset struct {
	s      ResetSession
	info   mgmtapp.Info
	ended  bool
	closed bool
	// result is kept here, and not in Empty, and it is changed before each command that changes the card. So it is right
	// also when a panic ends Empty in the middle.
	result ResetResult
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
		p.Off, p.Unread = true, c.s.OffByRead()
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
		// A key that cannot be read cannot be compared, so the whole reading fails then.
		key, err := c.s.Key(k.Slot)
		if err != nil {
			return Part{}, err
		}
		p.Keys[i].Attributes = bytes.Clone(key.Attributes)
		p.Keys[i].Digest = sha256.Sum256(key.Answer)
		p.Keys[i].Public = key.Public
	}
	if p.Renewable, err = c.s.CanRenew(); err != nil {
		return Part{}, err
	}
	if p.FactoryCertificate, err = c.s.FactoryCertificate(); err != nil {
		return Part{}, err
	}
	return p, nil
}

// Judge says whether the card of this work may be emptied at all, from its device information and a reading of it
// ([JudgeReset]). A caller asks it after [Reset.Look] and before the person's yes. Nothing is sent.
func (c *Reset) Judge(p Part) error { return JudgeReset(c.info, p) }

// JudgeReset says whether a card with this device information and this GPG part may be emptied. Nil is yes. It sends
// nothing and looks at no person's yes. [Reset.Empty] asks it again with its own reading before the first step.
//
// A card of which something is not known is refused: [ErrFactsNotReported], [ErrNotRenewable] and [ErrKeyNotReported]. The
// other refusals are [ErrFirmwareOld], [ErrResetBlocked], [ErrConfigurationLock] and [ErrFIPSCard], and a part that is not
// of the card of info is [openpgpapp.ErrWrongSerial]. A part that is switched off gets every refusal of what the device
// information says, and none for what is not said: only the activation is left to send.
func JudgeReset(info mgmtapp.Info, p Part) error {
	firmware := openpgpapp.Firmware{Major: int(info.Firmware[0]), Minor: int(info.Firmware[1]), Patch: int(info.Firmware[2])}
	switch {
	case p.Serial == 0 || p.Serial != info.Serial:
		return openpgpapp.ErrWrongSerial
	case older(firmware, minFirmware):
		return fmt.Errorf("%w: it is %s, and the oldest allowed is %s", ErrFirmwareOld, firmware, minFirmware)
	case info.ResetBlocked != 0:
		return ErrResetBlocked
	case info.Locked:
		return ErrConfigurationLock
	case info.FIPSSeries || info.FIPSCapable != 0 || info.FIPSApproved != 0:
		return ErrFIPSCard
	case p.Off:
		return nil // only the activation is left, and a card that does not say these things is not left switched off for it
	case !info.HasFIPS || !info.HasResetBlocked:
		return ErrFactsNotReported
	case !p.Renewable:
		return ErrNotRenewable
	}
	for _, k := range p.Keys {
		if k.Origin == openpgpapp.KeyNotReported {
			return ErrKeyNotReported
		}
	}
	return nil
}

// Empty deletes everything in the GPG part of the card, when the part is still as seen, the reading that the person was
// shown. It also goes on with a reset that was cut: seen is then a reading of the card as the cut left it, and only the steps
// that are left are done.
//
// Before the first step it refuses, and the card is as it was: a card that cannot be read, every refusal of [JudgeReset],
// another serial number, a key, a counter or a certificate that differs ([ErrPartChanged]), and a part whose keys could
// not be read ([ErrOnlySwitchOn]).
//
// Later errors: [ErrTryNotCounted], [openpgpapp.ErrSpentValueTaken], [ErrStoppedEarly], [ErrResetUnchecked],
// [ErrNotEmptied], [ErrFactoryKeyChanged], and the errors of the session. Nothing is sent a second time to repair a
// failure. The result is filled in with every error, and the caller reads it first: it says what the card holds now.
//
// A second call sends nothing and gives the result of the first one again, with [ErrEnded].
func (c *Reset) Empty(ctx context.Context, seen Part) (ResetResult, error) {
	if c.ended {
		return c.Result(), ErrEnded
	}
	c.ended = true
	err := c.empty(ctx, seen, &c.result)
	return c.Result(), err
}

// SwitchOn switches a part on that is switched off, and nothing else: no try of a PIN and no termination goes to the card.
// It is the act for a part with [Part.Unread], whose keys nobody could read, and it asks for no deletion. By the
// specification the command changes nothing on a part that is in operation; that a YubiKey holds to it is not proven.
//
// It refuses what [Reset.Empty] refuses before its first step, and a part that is not switched off ([ErrNotOff]). A context
// that ended is looked at once, before the command.
//
// After a nil error the part was read again, and [ResetResult.Part] says what it holds: it can be empty, and it can hold
// keys. [ErrStillOff] is a part that gives the same answer as before. Every other error is as with [Reset.Empty].
func (c *Reset) SwitchOn(ctx context.Context, seen Part) (ResetResult, error) {
	if c.ended {
		return c.Result(), ErrEnded
	}
	c.ended = true
	err := c.switchOn(ctx, seen, &c.result)
	return c.Result(), err
}

func (c *Reset) switchOn(ctx context.Context, seen Part, r *ResetResult) error {
	now, err := c.asSeen(seen, r)
	switch {
	case err != nil:
		return err
	case !now.Off:
		return ErrNotOff
	}
	if err := stopped(ctx, now); err != nil {
		return err
	}
	r.Part, r.Sent = Part{}, true
	if err := c.s.SwitchOn(); err != nil {
		r.Part = c.afterRefusal(now, err)
		return err
	}
	if r.Part, err = c.readAgain(); err != nil {
		return err
	}
	if r.Part.Off {
		return ErrStillOff
	}
	return nil
}

// Result is what this work did until now, as [Reset.Empty] and [Reset.SwitchOn] return it. A caller that recovers from a
// panic of one of them reads it here: a command that was on its way then counts as sent, and the state is PartUnknown.
// Before them it says that nothing was sent. It sends nothing.
func (c *Reset) Result() ResetResult {
	r := c.result
	r.State = r.Part.State()
	return r
}

// asSeen reads the part before the first step, judges it and holds it to what the person saw.
func (c *Reset) asSeen(seen Part, r *ResetResult) (Part, error) {
	now, err := c.read()
	if err != nil {
		return Part{}, err
	}
	r.Part = now
	if err := c.Judge(now); err != nil {
		return Part{}, err
	}
	if seen.Serial == 0 || !now.same(seen) {
		return Part{}, ErrPartChanged
	}
	return now, nil
}

// empty does the steps and keeps in r.Part the last thing that is known: the zero value while nobody knows.
func (c *Reset) empty(ctx context.Context, seen Part, r *ResetResult) error {
	now, err := c.asSeen(seen, r)
	if err != nil {
		return err
	}
	if now.Unread {
		return ErrOnlySwitchOn
	}
	if !now.Off {
		for _, ref := range []openpgpapp.PINRef{openpgpapp.PINAdmin, openpgpapp.PINSignature} {
			if err := c.block(ctx, ref, r); err != nil {
				return err
			}
		}
	}
	// The one look at the context for a part that was blocked or off already. When this work sent a try, both PINs are
	// blocked by it now, and it does not stop any more.
	if !r.Sent {
		if err := stopped(ctx, now); err != nil {
			return err
		}
	}
	return c.renew(now, r)
}

// maxTries is the largest number that the counter of a PIN can have: a card gives it in one byte.
const maxTries = 255

// block spends the tries of one PIN until the counter is at zero. It never sends more tries than the counter showed at the
// start, and never more than maxTries, whatever the card answers.
func (c *Reset) block(ctx context.Context, ref openpgpapp.PINRef, r *ResetResult) error {
	for range min(*counter(&r.Part.Tries, ref), maxTries) {
		before := r.Part.Tries
		if *counter(&before, ref) == 0 {
			return nil // it went down by more than one
		}
		if err := stopped(ctx, r.Part); err != nil {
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
	if *counter(&r.Part.Tries, ref) != 0 {
		return ErrTryNotCounted
	}
	return nil
}

// counter is the counter of a PIN.
func counter(t *openpgpapp.PINTries, ref openpgpapp.PINRef) *int {
	if ref == openpgpapp.PINAdmin {
		return &t.Admin
	}
	return &t.User
}

// stopped looks at the context. p is the card as it is now.
func stopped(ctx context.Context, p Part) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w (%s): %w", ErrStoppedEarly, p.Words(), err)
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
	now, err := c.readAgain()
	if err != nil {
		return err
	}
	r.Part = now
	if !before.Off && !now.Off && (before.FactoryCertificate != nil || now.FactoryCertificate != nil) {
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

// readAgain opens the card again and reads the part, after the last command.
func (c *Reset) readAgain() (Part, error) {
	if err := c.s.Reopen(); err != nil {
		return Part{}, fmt.Errorf("%w: %w", ErrResetUnchecked, err)
	}
	p, err := c.read()
	if err != nil {
		return Part{}, fmt.Errorf("%w: %w", ErrResetUnchecked, err)
	}
	return p, nil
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
