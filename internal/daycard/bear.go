package daycard

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"math"
	"time"

	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// Birth says which key is made, and what is written beside it.
type Birth struct {
	// Slot is the signature or the authentication slot.
	Slot openpgpapp.Slot
	// Created is the creation time of the OpenPGP key: whole seconds, from 1970 to 2106.
	Created time.Time
	// Touch is off, on or cached. A fixed setting cannot be undone and is refused.
	Touch openpgpapp.TouchSetting
	// Replaces names the key in the slot that may be destroyed. Nil takes an empty slot only.
	Replaces *Replaced
	// Born is called once, as soon as the card has given the public key and before anything else is sent. The
	// caller writes its journal line. That line means "born, not yet confirmed": the slot is read again only after
	// it. The fingerprint is the one of the OpenPGP key, version 4, for the time in Created, and it is what is
	// written to the card later. An error stops the work, and the key stays on the card.
	Born func(public *ecdsa.PublicKey, fingerprint [20]byte) error
}

// Replaced names a key that a birth destroys. The fingerprint alone does not say which key a slot holds: after a
// birth that was not finished, a new key can stand under the fingerprint of the old one. So the public key is named
// too, by exactly one of the two members below.
type Replaced struct {
	// Fingerprint is what the slot shows now. All zeros is a key that shows none.
	Fingerprint [20]byte
	// Public is the public key that the caller expects in the slot. It must come from the journal or the bundle,
	// never from [Card.Check]: what was just read from the card always agrees with the card.
	Public openpgpapp.PublicKey
	// DestroyKeyInNoJournal is for the one case in which no journal and no bundle has the key: the answer to its
	// generation was lost, so the caller was never told of it. Setting it says that the caller has looked, that
	// the key is in none of them, and that it may be destroyed for good. It holds the key as [Card.Check] read it
	// now, and Public stays unset.
	DestroyKeyInNoJournal *openpgpapp.PublicKey
}

// expected is the public key that is named, and false unless exactly one is.
func (r *Replaced) expected() (openpgpapp.PublicKey, bool) {
	named := func(k openpgpapp.PublicKey) bool { return k.Algorithm != 0 && len(k.Bytes) != 0 }
	if lost := r.DestroyKeyInNoJournal; lost != nil {
		return *lost, named(*lost) && r.Public.Algorithm == 0 && len(r.Public.Bytes) == 0
	}
	return r.Public, named(r.Public)
}

// Key is a key that was made on the card.
type Key struct {
	Slot        openpgpapp.Slot
	Public      *ecdsa.PublicKey
	Fingerprint [20]byte
	// Attestation is the evidence as the card gave it. Nobody has verified it yet.
	Attestation openpgpapp.Attestation
}

// Left is what a slot may hold after a stop.
type Left int

// The states. The zero value is the one that claims least.
const (
	// LeftUnsure: the slot may hold the key that it held, a new key that the caller was not told of, or none.
	LeftUnsure Left = iota
	// LeftUnchanged: nothing was written to this slot. Another slot may have a new key from an earlier birth.
	LeftUnchanged
	// LeftUnfinished: a new key was made and the caller was told of it. Its fingerprint, creation time or touch
	// setting may be missing, or be those of the key that it replaced, and the key may not have been confirmed.
	LeftUnfinished
	// LeftUnattested: the slot holds a new key with its fingerprint, creation time and touch setting, and its
	// evidence was not read.
	LeftUnattested
	// LeftAnotherKey: a new key was made and the caller was told of it, and the slot shows another key than that
	// one, or none. Nothing was written after the birth.
	LeftAnotherKey
)

// String is the state in words.
func (l Left) String() string {
	switch l {
	case LeftUnsure:
		return "the slot may hold the key that it held, a new key that is in no journal, or none"
	case LeftUnchanged:
		return "nothing was written to this slot"
	case LeftUnfinished:
		return "a new key was made in the slot, and its fingerprint, creation time or touch setting may be missing or be those of the key that it replaced"
	case LeftUnattested:
		return "the slot holds a new key with its fingerprint, creation time and touch setting, and its evidence was not read"
	case LeftAnotherKey:
		return "the slot shows another key than the one just made, or none"
	}
	return fmt.Sprintf("left(%d)", int(l))
}

// StopError is the error of [Card.Bear]. It says what the slot may hold now; errors.Is and errors.As find the cause.
type StopError struct {
	Slot openpgpapp.Slot
	Left Left
	Err  error
}

// Error names the slot, what it may hold and the cause.
func (e *StopError) Error() string {
	return fmt.Sprintf("daycard: %s key: %s: %v", e.Slot, e.Left, e.Err)
}

// Unwrap gives the cause.
func (e *StopError) Unwrap() error { return e.Err }

// Bear makes one ECDSA P-384 key on the card. The steps are: hold the slot to what the caller named; generate; call
// [Birth.Born] with the public key and its fingerprint; read the slot again and hold it to the key that was just
// made; write the fingerprint and the creation time; write the touch setting; read the attestation. The attestation
// comes last, so that it can state the rest.
//
// A slot that holds a key is [openpgpapp.ErrSlotOccupied] unless [Birth.Replaces] names the fingerprint that it
// shows. Its public key is read just before the birth: another one than the caller named is [ErrOtherKey], and one
// that cannot be read is [ErrKeyUnreadable]. A key named for an empty slot is [ErrSlotEmpty]. A fixed touch setting
// is [ErrTouchFixed]. In each of these cases no key is made and none is destroyed.
//
// Every error is a [*StopError] and ends the card, except [ErrOrder] and [ErrEnded], which sent nothing.
func (c *Card) Bear(b Birth) (Key, error) {
	switch c.phase {
	case ended:
		return Key{}, ErrEnded
	case unlocked:
	default:
		return Key{}, ErrOrder
	}
	k, left, err := c.bear(b)
	if err != nil {
		c.end()
		return Key{}, &StopError{Slot: b.Slot, Left: left, Err: err}
	}
	c.born[b.Slot-openpgpapp.SlotSignature] = k.Public
	return k, nil
}

func (c *Card) bear(b Birth) (Key, Left, error) {
	if err := b.check(); err != nil {
		return Key{}, LeftUnchanged, err
	}
	before, err := c.replaceable(b)
	if err != nil {
		return Key{}, LeftUnchanged, err
	}
	var overwrite *[20]byte
	if b.Replaces != nil {
		overwrite = &before.Fingerprint
	}
	made, err := c.s.GenerateKey(b.Slot, openpgpapp.ECDSAP384, openpgpapp.GenerateOptions{Overwrite: overwrite})
	if err != nil {
		if errors.Is(err, openpgpapp.ErrSlotOccupied) || errors.Is(err, openpgpapp.ErrSlotUnknown) {
			return Key{}, LeftUnchanged, err
		}
		return Key{}, LeftUnsure, err
	}
	public, err := point(made)
	if err != nil {
		return Key{}, LeftUnsure, err
	}
	fingerprint, err := fingerprintOf(public, b.Created)
	if err != nil {
		return Key{}, LeftUnsure, err
	}
	// Nothing is sent between the birth and this call, so that no failure of the card can lose the key.
	if err := b.Born(public, fingerprint); err != nil {
		return Key{}, LeftUnfinished, fmt.Errorf("the new key was not taken into the journal: %w", err)
	}

	shows, left, err := c.confirm(b.Slot, made, before.Fingerprint)
	if err != nil {
		return Key{}, left, err
	}
	if err := c.s.WriteKeyMetadata(b.Slot, fingerprint, b.Created, openpgpapp.MetadataOptions{Replaces: shows}); err != nil {
		if errors.Is(err, openpgpapp.ErrOtherFingerprint) {
			return Key{}, LeftAnotherKey, err
		}
		return Key{}, LeftUnfinished, err
	}
	if err := c.s.SetTouch(b.Slot, b.Touch, openpgpapp.TouchOptions{}); err != nil {
		return Key{}, LeftUnfinished, err
	}

	// A card can be set to forget this verification after a signature, and the caller may have signed since.
	if err := c.s.VerifyPIN(openpgpapp.PINSignature, c.user, openpgpapp.PINOptions{}); err != nil {
		return Key{}, LeftUnattested, err
	}
	evidence, err := c.s.Attest(b.Slot)
	if err != nil {
		return Key{}, LeftUnattested, err
	}
	return Key{Slot: b.Slot, Public: public, Fingerprint: fingerprint, Attestation: evidence}, LeftUnattested, nil
}

// check refuses what would fail only after the key is made.
func (b Birth) check() error {
	bad := func(what string) error { return fmt.Errorf("%w: %s", openpgpapp.ErrBadArgument, what) }
	at := b.Created.Unix()
	switch {
	case !bears(b.Slot):
		return bad("a key is made in the signature or the authentication slot only")
	case at < 1 || at > math.MaxUint32 || b.Created.Nanosecond() != 0:
		return bad("a creation time that the card cannot hold")
	case b.Touch != openpgpapp.TouchOff && b.Touch != openpgpapp.TouchOn && b.Touch != openpgpapp.TouchCached:
		return bad("a touch setting is off, on or cached")
	case b.Born == nil:
		return bad("nobody takes the new key into a journal")
	}
	if b.Replaces != nil {
		if _, ok := b.Replaces.expected(); !ok {
			return bad("a key to replace is named by its public key, in one of the two members and not in both")
		}
	}
	return nil
}

// replaceable reads the slot and holds it to what the caller named. It writes nothing. The public key is read last,
// just before the generation.
func (c *Card) replaceable(b Birth) (openpgpapp.KeySlot, error) {
	before, err := c.slot(b.Slot)
	if err != nil {
		return before, err
	}
	switch {
	case before.Origin == openpgpapp.KeyNotReported:
		return before, openpgpapp.ErrSlotUnknown
	case before.Origin == openpgpapp.KeyAbsent && b.Replaces != nil:
		return before, ErrSlotEmpty
	case before.Origin == openpgpapp.KeyAbsent:
	case b.Replaces == nil:
		return before, fmt.Errorf("%w: none was named to be replaced", openpgpapp.ErrSlotOccupied)
	case b.Replaces.Fingerprint != before.Fingerprint:
		return before, fmt.Errorf("%w: it shows another fingerprint than the one named", openpgpapp.ErrSlotOccupied)
	}
	// After the birth it would be too late: the key would stay with a setting that nobody asked for.
	touch, err := c.s.TouchSettings()
	if err != nil {
		return before, err
	}
	switch touch[b.Slot-openpgpapp.SlotSignature] {
	case openpgpapp.TouchOff, openpgpapp.TouchOn, openpgpapp.TouchCached:
	case openpgpapp.TouchNotReported:
		return before, fmt.Errorf("%w: the card does not report its touch setting", openpgpapp.ErrUnexpectedData)
	default:
		return before, ErrTouchFixed
	}
	if b.Replaces == nil {
		return before, nil
	}
	held, err := c.s.PublicKey(b.Slot)
	if errors.Is(err, openpgpapp.ErrUnexpectedData) {
		return before, fmt.Errorf("%w: %w", ErrKeyUnreadable, err)
	}
	if err != nil {
		return before, err
	}
	if want, _ := b.Replaces.expected(); !sameKey(held, want) {
		return before, ErrOtherKey
	}
	return before, nil
}

// confirm holds the slot to the key that was just made, before anything is written beside it. It returns the
// fingerprint that the slot shows: none, or still the one from before the birth. With an error it says what is left:
// a read that fails leaves the key unconfirmed, and a read that shows another key is its own state.
func (c *Card) confirm(slot openpgpapp.Slot, made openpgpapp.PublicKey, before [20]byte) (shows [20]byte, left Left, err error) {
	read, err := c.s.PublicKey(slot)
	if err != nil {
		return shows, LeftUnfinished, err
	}
	if !sameKey(read, made) {
		return shows, LeftAnotherKey, ErrNotTheNewKey
	}
	now, err := c.slot(slot)
	if err != nil {
		return shows, LeftUnfinished, err
	}
	if now.Origin != openpgpapp.KeyGenerated || (now.HasFingerprint() && now.Fingerprint != before) {
		return shows, LeftAnotherKey, fmt.Errorf("%w: its origin or its fingerprint is of another one", ErrNotTheNewKey)
	}
	return now.Fingerprint, LeftUnfinished, nil
}

// slot reads what one slot holds.
func (c *Card) slot(s openpgpapp.Slot) (openpgpapp.KeySlot, error) {
	keys, err := c.s.KeySlots()
	if err != nil {
		return openpgpapp.KeySlot{}, err
	}
	return keys[s-openpgpapp.SlotSignature], nil
}
