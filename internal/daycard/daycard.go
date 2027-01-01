package daycard

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// Session is what this package needs of an open session on the OpenPGP application of a card. It is the part of
// [openpgpapp.Session] that a ceremony uses.
type Session interface {
	Identity() openpgpapp.Identity
	Firmware() (openpgpapp.Firmware, error)
	PINTries() (openpgpapp.PINTries, error)
	KeySlots() ([3]openpgpapp.KeySlot, error)
	TouchSettings() ([3]openpgpapp.TouchSetting, error)
	PublicKey(openpgpapp.Slot) (openpgpapp.PublicKey, error)
	VerifyPIN(openpgpapp.PINRef, apdu.Secret, openpgpapp.PINOptions) error
	ChangeAdminPIN(old, replacement apdu.Secret, o openpgpapp.PINOptions) error
	GenerateKey(openpgpapp.Slot, openpgpapp.Algorithm, openpgpapp.GenerateOptions) (openpgpapp.PublicKey, error)
	WriteKeyMetadata(slot openpgpapp.Slot, fingerprint [20]byte, created time.Time, o openpgpapp.MetadataOptions) error
	SetTouch(openpgpapp.Slot, openpgpapp.TouchSetting, openpgpapp.TouchOptions) error
	Attest(openpgpapp.Slot) (openpgpapp.Attestation, error)
	Sign(digest []byte) ([]byte, error)
	Authenticate(digest []byte) ([]byte, error)
	Close() error
}

var _ Session = (*openpgpapp.Session)(nil)

// minFirmware is the oldest firmware that a card may have: the chain of an older one ends in another root of the
// maker (docs/reference/cards.md, "The attestation bundle").
var minFirmware = openpgpapp.Firmware{Major: 5, Minor: 7, Patch: 4}

// MinTries is the least number of tries that each PIN of a day-to-day card must have left before a ceremony
// (record 0005, rule 19). With two, one mistyped PIN does not stop the next run.
const MinTries = 2

// The PINs that a card leaves the factory with.
const (
	factoryUserPIN  = "123456"
	factoryAdminPIN = "12345678"
)

var (
	// ErrOrder marks a call that comes too early or a second time. Nothing was sent.
	ErrOrder = errors.New("daycard: the card is checked first, then unlocked, then given a key")
	// ErrEnded marks a call after a failure of Unlock, of Bear or of a signature, or after Done. Nothing was sent.
	ErrEnded = errors.New("daycard: the work with this card has ended: open it again and check it")
	// ErrFirmwareOld marks a card with a firmware below 5.7.4.
	ErrFirmwareOld = errors.New("daycard: the firmware of the card is too old")
	// ErrTriesLow marks a card with fewer than [MinTries] tries left for a PIN.
	ErrTriesLow = errors.New("daycard: too few tries of a PIN are left")
	// ErrFactoryPIN marks a PIN that is the one of the factory. It was not sent, so whether the card has it is
	// not known.
	ErrFactoryPIN = errors.New("daycard: a factory PIN is refused: set another one first")
	// ErrAdminPINRefused marks a refusal of [Card.Unlock] that is of the Admin PIN: the card took the user PIN and
	// refused the Admin PIN. [openpgpapp.ErrWrongPIN] is in the chain too.
	ErrAdminPINRefused = errors.New("daycard: the card refused the Admin PIN")
	// ErrTouchFixed marks a slot whose touch setting cannot be changed. No key was made.
	ErrTouchFixed = errors.New("daycard: the touch setting of the slot is fixed")
	// ErrSlotEmpty marks a birth that names a key to replace, in a slot that holds none. No key was made.
	ErrSlotEmpty = errors.New("daycard: the slot is empty, and a key to replace was named")
	// ErrOtherKey marks a slot that holds another public key than the one named to be replaced, whatever
	// fingerprint it shows. No key was made.
	ErrOtherKey = errors.New("daycard: the slot holds another key than the one named, and that key was not replaced")
	// ErrKeyUnreadable marks a slot with a key that cannot be read, such as an RSA key, so nobody can say which key
	// it is. No key was made.
	ErrKeyUnreadable = errors.New("daycard: the key in the slot cannot be read, and it was not replaced")
	// ErrNotTheNewKey marks a slot that does not show, after a birth, the key that was just made. Nothing was
	// written after the birth.
	ErrNotTheNewKey = errors.New("daycard: the slot does not show the key that was just made")
	// ErrNotBornHere marks a key that this [Card] did not make, or that a later birth replaced. Nothing was sent.
	ErrNotBornHere = errors.New("daycard: the card signs only with a key that it was given in this work")
	// ErrBadSignature marks a signature of the card that the public key does not verify. It is not returned.
	ErrBadSignature = errors.New("daycard: the signature of the card does not verify with the key")
	// ErrRefusedAfterPIN marks a signature that the card refused with 6600 or 6982 just after it took the PIN.
	// 6600 is the word of a touch that was not given. 6982 is also the word of a PIN that is no longer held as
	// verified. The status is in the chain.
	ErrRefusedAfterPIN = errors.New("daycard: the card took the PIN and then refused to sign")
)

// phase is how far the work with a card has come.
type phase int

const (
	fresh phase = iota
	checked
	unlocked
	ended
)

// Card is the work of one ceremony with one card. Make it with [New]. It is not for several goroutines.
type Card struct {
	s      Session
	phase  phase
	closed bool
	user   apdu.Secret
	born   [3]*ecdsa.PublicKey // the keys that this Card has made, in the order of the slots
}

// New returns the work with the card of a session. It owns the session from here on: [Card.Done] closes it. It
// sends nothing.
func New(s Session) *Card { return &Card{s: s} }

// Slot is what one slot of the card holds.
type Slot struct {
	openpgpapp.KeySlot
	// Touch is the touch setting of the slot.
	Touch openpgpapp.TouchSetting
	// Public is the public key of a signature or authentication slot, as read now. It is the zero value for a key of
	// a kind that the layer does not read, such as RSA, for an empty slot and for the decryption slot.
	Public openpgpapp.PublicKey
	// FingerprintMismatch says that the slot holds an ECDSA P-384 key and does not show the fingerprint of this key
	// with the time that it shows: a birth that was not finished, or metadata of another key. It is a fact and not
	// a fault. False says nothing about a key of another kind.
	FingerprintMismatch bool
}

// State is what a card says about itself. Each value is the card's own claim.
type State struct {
	Serial   openpgpapp.Serial
	Firmware openpgpapp.Firmware
	Tries    openpgpapp.PINTries
	// Slots are the slots in the order signature, decryption, authentication.
	Slots [3]Slot
}

// Check reads the card and compares it with what a ceremony asks for: the serial number is the expected one
// ([openpgpapp.ErrWrongSerial]), the firmware is at least 5.7.4 ([ErrFirmwareOld]) and each PIN has at least
// [MinTries] tries left ([ErrTriesLow]). It sends reads only, and it needs no PIN. It may be called again until the
// card is unlocked.
//
// What the slots hold is returned and not judged. A card with too few tries is returned in full with the error; with
// every other error the state holds what was read before it.
func (c *Card) Check(want openpgpapp.Serial) (State, error) {
	switch c.phase {
	case ended:
		return State{}, ErrEnded
	case unlocked:
		return State{}, ErrOrder
	}
	c.phase = fresh
	st, err := c.read(want)
	if err != nil {
		return st, err
	}
	if st.Tries.User < MinTries || st.Tries.Admin < MinTries {
		return st, fmt.Errorf("%w: %d of the user PIN and %d of the Admin PIN, and each needs %d",
			ErrTriesLow, st.Tries.User, st.Tries.Admin, MinTries)
	}
	c.phase = checked
	return st, nil
}

// identified is what [identify] needs of a session.
type identified interface {
	Identity() openpgpapp.Identity
	Firmware() (openpgpapp.Firmware, error)
	PINTries() (openpgpapp.PINTries, error)
}

// identify reads which card it is, its firmware and the tries of its PINs, and judges the first two. With an error
// the state holds what was read before it.
func identify(s identified, want openpgpapp.Serial) (SetupState, error) {
	st := SetupState{Serial: s.Identity().Serial}
	if want == 0 {
		return st, fmt.Errorf("%w: no card was named", openpgpapp.ErrBadSerial)
	}
	if st.Serial != want {
		return st, openpgpapp.ErrWrongSerial // no number in the text of an error: st holds the one of the card
	}
	var err error
	if st.Firmware, err = s.Firmware(); err != nil {
		return st, err
	}
	if older(st.Firmware, minFirmware) {
		return st, fmt.Errorf("%w: it is %s, and the oldest allowed is %s", ErrFirmwareOld, st.Firmware, minFirmware)
	}
	st.Tries, err = s.PINTries()
	return st, err
}

func (c *Card) read(want openpgpapp.Serial) (State, error) {
	id, err := identify(c.s, want)
	st := State{Serial: id.Serial, Firmware: id.Firmware, Tries: id.Tries}
	if err != nil {
		return st, err
	}
	keys, err := c.s.KeySlots()
	if err != nil {
		return st, err
	}
	touch, err := c.s.TouchSettings()
	if err != nil {
		return st, err
	}
	for i, k := range keys {
		st.Slots[i] = Slot{KeySlot: k, Touch: touch[i]}
		if !bears(k.Slot) || (k.Origin != openpgpapp.KeyGenerated && k.Origin != openpgpapp.KeyImported) {
			continue
		}
		public, err := c.s.PublicKey(k.Slot)
		if errors.Is(err, openpgpapp.ErrUnexpectedData) {
			continue // a key of a kind that the layer does not read, such as RSA
		}
		if err != nil {
			return st, err
		}
		st.Slots[i].Public = public
		if public.Algorithm != openpgpapp.ECDSAP384 {
			continue
		}
		key, err := point(public)
		if err != nil {
			return st, fmt.Errorf("the %s slot: %w", k.Slot, err)
		}
		// Without a time there is no fingerprint that could be right.
		own, err := fingerprintOf(key, k.Created)
		st.Slots[i].FingerprintMismatch = err != nil || own != k.Fingerprint
	}
	return st, nil
}

// Unlock verifies the user PIN and the Admin PIN, each once. A PIN that equals either of the two factory PINs is
// [ErrFactoryPIN] before anything is sent, so one factory PIN typed for the other is refused too. The last try of a
// PIN is never spent ([openpgpapp.ErrLastTry]), and a PIN that the card refuses is [openpgpapp.ErrWrongPIN]: one try
// is spent, and nothing is tried again.
//
// Both secrets belong to the card from the call on, whatever it returns, and the caller does not use them again.
// The Admin PIN is wiped when Unlock ends. After an error, and after a panic of the reader, the user PIN is wiped too
// and the card has ended. After a success the user PIN stays in memory until [Card.Done] or the next failure.
func (c *Card) Unlock(user, admin apdu.Secret) error {
	taken := false
	defer func() {
		admin.Wipe()
		if !taken {
			user.Wipe()
			c.end()
		}
	}()
	if err := c.unlock(user, admin); err != nil {
		return err
	}
	c.user, c.phase, taken = user, unlocked, true
	return nil
}

func (c *Card) unlock(user, admin apdu.Secret) error {
	switch c.phase {
	case ended:
		return ErrEnded
	case checked:
	default:
		return ErrOrder
	}
	for _, factory := range []string{factoryUserPIN, factoryAdminPIN} {
		if holds(user, factory) {
			return fmt.Errorf("%w: typed as the user PIN", ErrFactoryPIN)
		}
		if holds(admin, factory) {
			return fmt.Errorf("%w: typed as the Admin PIN", ErrFactoryPIN)
		}
	}
	if err := c.s.VerifyPIN(openpgpapp.PINSignature, user, openpgpapp.PINOptions{}); err != nil {
		return err
	}
	err := c.s.VerifyPIN(openpgpapp.PINAdmin, admin, openpgpapp.PINOptions{})
	if errors.Is(err, openpgpapp.ErrWrongPIN) {
		left := -1
		if t, e := c.s.PINTries(); e == nil {
			left = t.Admin
		}
		return &WrongPINError{Left: left, reason: ErrAdminPINRefused, cause: err}
	}
	return err
}

// Done wipes the PINs and closes the session, which takes the power from the card and so ends its verifications. It
// is safe to call twice and at any time.
func (c *Card) Done() error {
	c.end()
	if c.closed {
		return nil
	}
	c.closed = true
	return c.s.Close()
}

func (c *Card) end() {
	c.user.Wipe()
	c.phase = ended
}

// holds reports whether a secret is the given text.
func holds(s apdu.Secret, text string) (same bool) {
	s.Use(func(b []byte) { same = subtle.ConstantTimeCompare(b, []byte(text)) == 1 })
	return same
}

// older reports whether a version is below another one.
func older(v, floor openpgpapp.Firmware) bool {
	if v.Major != floor.Major {
		return v.Major < floor.Major
	}
	if v.Minor != floor.Minor {
		return v.Minor < floor.Minor
	}
	return v.Patch < floor.Patch
}

// bears reports whether this package makes a key in the slot.
func bears(s openpgpapp.Slot) bool {
	return s == openpgpapp.SlotSignature || s == openpgpapp.SlotAuthentication
}

// point reads a P-384 public key, and refuses one that is not on the curve.
func point(k openpgpapp.PublicKey) (*ecdsa.PublicKey, error) {
	public, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), k.Bytes)
	if err != nil {
		return nil, fmt.Errorf("daycard: the card gave no public key of ECDSA P-384: %w", err)
	}
	return public, nil
}

// fingerprintOf is the OpenPGP fingerprint of a key, as the card holds it.
func fingerprintOf(public *ecdsa.PublicKey, created time.Time) (fingerprint [20]byte, err error) {
	text, err := openpgp.Fingerprint(public, created)
	if err != nil {
		return fingerprint, err
	}
	if n, err := hex.Decode(fingerprint[:], []byte(text)); err != nil || n != len(fingerprint) {
		return fingerprint, fmt.Errorf("daycard: a fingerprint is not 20 bytes: %w", err)
	}
	return fingerprint, nil
}

// sameKey compares two public keys as a card gives them.
func sameKey(a, b openpgpapp.PublicKey) bool {
	return a.Algorithm == b.Algorithm && bytes.Equal(a.Bytes, b.Bytes)
}
