package daycard

import (
	"bytes"
	"crypto/ecdh"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// x25519Len is the length of an X25519 key, private or public.
const x25519Len = 32

var (
	// ErrOtherPrivateKey marks a private key that is not the one of the public key that was named. Nothing was sent.
	ErrOtherPrivateKey = errors.New("daycard: the private key is not the one of the public key that was named")
	// ErrTouchLost marks a touch setting that the card does not keep, although it was written again. A key in the
	// decryption slot may then decrypt without a touch.
	ErrTouchLost = errors.New("daycard: the card does not keep the touch setting of the decryption slot")
)

// LoadSession is what a load needs of an open session: a [Session] that can also load a decryption key.
type LoadSession interface {
	Session
	LoadDecryptionKey(private apdu.Secret, o openpgpapp.LoadOptions) (openpgpapp.PublicKey, error)
}

var _ LoadSession = (*openpgpapp.Session)(nil)

// LoadKey says which encryption key a card gets, and what is written beside it.
type LoadKey struct {
	// Public is the X25519 public key, 32 bytes as RFC 7748 writes it. It comes from the certificate of the bundle.
	Public []byte
	// Fingerprint and Created are those of the OpenPGP subkey.
	Fingerprint [20]byte
	Created     time.Time
	// Touch is on or cached. A load never turns the touch off, and never fixes it.
	Touch openpgpapp.TouchSetting
	// Replaces are the public keys of earlier encryption subkeys that may be overwritten, 32 bytes each. Nil names
	// none. They come from the certificate of the bundle, never from the card.
	Replaces [][]byte
}

// DecryptionHolds says what the decryption slot holds, compared with a [LoadKey]. The public key alone decides.
type DecryptionHolds int

// The answers. The zero value claims least.
const (
	// DecryptionOther: a key that the caller did not name, one that cannot be read, or nothing is known. A load
	// writes nothing.
	DecryptionOther DecryptionHolds = iota
	// DecryptionEmpty: no key. The key is loaded.
	DecryptionEmpty
	// DecryptionWanted: the key that is wanted. It is not sent, and only what differs beside it is written.
	DecryptionWanted
	// DecryptionReplaced: one of the keys that the caller named to be replaced. It is overwritten.
	DecryptionReplaced
)

// LoadState is what a card says about itself before a load. Each value is the card's own claim.
type LoadState struct {
	Serial   openpgpapp.Serial
	Firmware openpgpapp.Firmware
	Tries    openpgpapp.PINTries
	// Slot is the decryption slot, and Touch its touch setting.
	Slot  openpgpapp.KeySlot
	Touch openpgpapp.TouchSetting
	Holds DecryptionHolds
	// Replaced is the place in [LoadKey.Replaces] of the key that the slot holds, when Holds is
	// [DecryptionReplaced].
	Replaced int
}

// LoadLeft is what a card may hold after a load that stopped.
type LoadLeft int

// The states. The zero value is the one that claims least.
const (
	// LoadUnsure: the decryption slot may hold the key that it held, the new key or none.
	LoadUnsure LoadLeft = iota
	// LoadNothingWritten: nothing was written to the card.
	LoadNothingWritten
	// LoadKeyKept: the slot holds what it held, and its touch setting may have changed.
	LoadKeyKept
	// LoadUnfinished: the slot holds the new key, and what is written beside it was not confirmed.
	LoadUnfinished
)

// String is the state in words.
func (l LoadLeft) String() string {
	switch l {
	case LoadUnsure:
		return "the decryption slot may hold the key that it held, the new key or none, and the touch setting may be off: " +
			"running the load again sets it"
	case LoadNothingWritten:
		return "nothing was written to the card"
	case LoadKeyKept:
		return "the decryption slot holds what it held, and its touch setting may have changed"
	case LoadUnfinished:
		return "the new key is on the card, and its fingerprint, creation time or touch setting was not confirmed"
	}
	return fmt.Sprintf("left(%d)", int(l))
}

// LoadStopError is the error of [Loader.Load]. It says what the card may hold now; errors.Is and errors.As find the
// cause.
type LoadStopError struct {
	Left LoadLeft
	Err  error
}

// Error says what the card may hold and names the cause.
func (e *LoadStopError) Error() string {
	return fmt.Sprintf("daycard: the load of the decryption key: %s: %v", e.Left, e.Err)
}

// Unwrap gives the cause.
func (e *LoadStopError) Unwrap() error { return e.Err }

// Loader is the work of loading one encryption key onto one card. Make it with [NewLoader]. One call of
// [Loader.Load] ends it, whatever that call returns, so that no PIN is sent again. It is not for several goroutines.
type Loader struct {
	s      LoadSession
	phase  phase
	closed bool
	key    LoadKey
	// held is what [Loader.Check] found in the decryption slot.
	held LoadState
	// replaced is the place in key.Replaces of the key that [Loader.slot] last found.
	replaced int
}

// NewLoader returns the work with the card of a session. It owns the session from here on: [Loader.Done] closes it.
// It sends nothing.
func NewLoader(s LoadSession) *Loader { return &Loader{s: s} }

// Check reads the card and holds it to the load of the key: the serial number is the expected one
// ([openpgpapp.ErrWrongSerial]), the firmware is at least 5.7.4 ([ErrFirmwareOld]), the Admin PIN has at least
// [MinTries] tries left ([ErrTriesLow]), the decryption slot is empty, holds the wanted key or holds the key to be
// replaced ([openpgpapp.ErrSlotOccupied]), and its touch setting is not fixed ([ErrTouchFixed]). It sends reads
// only, and no PIN. It may be called again until [Loader.Load].
//
// With an error the state holds what was read before it.
func (l *Loader) Check(want openpgpapp.Serial, key LoadKey) (LoadState, error) {
	if l.phase == ended {
		return LoadState{}, ErrEnded
	}
	l.phase = fresh
	if err := key.check(); err != nil {
		return LoadState{}, err
	}
	key.Public, key.Replaces = bytes.Clone(key.Public), slices.Clone(key.Replaces)
	for i := range key.Replaces {
		key.Replaces[i] = bytes.Clone(key.Replaces[i])
	}
	l.key, l.held = key, LoadState{}
	id, err := identify(l.s, want)
	st := LoadState{Serial: id.Serial, Firmware: id.Firmware, Tries: id.Tries}
	if err != nil {
		return st, err
	}
	if st.Tries.Admin < MinTries {
		return st, fmt.Errorf("%w: %d of the Admin PIN, and %d are needed", ErrTriesLow, st.Tries.Admin, MinTries)
	}
	if st.Slot, st.Holds, err = l.slot(); err != nil {
		return st, err
	}
	if st.Holds == DecryptionReplaced {
		st.Replaced = l.replaced
	}
	if st.Touch, err = l.touch(); err != nil {
		return st, err
	}
	switch st.Touch {
	case openpgpapp.TouchOff, openpgpapp.TouchOn, openpgpapp.TouchCached:
	case openpgpapp.TouchNotReported:
		return st, fmt.Errorf("%w: the card does not report its touch setting", openpgpapp.ErrUnexpectedData)
	default:
		return st, ErrTouchFixed
	}
	l.phase, l.held = checked, st
	return st, nil
}

// check refuses what a load could not finish.
func (k LoadKey) check() error {
	bad := func(what string) error { return fmt.Errorf("%w: %s", openpgpapp.ErrBadArgument, what) }
	at := k.Created.Unix()
	switch {
	case len(k.Public) != x25519Len:
		return bad("an X25519 public key is 32 bytes")
	case slices.ContainsFunc(k.Replaces, func(r []byte) bool { return len(r) != x25519Len || bytes.Equal(r, k.Public) }):
		return bad("a key to replace is another X25519 public key of 32 bytes")
	case k.Fingerprint == [20]byte{}:
		return bad("no fingerprint was given")
	case at < 1 || at > math.MaxUint32 || k.Created.Nanosecond() != 0:
		return bad("a creation time that the card cannot hold")
	case k.Touch != openpgpapp.TouchOn && k.Touch != openpgpapp.TouchCached:
		return bad("the touch setting of a decryption key is on or cached")
	}
	return nil
}

// Load puts the key that [Loader.Check] was given onto the card. private is the X25519 private key, 32 bytes as
// RFC 7748 writes it. Another one than the named public key is [ErrOtherPrivateKey].
//
// The Admin PIN is verified once, and the slot is read again. Then each step writes only what differs: the touch
// setting, always before the key; the key, unless the slot holds it already; the fingerprint and the creation time.
// Then the public key, the fingerprint, the time and the touch setting are read back. A touch setting that the load
// took away is written again, and a card that does not keep it is [ErrTouchLost].
//
// Nothing is sent a second time to repair a failure. A second run, with Check, completes what is missing.
//
// Every error is a [*LoadStopError], except [ErrOrder] and [ErrEnded], which sent nothing. Both secrets belong to
// the work from the call on, and are wiped when Load ends. crypto/ecdh, which computes the public key here and in
// package openpgpapp, keeps copies of the private key that cannot be wiped.
func (l *Loader) Load(admin, private apdu.Secret) error {
	defer func() {
		admin.Wipe()
		private.Wipe()
		l.phase = ended
	}()
	switch l.phase {
	case ended:
		return ErrEnded
	case checked:
	default:
		return ErrOrder
	}
	if left, err := l.load(admin, private); err != nil {
		return &LoadStopError{Left: left, Err: err}
	}
	return nil
}

func (l *Loader) load(admin, private apdu.Secret) (LoadLeft, error) {
	const none = LoadNothingWritten
	if !l.isPrivateKey(private) {
		return none, ErrOtherPrivateKey
	}
	if holds(admin, factoryAdminPIN) {
		return none, fmt.Errorf("%w: given as the Admin PIN", ErrFactoryPIN)
	}
	if err := l.s.VerifyPIN(openpgpapp.PINAdmin, admin, openpgpapp.PINOptions{}); err != nil {
		return none, err
	}
	// The card may have changed since the check.
	before, have, err := l.slot()
	if err != nil {
		return none, err
	}
	// The caller opened the backup of the key that the check found, and of no other: only that one is overwritten.
	if have == DecryptionReplaced && (l.held.Holds != DecryptionReplaced || l.held.Replaced != l.replaced) {
		return none, fmt.Errorf("%w: the decryption slot holds another key than at the check", openpgpapp.ErrSlotOccupied)
	}
	setting, err := l.touch()
	if err != nil {
		return none, err
	}

	// The touch comes first, so that a run that stops never leaves a new key that decrypts without one.
	wrote := none
	if setting != l.key.Touch {
		if err := l.setTouch(); err != nil {
			return LoadKeyKept, err
		}
		wrote = LoadKeyKept
	}
	if have != DecryptionWanted {
		var o openpgpapp.LoadOptions
		if have == DecryptionReplaced {
			o.Overwrite = &before.Fingerprint
		}
		if _, err := l.s.LoadDecryptionKey(private, o); err != nil {
			// The new key may stand although the call failed, without its touch. Nothing is sent on a lost session.
			if !errors.Is(err, openpgpapp.ErrSessionDead) {
				_, touchErr := l.holdTouch()
				err = errors.Join(err, touchErr)
			}
			return LoadUnsure, err
		}
		wrote = LoadUnfinished
		if _, err := l.holdTouch(); err != nil {
			return LoadUnfinished, err
		}
	}

	now, err := l.decryptionSlot()
	if err != nil {
		return unfinished(wrote), err
	}
	if now.Fingerprint != l.key.Fingerprint || now.Created.Unix() != l.key.Created.Unix() {
		err := l.s.WriteKeyMetadata(openpgpapp.SlotDecryption, l.key.Fingerprint, l.key.Created,
			openpgpapp.MetadataOptions{Replaces: now.Fingerprint})
		if err != nil {
			return LoadUnfinished, err
		}
		wrote = LoadUnfinished
	}
	sent, err := l.readBack()
	if sent {
		wrote = LoadUnfinished
	}
	if err != nil {
		return unfinished(wrote), err
	}
	return LoadUnfinished, nil
}

// unfinished is what is left when a read fails after the key is in the slot: what this run wrote, if anything.
func unfinished(wrote LoadLeft) LoadLeft {
	if wrote == LoadNothingWritten {
		return wrote
	}
	return LoadUnfinished
}

// readBack reads the public key, the fingerprint, the creation time and the touch setting. sent says that the touch
// setting was written again.
func (l *Loader) readBack() (sent bool, err error) {
	now, have, err := l.slot()
	if errors.Is(err, openpgpapp.ErrSlotOccupied) || (err == nil && have != DecryptionWanted) {
		return false, fmt.Errorf("%w: the decryption slot does not show the key that is wanted", openpgpapp.ErrReadBack)
	}
	if err != nil {
		return false, err
	}
	if now.Fingerprint != l.key.Fingerprint || now.Created.Unix() != l.key.Created.Unix() {
		return false, fmt.Errorf("%w: the fingerprint and the creation time of the decryption key", openpgpapp.ErrReadBack)
	}
	return l.holdTouch()
}

// holdTouch reads the touch setting and writes it once more when the card does not show the wanted one. sent says
// that a write was asked for: the card may have it, whatever the error says.
func (l *Loader) holdTouch() (sent bool, err error) {
	now, err := l.touch()
	if err != nil || now == l.key.Touch {
		return false, err
	}
	return true, l.setTouch()
}

// setTouch writes the wanted touch setting. The layer reads it back.
func (l *Loader) setTouch() error {
	err := l.s.SetTouch(openpgpapp.SlotDecryption, l.key.Touch, openpgpapp.TouchOptions{})
	if errors.Is(err, openpgpapp.ErrReadBack) {
		return fmt.Errorf("%w: %w", ErrTouchLost, err)
	}
	return err
}

func (l *Loader) touch() (openpgpapp.TouchSetting, error) {
	all, err := l.s.TouchSettings()
	if err != nil {
		return openpgpapp.TouchNotReported, err
	}
	return all[openpgpapp.SlotDecryption-openpgpapp.SlotSignature], nil
}

func (l *Loader) decryptionSlot() (openpgpapp.KeySlot, error) {
	keys, err := l.s.KeySlots()
	if err != nil {
		return openpgpapp.KeySlot{}, err
	}
	return keys[openpgpapp.SlotDecryption-openpgpapp.SlotSignature], nil
}

// slot reads the decryption slot and holds it to the key. A key that the caller did not name is
// [openpgpapp.ErrSlotOccupied], whatever fingerprint it shows.
func (l *Loader) slot() (openpgpapp.KeySlot, DecryptionHolds, error) {
	k, err := l.decryptionSlot()
	if err != nil {
		return k, DecryptionOther, err
	}
	switch k.Origin {
	case openpgpapp.KeyNotReported:
		return k, DecryptionOther, openpgpapp.ErrSlotUnknown
	case openpgpapp.KeyAbsent:
		return k, DecryptionEmpty, nil
	}
	public, err := l.s.PublicKey(openpgpapp.SlotDecryption)
	if errors.Is(err, openpgpapp.ErrUnexpectedData) {
		// A key of a kind that the layer does not read, such as RSA.
		return k, DecryptionOther, fmt.Errorf("%w: the decryption slot, and its key cannot be read: %w",
			openpgpapp.ErrSlotOccupied, err)
	}
	if err != nil {
		return k, DecryptionOther, err
	}
	switch {
	case public.Algorithm != openpgpapp.X25519:
	case bytes.Equal(public.Bytes, l.key.Public):
		return k, DecryptionWanted, nil
	default:
		if i := slices.IndexFunc(l.key.Replaces, func(r []byte) bool { return bytes.Equal(public.Bytes, r) }); i >= 0 {
			l.replaced = i
			return k, DecryptionReplaced, nil
		}
	}
	return k, DecryptionOther, fmt.Errorf("%w: the decryption slot, and it is not a key that was named",
		openpgpapp.ErrSlotOccupied)
}

// isPrivateKey reports whether the secret is the private key of the public key that is wanted.
func (l *Loader) isPrivateKey(private apdu.Secret) (yes bool) {
	private.Use(func(b []byte) {
		key, err := ecdh.X25519().NewPrivateKey(b)
		yes = err == nil && bytes.Equal(key.PublicKey().Bytes(), l.key.Public)
	})
	return yes
}

// Done closes the session, which takes the power from the card and so ends its verifications. It is safe to call
// twice and at any time.
func (l *Loader) Done() error {
	l.phase = ended
	if l.closed {
		return nil
	}
	l.closed = true
	return l.s.Close()
}
