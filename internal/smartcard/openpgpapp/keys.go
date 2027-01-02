package openpgpapp

import (
	"bytes"
	"crypto/ecdh"
	"errors"
	"fmt"
	"time"

	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/tlv"
)

// Algorithm is the kind of key of a slot, of those that the layer makes and uses.
type Algorithm int

// The algorithms. The zero value is none of them.
const (
	// Ed25519 is EdDSA on Ed25519, for signature and authentication.
	Ed25519 Algorithm = iota + 1
	// ECDSAP384 is ECDSA on P-384, for signature and authentication.
	ECDSAP384
	// X25519 is ECDH on Curve25519, for decryption.
	X25519
	// ECDHP384 is ECDH on P-384, for decryption.
	ECDHP384
)

// String is the name of the algorithm.
func (a Algorithm) String() string {
	switch a {
	case Ed25519:
		return "Ed25519"
	case ECDSAP384:
		return "ECDSA P-384"
	case X25519:
		return "X25519"
	case ECDHP384:
		return "ECDH P-384"
	}
	return fmt.Sprintf("algorithm(%d)", int(a))
}

// attributes are the bytes of the algorithm attributes for an algorithm in a slot.
func (a Algorithm) attributes(slot Slot) ([]byte, bool) {
	decrypts := slot == SlotDecryption
	switch {
	case a == Ed25519 && !decrypts:
		return attributesEd25519, true
	case a == ECDSAP384 && !decrypts:
		return attributesECDSAP384, true
	case a == X25519 && decrypts:
		return attributesX25519, true
	case a == ECDHP384 && decrypts:
		return attributesECDHP384, true
	}
	return nil, false
}

// sameAttributes compares the attributes that a card gives with those that are written. A card may add the
// import-format byte FF to the attributes of an ECC key (section 4.4.3.9), which names no other key.
func sameAttributes(read, want []byte) bool {
	if len(read) == len(want)+1 && read[len(want)] == 0xFF {
		read = read[:len(want)]
	}
	return bytes.Equal(read, want)
}

// algorithmOf is the algorithm that the attributes of a slot name, of those that the layer knows.
func algorithmOf(slot Slot, read []byte) (Algorithm, bool) {
	for _, a := range []Algorithm{Ed25519, ECDSAP384, X25519, ECDHP384} {
		if want, ok := a.attributes(slot); ok && sameAttributes(read, want) {
			return a, true
		}
	}
	return 0, false
}

// PublicKey is the public key of a slot.
type PublicKey struct {
	Algorithm Algorithm
	// Bytes is the key as the card gives it in the object 86: 32 bytes for Ed25519 and X25519, and the 97
	// bytes 04 || x || y for P-384. The layer checks the length and the first byte, not that a point is on
	// the curve.
	Bytes []byte
}

// template is the control reference template of a slot (section 7.2.14).
func (s Slot) template() ([]byte, bool) {
	switch s {
	case SlotSignature:
		return crtSignature, true
	case SlotDecryption:
		return crtDecryption, true
	case SlotAuthentication:
		return crtAuthentication, true
	}
	return nil, false
}

func badSlot() error { return fmt.Errorf("%w: no such slot", ErrBadArgument) }

// slotAlgorithm reads the algorithm attributes of a slot, inside the application related data.
func (s *Session) slotAlgorithm(slot Slot) (Algorithm, error) {
	if _, ok := slot.template(); !ok {
		return 0, badSlot()
	}
	r, err := s.related()
	if err != nil {
		return 0, err
	}
	a, ok := algorithmOf(slot, r.attributes[slot-SlotSignature])
	if !ok {
		return 0, unexpected("the algorithm attributes of the "+slot.String()+" key", "they name no algorithm that the layer uses")
	}
	return a, nil
}

// PublicKey reads the public key of a slot. It changes nothing and works in a read-only session. A slot with
// no key is a [*StatusError].
func (s *Session) PublicKey(slot Slot) (PublicKey, error) {
	algorithm, err := s.slotAlgorithm(slot)
	if err != nil {
		return PublicKey{}, err
	}
	return s.publicKey(0x81, slot, algorithm)
}

// publicKey sends GENERATE ASYMMETRIC KEY PAIR with P1 80 (make a key) or 81 (read it) and reads the answer:
// the object 7F49 with the public key in 86 (section 7.2.14).
func (s *Session) publicKey(p1 byte, slot Slot, algorithm Algorithm) (PublicKey, error) {
	crt, _ := slot.template()
	b, err := s.send(apdu.Command{INS: 0x47, P1: p1, Data: crt, Le: apdu.MaxShortLe})
	if err != nil {
		return PublicKey{}, err
	}
	return parsePublicKey(b, algorithm)
}

// parsePublicKey reads the object 7F49 of a key of one of the algorithms that the layer knows.
func parsePublicKey(b []byte, algorithm Algorithm) (PublicKey, error) {
	const what = "the public key"
	root, err := tlv.ParseOne(b)
	if err != nil {
		return PublicKey{}, fmt.Errorf("%w: %s: %w", ErrUnexpectedData, what, err)
	}
	if root.Tag != tagPublicKey {
		return PublicKey{}, unexpected(what, "it has the tag "+root.Tag.String())
	}
	point, err := tlv.Find(root.Children, tagPublicPoint)
	if err != nil {
		return PublicKey{}, unexpected(what, "it has not one point")
	}
	v := point.Value
	whole := len(v) == ed25519Len
	if algorithm == ECDSAP384 || algorithm == ECDHP384 {
		whole = len(v) == p384PointLen && v[0] == 0x04
	}
	if !whole {
		return PublicKey{}, unexpected(what, "it is no key of the algorithm "+algorithm.String())
	}
	return PublicKey{Algorithm: algorithm, Bytes: append([]byte(nil), v...)}, nil
}

// GenerateOptions are the choices of a generation.
type GenerateOptions struct {
	// Overwrite names the key that may be destroyed: the fingerprint that the slot holds now. Nil allows an
	// empty slot only. A key that was born and never finished has the fingerprint of all zeros, and is
	// overwritten only when that is named.
	Overwrite *[20]byte
}

// GenerateKey makes a key on the card in a slot (section 7.2.14) and returns its public key. The Admin PIN
// has to be verified ([Session.VerifyPIN]).
//
// The steps are: read whether the slot holds a key; if it does and [GenerateOptions.Overwrite] does not name
// its fingerprint, stop with [ErrSlotOccupied], with nothing written; write the algorithm attributes if they
// differ (which deletes a key of other attributes) and read them back; generate. A key that is made here has
// no fingerprint and no time yet: [Session.WriteKeyMetadata] writes them. The card leaves those of an
// overwritten key in place, or deletes them.
//
// The key is returned as soon as the card has given it, and it is not read again here: a read that fails must
// not lose the public key of a key that exists. The caller first writes the key down, then reads the slot with
// [Session.PublicKey] and compares.
//
// An error after the first write says that the card may have changed. A second call then finds what is there:
// read [Session.KeySlots] first.
func (s *Session) GenerateKey(slot Slot, algorithm Algorithm, o GenerateOptions) (PublicKey, error) {
	if _, ok := slot.template(); !ok {
		return PublicKey{}, badSlot()
	}
	want, ok := algorithm.attributes(slot)
	if !ok {
		return PublicKey{}, fmt.Errorf("%w: the %s slot takes no key of %s", ErrBadArgument, slot, algorithm)
	}
	if err := s.writable("generate a key"); err != nil {
		return PublicKey{}, err
	}
	s.op.Lock()
	defer s.op.Unlock()

	if err := s.mayReplace(slot, o.Overwrite); err != nil {
		return PublicKey{}, err
	}
	deleted, err := s.setAttributes(slot, want, false)
	if err != nil {
		return PublicKey{}, err
	}
	made, err := s.publicKey(0x80, slot, algorithm)
	if err != nil {
		hint := "the " + slot.String() + " slot may hold a new key with no fingerprint of its own, or none"
		var refused *StatusError
		if errors.As(err, &refused) && !undecided(err) {
			// The card refused the generation before it began: no key was made, and none was deleted.
			if deleted == "" {
				return PublicKey{}, err
			}
			hint = deleted
		}
		return PublicKey{}, fmt.Errorf("openpgpapp: %s: %w", hint, err)
	}
	return made, nil
}

// mayReplace reads the slot and allows a new key in it when it holds none, or when overwrite names the
// fingerprint that it holds. It writes nothing. s.op is held.
func (s *Session) mayReplace(slot Slot, overwrite *[20]byte) error {
	keys, err := s.KeySlots()
	if err != nil {
		return err
	}
	switch k := keys[slot-SlotSignature]; {
	case k.Origin == KeyNotReported:
		return ErrSlotUnknown
	case k.Origin == KeyAbsent:
	case overwrite == nil:
		return fmt.Errorf("%w: the %s slot, and none was named to overwrite", ErrSlotOccupied, slot)
	case *overwrite != k.Fingerprint:
		return fmt.Errorf("%w: the %s slot, and it holds another fingerprint than the one named", ErrSlotOccupied, slot)
	}
	return nil
}

// setAttributes writes the algorithm attributes of a slot when they differ, and reads them back. With exact,
// attributes that end in the byte FF differ too, and are written without it. The read-back accepts that byte
// either way, because a card may add it. When it wrote, it returns what the write did to the slot, which the
// error of a later step has to say; otherwise it returns an empty text. Its own errors say what the card may
// look like. s.op is held.
func (s *Session) setAttributes(slot Slot, want []byte, exact bool) (string, error) {
	r, err := s.related()
	if err != nil {
		return "", err
	}
	if have := r.attributes[slot-SlotSignature]; bytes.Equal(have, want) || !exact && sameAttributes(have, want) {
		return "", nil
	}
	deleted := "the algorithm attributes of the " + slot.String() + " key were written, which deletes a key that the slot held"
	if _, err := s.send(apdu.Command{INS: 0xDA, P2: byte(tagAttributes) + byte(slot-SlotSignature), Data: want}); err != nil {
		return "", after(err, "the algorithm attributes of the "+slot.String()+" key may have changed, which deletes a key that the slot held")
	}
	if r, err = s.related(); err != nil {
		return "", fmt.Errorf("openpgpapp: %s: %w", deleted, err)
	}
	if !sameAttributes(r.attributes[slot-SlotSignature], want) {
		return "", fmt.Errorf("%w: %s", ErrReadBack, deleted)
	}
	return deleted, nil
}

// LoadOptions are the choices of a load.
type LoadOptions struct {
	// Overwrite: as in GenerateOptions.
	Overwrite *[20]byte
}

// LoadDecryptionKey writes an X25519 private key into the decryption slot and returns its public key.
// private is the 32 bytes of RFC 7748, as crypto/ecdh gives them. It is the caller's, who wipes it. The
// Admin PIN has to be verified ([Session.VerifyPIN]).
//
// The steps are those of [Session.GenerateKey] up to the key: the slot is read, an occupied one needs
// [LoadOptions.Overwrite], and the algorithm attributes are written if they differ and read back. A load
// writes the attributes without the byte FF at their end, also when only that byte differs, and the write
// deletes the key of the slot. A card may show the byte again afterwards. Then the key is sent once, and the
// public key is read from the card and compared with the one computed here. A card that gives another one is
// [ErrReadBack]. A loaded key has no fingerprint and no time of its own:
// [Session.WriteKeyMetadata] writes them, and [Session.SetTouch] the touch setting. The card may still show
// those of the key that was there. A loaded key is not attested ([Session.Attest]).
//
// An error after the first write says what the card may look like. The key is never sent twice.
//
// crypto/ecdh, which computes the public key here, keeps a copy of the private key that cannot be wiped.
func (s *Session) LoadDecryptionKey(private apdu.Secret, o LoadOptions) (PublicKey, error) {
	if private.Len() != x25519Len {
		return PublicKey{}, fmt.Errorf("%w: an X25519 private key is %d bytes", ErrBadArgument, x25519Len)
	}
	if err := s.writable("load a key"); err != nil {
		return PublicKey{}, err
	}
	template, public, err := loadTemplate(private)
	if err != nil {
		return PublicKey{}, err
	}
	defer template.Wipe()
	s.op.Lock()
	defer s.op.Unlock()

	if err := s.mayReplace(SlotDecryption, o.Overwrite); err != nil {
		return PublicKey{}, err
	}
	want, _ := X25519.attributes(SlotDecryption)
	// Exactly: attributes with the byte FF ask for the public key with the private one (section 4.4.3.9), and
	// the load sends the private key alone. A card that keeps the byte and wants both refuses the load.
	deleted, err := s.setAttributes(SlotDecryption, want, true)
	if err != nil {
		return PublicKey{}, err
	}
	if _, err := s.send(apdu.Command{INS: 0xDB, P1: 0x3F, P2: 0xFF}.WithSecretData(template)); err != nil {
		hint := "the decryption slot may hold the key that was given, the one that it held, or none"
		if deleted != "" {
			hint = deleted + ", and the slot may hold the key that was given, or none"
		}
		var refused *StatusError
		if errors.As(err, &refused) && !undecided(err) {
			// The card refused the load before it began: it wrote no key.
			if deleted == "" {
				return PublicKey{}, err
			}
			hint = deleted
		}
		return PublicKey{}, fmt.Errorf("openpgpapp: %s: %w", hint, err)
	}
	got, err := s.publicKey(0x81, SlotDecryption, X25519)
	if err != nil {
		return PublicKey{}, fmt.Errorf("openpgpapp: the card accepted the key, and the public key of the decryption slot was not read and not compared: %w", err)
	}
	if !bytes.Equal(got.Bytes, public) {
		return PublicKey{}, fmt.Errorf("%w: the decryption slot holds a key that is not the one given", ErrReadBack)
	}
	return got, nil
}

// loadTemplate is the data of the command that loads the key (see loadX25519), and the public key of the
// private one. The caller wipes the template. crypto/ecdh keeps a copy of the private key that nothing here
// can overwrite.
func loadTemplate(private apdu.Secret) (apdu.Secret, []byte, error) {
	var template apdu.Secret
	var public []byte
	private.Use(func(b []byte) {
		key, err := ecdh.X25519().NewPrivateKey(b)
		if err != nil {
			return // it takes any 32 bytes, so this is a secret of another length
		}
		public = key.PublicKey().Bytes()
		data := make([]byte, len(loadX25519)+len(b))
		defer clear(data)
		copy(data, loadX25519)
		// The card takes the key big-endian, and RFC 7748 gives it little-endian.
		for i, v := range b {
			data[len(data)-1-i] = v
		}
		template = apdu.NewSecret(data)
	})
	if template.Len() == 0 {
		return apdu.Secret{}, nil, fmt.Errorf("%w: it is no X25519 private key", ErrBadArgument)
	}
	return template, public, nil
}

// undecided reports whether the error of a command leaves open what the card did: the exchange was lost, or the
// status word is not one of the checks that come before the work. In ISO/IEC 7816-4 these are 67 to 6E; 64 to 66
// are errors of the work itself, 6581 a failure of the memory, and 6F says nothing.
func undecided(err error) bool {
	var lost *LostError
	if errors.As(err, &lost) {
		return true
	}
	var refused *StatusError
	return errors.As(err, &refused) && (refused.SW < 0x6700 || refused.SW >= 0x6F00)
}

// after adds to the error of a write what the card may look like, when that is [undecided].
func after(err error, what string) error {
	if undecided(err) {
		return fmt.Errorf("openpgpapp: %s: %w", what, err)
	}
	return err
}

// MetadataOptions are the choices of a write of a fingerprint and a creation time.
type MetadataOptions struct {
	// Replaces is the fingerprint that the slot shows now, as [Session.KeySlots] gives it. All zeros is a slot
	// that shows none, as after the birth of a key in an empty slot. A key that was made over another one may
	// still show the fingerprint of that one: then the caller names it here.
	Replaces [20]byte
}

// WriteKeyMetadata writes the fingerprint (C7 to C9) and the creation time (CE to D0) of the key in a slot
// (section 4.4.1) and reads both back. The card computes neither: the caller gives the 20 bytes of the
// version 4 fingerprint and the time that went into it. The Admin PIN has to be verified.
//
// The slot is read first. When it shows another fingerprint than [MetadataOptions.Replaces], the error is
// [ErrOtherFingerprint] and nothing is written, so a key that the caller did not mean is not renamed.
//
// A fingerprint of all zeros, a time before 1970 or after 2106 and a time with a fraction of a second are
// refused. An error after the first write says that the two may be out of step; writing both again is safe,
// with the fingerprint that the slot shows then.
func (s *Session) WriteKeyMetadata(slot Slot, fingerprint [20]byte, created time.Time, o MetadataOptions) error {
	if _, ok := slot.template(); !ok {
		return badSlot()
	}
	at := created.Unix()
	if fingerprint == [20]byte{} || at < 1 || at > 1<<32-1 || created.Nanosecond() != 0 {
		return fmt.Errorf("%w: no fingerprint, or a time that the card cannot hold", ErrBadArgument)
	}
	if err := s.writable("write a fingerprint"); err != nil {
		return err
	}
	s.op.Lock()
	defer s.op.Unlock()
	i := byte(slot - SlotSignature)
	before, err := s.KeySlots()
	if err != nil {
		return err
	}
	if before[i].Fingerprint != o.Replaces {
		return fmt.Errorf("%w: the %s slot", ErrOtherFingerprint, slot)
	}
	partly := "the fingerprint and the creation time of the " + slot.String() + " key may be out of step"
	if _, err := s.send(apdu.Command{INS: 0xDA, P2: byte(tagFingerprint) + i, Data: fingerprint[:]}); err != nil {
		return after(err, partly)
	}
	when := []byte{byte(at >> 24), byte(at >> 16), byte(at >> 8), byte(at)}
	if _, err := s.send(apdu.Command{INS: 0xDA, P2: byte(tagTime) + i, Data: when}); err != nil {
		return fmt.Errorf("openpgpapp: %s: %w", partly, err)
	}
	keys, err := s.KeySlots()
	if err != nil {
		return fmt.Errorf("openpgpapp: %s was not read back: %w", slot, err)
	}
	if k := keys[i]; k.Fingerprint != fingerprint || k.Created.Unix() != at {
		return fmt.Errorf("%w: %s", ErrReadBack, partly)
	}
	return nil
}

// TouchOptions are the choices of a change of a touch setting.
type TouchOptions struct {
	// Permanent allows [TouchFixed] and [TouchCachedFixed]. They cannot be undone: only a reset of the
	// whole application, which this layer never sends, takes them away.
	Permanent bool
}

// SetTouch writes the touch setting of the key in a slot (section 4.4.3.6) and reads it back. The Admin PIN
// has to be verified. The settings are [TouchOff], [TouchOn] and [TouchCached], and with
// [TouchOptions.Permanent] the fixed ones. A card refuses to change a fixed setting.
func (s *Session) SetTouch(slot Slot, setting TouchSetting, o TouchOptions) error {
	if _, ok := slot.template(); !ok {
		return badSlot()
	}
	permanent := setting == TouchFixed || setting == TouchCachedFixed
	switch {
	case setting < TouchOff || setting > TouchCachedFixed:
		return fmt.Errorf("%w: no such touch setting", ErrBadArgument)
	case permanent && !o.Permanent:
		return fmt.Errorf("%w: a fixed touch setting cannot be undone and was not asked for by name", ErrBadArgument)
	}
	if err := s.writable("write a touch setting"); err != nil {
		return err
	}
	s.op.Lock()
	defer s.op.Unlock()
	send := s.send
	if permanent {
		send = s.sendPermanent
	}
	cmd := apdu.Command{INS: 0xDA, P2: byte(tagTouch) + byte(slot-SlotSignature), Data: []byte{byte(setting - TouchOff), 0x20}}
	unsure := "the touch setting of the " + slot.String() + " key may have changed"
	if _, err := send(cmd); err != nil {
		return after(err, unsure)
	}
	got, err := s.TouchSettings()
	if err != nil {
		return fmt.Errorf("openpgpapp: %s: %w", unsure, err)
	}
	if got[slot-SlotSignature] != setting {
		return fmt.Errorf("%w: the touch setting of the %s key", ErrReadBack, slot)
	}
	return nil
}
