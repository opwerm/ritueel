package openpgpapp

import (
	"errors"
	"fmt"
	"time"

	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/tlv"
)

// The reads of this file change nothing on the card and need no PIN and no touch. Each sends only commands
// that the allowlist marks as reads, so each works in a read-only session.

// The data objects that are read (section 4.4.1).
const (
	tagApplicationID  tlv.Tag = 0x4F
	tagHistorical     tlv.Tag = 0x5F52
	tagRelated        tlv.Tag = 0x6E
	tagDiscretionary  tlv.Tag = 0x73
	tagAttributes     tlv.Tag = 0xC1 // of the signature key; C2 and C3 follow
	tagKDF            tlv.Tag = 0xF9
	tagFingerprint    tlv.Tag = 0xC7 // of the signature key; C8 and C9 follow
	tagTime           tlv.Tag = 0xCE // of the signature key; CF and D0 follow
	tagCertificate    tlv.Tag = 0x7F21
	tagAttestation    tlv.Tag = 0xFC
	tagPublicKey      tlv.Tag = 0x7F49
	tagPublicPoint    tlv.Tag = 0x86
	tagExtendedLength tlv.Tag = 0x7F66
	tagInteger        tlv.Tag = 0x02
	tagPINStatus      tlv.Tag = 0xC4
	tagFingerprints   tlv.Tag = 0xC5
	tagTimes          tlv.Tag = 0xCD
	tagKeyInformation tlv.Tag = 0xDE
	tagTouch          tlv.Tag = 0xD6 // of the signature key; D7 and D8 follow
)

// Slot is one of the three keys of the application, by the number that the card gives it.
type Slot int

// The three keys.
const (
	SlotSignature      Slot = 1
	SlotDecryption     Slot = 2
	SlotAuthentication Slot = 3
)

// slots is every key, in the order in which the card lists them.
var slots = [...]Slot{SlotSignature, SlotDecryption, SlotAuthentication}

// String is the name of the key.
func (s Slot) String() string {
	switch s {
	case SlotSignature:
		return "signature"
	case SlotDecryption:
		return "decryption"
	case SlotAuthentication:
		return "authentication"
	}
	return fmt.Sprintf("slot(%d)", int(s))
}

// KeyOrigin is what the key information of the card says about one key.
type KeyOrigin int

// The states of a key. The zero value is that the card says nothing: it never reads as empty.
const (
	KeyNotReported KeyOrigin = iota
	KeyAbsent
	KeyGenerated
	KeyImported
)

// String is the state in words.
func (o KeyOrigin) String() string {
	switch o {
	case KeyNotReported:
		return "not reported"
	case KeyAbsent:
		return "absent"
	case KeyGenerated:
		return "generated on the card"
	case KeyImported:
		return "imported"
	}
	return fmt.Sprintf("origin(%d)", int(o))
}

// KeySlot is the state of one key. The fingerprint and the time are what a program wrote after the birth of
// the key, not what the card knows of it: a key that was born and never finished has none, and so has a slot
// whose key was deleted by a program that cleared them.
type KeySlot struct {
	Slot Slot
	// Origin says whether a key is there and where it was made.
	Origin KeyOrigin
	// Fingerprint is the fingerprint of the OpenPGP key, all zeros when none was written.
	Fingerprint [20]byte
	// Created is the creation time of the OpenPGP key in UTC, the zero time when none was written.
	Created time.Time
}

// HasFingerprint reports whether a fingerprint was written.
func (k KeySlot) HasFingerprint() bool { return k.Fingerprint != [20]byte{} }

// Empty reports whether the card says that there is no key, and no fingerprint and no time was left behind. A
// card that does not report its keys has no empty slot.
func (k KeySlot) Empty() bool {
	return k.Origin == KeyAbsent && !k.HasFingerprint() && k.Created.IsZero()
}

// KeySlots returns the state of the three keys, in the order signature, decryption, authentication.
func (s *Session) KeySlots() ([3]KeySlot, error) {
	r, err := s.related()
	if err != nil {
		return [3]KeySlot{}, err
	}
	info, reported := r.keyInformation, r.hasKeyInformation
	if !reported {
		if info, reported, err = s.optional(tagKeyInformation); err != nil {
			return [3]KeySlot{}, err
		}
	}
	if reported {
		if err := origins(info, &r.keys); err != nil {
			return [3]KeySlot{}, err
		}
	}
	return r.keys, nil
}

// PINTries is the number of tries that are left before a PIN is blocked. Reading it spends none.
type PINTries struct {
	// User is for the user PIN, ResetCode for the reset code (0 also when none is set) and Admin for the
	// Admin PIN.
	User, ResetCode, Admin int
}

// pinStatusLen is the length of the PW status bytes: one byte of validity, three largest lengths and three
// counters (section 4.4.1, C4).
const pinStatusLen = 7

// PINTries reads the three counters.
func (s *Session) PINTries() (PINTries, error) {
	b, err := s.object(tagPINStatus)
	if err != nil {
		return PINTries{}, err
	}
	if len(b) != pinStatusLen {
		return PINTries{}, unexpected("the PW status bytes", fmt.Sprintf("they are %d bytes, not %d", len(b), pinStatusLen))
	}
	return PINTries{User: int(b[4]), ResetCode: int(b[5]), Admin: int(b[6])}, nil
}

// TouchSetting is when a key asks for a touch (section 4.4.3.6).
type TouchSetting int

// The touch settings. The zero value is that the card does not say: it never reads as off.
const (
	TouchNotReported TouchSetting = iota
	TouchOff
	TouchOn
	TouchFixed       // on, and it cannot be changed
	TouchCached      // on, and a touch counts for a short time
	TouchCachedFixed // cached, and it cannot be changed
)

// String is the setting in words.
func (t TouchSetting) String() string {
	switch t {
	case TouchNotReported:
		return "not reported"
	case TouchOff:
		return "off"
	case TouchOn:
		return "on"
	case TouchFixed:
		return "on, fixed"
	case TouchCached:
		return "cached"
	case TouchCachedFixed:
		return "cached, fixed"
	}
	return fmt.Sprintf("touch(%d)", int(t))
}

// TouchSettings returns the touch setting of the three keys, in the order signature, decryption,
// authentication.
func (s *Session) TouchSettings() ([3]TouchSetting, error) {
	var out [3]TouchSetting
	for i, slot := range slots {
		b, reported, err := s.optional(tagTouch + tlv.Tag(i))
		if err != nil {
			return [3]TouchSetting{}, err
		}
		if !reported {
			continue
		}
		// The value, then the features of the card's button.
		if len(b) != 2 || b[0] > 4 {
			return [3]TouchSetting{}, unexpected("the touch setting of the "+slot.String()+" key", "it is no value of the specification")
		}
		out[i] = TouchOff + TouchSetting(b[0])
	}
	return out, nil
}

// CertificateState says whether the card gave its own certificate.
type CertificateState int

// The answers. The zero value is that it could not be seen: it never reads as none.
const (
	CertificateNotReadable CertificateState = iota
	CertificateNone
	CertificateRead
)

// String is the state in words.
func (c CertificateState) String() string {
	switch c {
	case CertificateNotReadable:
		return "not readable"
	case CertificateNone:
		return "none"
	case CertificateRead:
		return "read"
	}
	return fmt.Sprintf("certificate(%d)", int(c))
}

// CardCertificate is the card's own certificate, which the maker put on it (the data object FC).
type CardCertificate struct {
	State CertificateState
	// DER is the certificate as the card gave it, nil unless State is [CertificateRead]. The layer does not
	// read it, and nothing here says who signed it.
	DER []byte
}

// CardCertificate reads the card's own certificate. [CertificateNone] is a card that says it has no such
// object, or gives an empty one. [CertificateNotReadable] is a card that refuses the read in another way, or
// a card of a maker that has no such object, which is not asked. A lost exchange is an error.
func (s *Session) CardCertificate() (CardCertificate, error) {
	if s.identity.Serial != 0 && s.identity.Manufacturer != ManufacturerYubico {
		return CardCertificate{}, nil
	}
	der, err := s.object(tagAttestation)
	var refused *StatusError
	switch {
	case errors.As(err, &refused) && !s.Dead():
		if refused.Status() == apdu.StatusNotFound {
			return CardCertificate{State: CertificateNone}, nil
		}
		return CardCertificate{}, nil
	case err != nil:
		return CardCertificate{}, err
	case len(der) == 0:
		return CardCertificate{State: CertificateNone}, nil
	}
	return CardCertificate{State: CertificateRead, DER: der}, nil
}

// Firmware is the version of the firmware of a card.
type Firmware struct{ Major, Minor, Patch int }

// String is the version with dots.
func (f Firmware) String() string { return fmt.Sprintf("%d.%d.%d", f.Major, f.Minor, f.Patch) }

// Firmware reads the firmware version of a Yubico card. The command is the vendor's, so a card of another
// maker is not asked, and the error is [ErrNoFirmware].
func (s *Session) Firmware() (Firmware, error) {
	if s.identity.Serial != 0 && s.identity.Manufacturer != ManufacturerYubico {
		return Firmware{}, ErrNoFirmware
	}
	b, err := s.send(apdu.Command{INS: 0xF1, Le: apdu.MaxShortLe})
	if err != nil {
		return Firmware{}, err
	}
	const what = "the firmware version"
	if len(b) != 3 {
		return Firmware{}, unexpected(what, fmt.Sprintf("it is %d bytes, not 3", len(b)))
	}
	var v [3]int
	for i := range v {
		n, ok := decimal(b[i : i+1])
		if !ok {
			return Firmware{}, unexpected(what, "it is not in decimal digits")
		}
		v[i] = n
	}
	return Firmware{Major: v[0], Minor: v[1], Patch: v[2]}, nil
}

// object reads one data object with GET DATA.
func (s *Session) object(tag tlv.Tag) ([]byte, error) {
	return s.send(apdu.Command{INS: 0xCA, P1: byte(tag >> 8), P2: byte(tag), Le: apdu.MaxShortLe})
}

// The words with which a card says that it does not have an object: referenced data not found, and wrong
// parameters, which is what firmware 5.2.6 was measured to answer to a read of some single objects.
const statusWrongParameters = 0x6B00

// optional is object for one that not every card has. It reports false when the card says that it does not
// have it; every other refusal is an error.
func (s *Session) optional(tag tlv.Tag) ([]byte, bool, error) {
	b, err := s.object(tag)
	var refused *StatusError
	if errors.As(err, &refused) && !s.Dead() && (refused.Status() == apdu.StatusNotFound || refused.SW == statusWrongParameters) {
		return nil, false, nil
	}
	return b, err == nil, err
}

// relatedData is what the layer takes from the application related data.
type relatedData struct {
	// maxCommand is the largest extended command that the card takes, 0 for a card that takes none.
	maxCommand int
	// keys holds the slots with their fingerprints and times; the origin is not set yet.
	keys [3]KeySlot
	// attributes are the algorithm attributes of the three keys (C1 to C3), nil when the card gives none.
	attributes        [3][]byte
	keyInformation    []byte
	hasKeyInformation bool
}

// related reads the application related data, 6E. The algorithm attributes, the fingerprints and the
// generation times are read here because a card need not give them alone.
func (s *Session) related() (relatedData, error) {
	b, err := s.object(tagRelated)
	if err != nil {
		return relatedData{}, err
	}
	return parseRelated(b)
}

func parseRelated(b []byte) (relatedData, error) {
	root, err := tlv.ParseOne(b)
	if err != nil {
		// The text of the reader names an offset and never a byte.
		return relatedData{}, fmt.Errorf("%w: %s: %w", ErrUnexpectedData, objectRelatedData, err)
	}
	if root.Tag != tagRelated {
		return relatedData{}, unexpected(objectRelatedData, "it has the tag "+root.Tag.String())
	}
	var r relatedData
	if r.maxCommand, err = maxExtendedCommand(root.Children); err != nil {
		return relatedData{}, err
	}
	lists, err := tlv.Find(root.Children, tagDiscretionary)
	if err != nil {
		return relatedData{}, unexpected(objectRelatedData, "it has not one list of discretionary objects")
	}
	fingerprints, err := list(lists.Children, tagFingerprints, 20, "the list of fingerprints")
	if err != nil {
		return relatedData{}, err
	}
	times, err := list(lists.Children, tagTimes, 4, "the list of generation times")
	if err != nil {
		return relatedData{}, err
	}
	for i, slot := range slots {
		k := &r.keys[i]
		k.Slot = slot
		copy(k.Fingerprint[:], fingerprints[20*i:])
		t := times[4*i:]
		if at := int64(t[0])<<24 | int64(t[1])<<16 | int64(t[2])<<8 | int64(t[3]); at != 0 {
			k.Created = time.Unix(at, 0).UTC()
		}
	}
	for i := range slots {
		a, err := tlv.Find(lists.Children, tagAttributes+tlv.Tag(i))
		switch {
		case err == nil:
			r.attributes[i] = a.Value
		case !errors.Is(err, tlv.ErrNotFound):
			return relatedData{}, unexpected(objectRelatedData, "it has the algorithm attributes of a key twice")
		}
	}
	info, err := tlv.Find(lists.Children, tagKeyInformation)
	switch {
	case err == nil:
		r.keyInformation, r.hasKeyInformation = info.Value, true
	case !errors.Is(err, tlv.ErrNotFound):
		return relatedData{}, unexpected(objectRelatedData, "it has the key information twice")
	}
	return r, nil
}

// list finds a list with one entry of size bytes for each key. A card may add entries of its own after the
// three (a YubiKey has one for the key that attests), which are not read.
func list(nodes []tlv.Node, tag tlv.Tag, size int, what string) ([]byte, error) {
	n, err := tlv.Find(nodes, tag)
	if err != nil {
		return nil, unexpected(what, "it is not there once")
	}
	if len(n.Value) < size*len(slots) || len(n.Value)%size != 0 {
		return nil, unexpected(what, fmt.Sprintf("it has %d bytes, which are not entries of %d for three keys or more", len(n.Value), size))
	}
	return n.Value, nil
}

// origins reads the key information (section 4.4.1, DE): pairs of a key's number and its state. Each of the
// three keys must be there once; a number above them is a key of the card's own.
func origins(b []byte, keys *[3]KeySlot) error {
	const what = "the key information"
	if len(b)%2 != 0 {
		return unexpected(what, "it is not pairs of bytes")
	}
	for i := 0; i < len(b); i += 2 {
		slot := Slot(b[i])
		if slot < SlotSignature || slot > SlotAuthentication {
			continue
		}
		k := &keys[slot-SlotSignature]
		if k.Origin != KeyNotReported || b[i+1] > 2 {
			return unexpected(what, "the "+slot.String()+" key is there twice or in no state of the specification")
		}
		k.Origin = KeyAbsent + KeyOrigin(b[i+1])
	}
	for _, k := range keys {
		if k.Origin == KeyNotReported {
			return unexpected(what, "the "+k.Slot.String()+" key is missing")
		}
	}
	return nil
}

// unexpected is the error of an object that the card gave in a form that the layer does not read. It names
// the object and the rule, and no byte of it.
func unexpected(object, why string) error {
	return fmt.Errorf("%w: %s: %s", ErrUnexpectedData, object, why)
}
