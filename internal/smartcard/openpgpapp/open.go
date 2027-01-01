package openpgpapp

import (
	"errors"
	"fmt"

	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/tlv"
)

// maxSerialDigits is the most digits that a serial number is written with (the limit of a card file).
const maxSerialDigits = 10

// Serial is the serial number of a card, as a number: two texts with a different count of leading zeros name
// one card. Zero is no serial number.
type Serial uint32

// maxSerial is the largest serial number that the application identifier holds: eight decimal digits.
const maxSerial = 99_999_999

// ParseSerial reads a serial number as a person writes it, 1 to 10 decimal digits and nothing else. It
// refuses zero, because a card that states no number could match it, and a number of more than eight
// digits, because no application identifier holds one.
func ParseSerial(text string) (Serial, error) {
	if text == "" || len(text) > maxSerialDigits {
		return 0, fmt.Errorf("%w: it has %d characters, not 1 to %d digits", ErrBadSerial, len(text), maxSerialDigits)
	}
	var n uint64
	for i := range len(text) {
		if text[i] < '0' || text[i] > '9' {
			return 0, fmt.Errorf("%w: it is not decimal digits only", ErrBadSerial)
		}
		n = n*10 + uint64(text[i]-'0')
	}
	switch {
	case n == 0:
		return 0, fmt.Errorf("%w: zero names no card", ErrBadSerial)
	case n > maxSerial:
		return 0, fmt.Errorf("%w: an OpenPGP application states at most eight digits", ErrBadSerial)
	}
	return Serial(n), nil //nolint:gosec // at most maxSerial
}

// String is the number in decimal, with no leading zeros.
func (s Serial) String() string { return fmt.Sprintf("%d", uint32(s)) }

// ManufacturerYubico is the number of Yubico in the application identifier. Only for it does the layer ask
// for a firmware version, which is the vendor's own command.
const ManufacturerYubico = 0x0006

// Identity is what the application identifier of a card says (section 4.2.1).
type Identity struct {
	// Major and Minor are the version of the card specification that the application follows, 3 and 4 for
	// version 3.4.
	Major, Minor int
	// Manufacturer is the number of the card's maker.
	Manufacturer uint16
	// Serial is the serial number.
	Serial Serial
}

// Open powers the card on, selects the OpenPGP application and returns a session on it, when the card is the
// one that the serial number names. The serial number is read from the card's application identifier before
// anything else is asked: a card with another one gets the selection and that one read and nothing more, and
// the error is [ErrWrongSerial].
//
// Open owns the transport from the call on. With an error it has powered the card off, when it still could,
// and has closed the transport; with a session, [Session.Close] does both.
//
// After the serial number, Open reads whether the card takes extended lengths. With [Options.NeedExtended] a
// card or a reader that does not is [ErrNoExtended].
func Open(t Transport, want Serial, o Options) (*Session, error) {
	s, err := NewSession(t, o)
	if err != nil {
		if t != nil {
			err = errors.Join(err, t.Close())
		}
		return nil, err
	}
	if err := s.begin(want, o.NeedExtended); err != nil {
		// The cause is what the caller reads; a failed power-off or close adds nothing that they can act on.
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

// Identity returns what the card said about itself when [Open] made the session. It is the zero value for a
// session that [NewSession] made.
func (s *Session) Identity() Identity { return s.identity }

func (s *Session) begin(want Serial, needExtended bool) error {
	if want == 0 || want > maxSerial {
		return fmt.Errorf("%w: no card was named", ErrBadSerial)
	}
	if _, err := s.powerOn(); err != nil {
		return err
	}
	if _, err := s.send(apdu.Command{INS: 0xA4, P1: 0x04, Data: applicationID, Le: apdu.MaxShortLe}); err != nil {
		return err
	}
	raw, err := s.object(tagApplicationID)
	if err != nil {
		s.offAtFirstRead(err)
		return err
	}
	id, err := parseIdentity(raw)
	if err != nil {
		return err
	}
	if id.Serial != want {
		return ErrWrongSerial // no number in the text of an error
	}
	s.identity = id
	r, err := s.related()
	if err != nil {
		return err
	}
	if r.maxCommand > 0 {
		s.allowExtended(r.maxCommand)
	}
	switch {
	case !needExtended:
	case !s.t.ExtendedAPDU():
		return fmt.Errorf("%w: the reader takes short commands only", ErrNoExtended)
	case r.maxCommand == 0:
		return fmt.Errorf("%w: the card does not announce them", ErrNoExtended)
	}
	return nil
}

// applicationID is the identifier that selects the application: the registered provider and the application
// (section 4.2.1), without the version, the manufacturer and the serial number, which differ from card to card.
var applicationID = []byte{0xD2, 0x76, 0x00, 0x01, 0x24, 0x01}

// The lengths of the application identifier (section 4.2.1) and where its parts are.
const (
	identifierLen     = 16
	offsetVersion     = 6
	offsetMaker       = 8
	offsetSerial      = 10
	offsetReserved    = 14
	objectAID         = "the application identifier"
	objectRelatedData = "the application related data"
)

// parseIdentity reads the 16 bytes of an application identifier.
func parseIdentity(b []byte) (Identity, error) {
	if len(b) != identifierLen {
		return Identity{}, unexpected(objectAID, fmt.Sprintf("it has %d bytes, not %d", len(b), identifierLen))
	}
	if string(b[:len(applicationID)]) != string(applicationID) {
		return Identity{}, unexpected(objectAID, "it is of another application")
	}
	id := Identity{Manufacturer: uint16(b[offsetMaker])<<8 | uint16(b[offsetMaker+1])}
	var ok1, ok2 bool
	id.Major, ok1 = decimal(b[offsetVersion : offsetVersion+1])
	id.Minor, ok2 = decimal(b[offsetVersion+1 : offsetMaker])
	if !ok1 || !ok2 {
		return Identity{}, unexpected(objectAID, "its version is not in decimal digits")
	}
	n, ok := decimal(b[offsetSerial:offsetReserved])
	if !ok || n == 0 {
		// A number in another form cannot be held to the one that the person reads on the card.
		return Identity{}, unexpected(objectAID, "it holds no serial number in decimal digits")
	}
	id.Serial = Serial(n) //nolint:gosec // eight decimal digits
	return id, nil
}

// decimal reads bytes that hold two decimal digits each (BCD), and reports false for any other digit.
func decimal(b []byte) (int, bool) {
	n := 0
	for _, v := range b {
		high, low := int(v>>4), int(v&0x0F)
		if high > 9 || low > 9 {
			return 0, false
		}
		n = n*100 + high*10 + low
	}
	return n, true
}

// maxExtendedCommand reads the largest command that the card takes, from the historical bytes and the object
// 7F66 inside the application related data, or 0 when the card does not announce extended lengths. Both must
// say so: the bit for extended lengths in the card capabilities (section 6) and the object with the limits.
func maxExtendedCommand(card []tlv.Node) (int, error) {
	history, err := tlv.Find(card, tagHistorical)
	if err != nil {
		return 0, unexpected(objectRelatedData, "it has no historical bytes")
	}
	limits, err := tlv.Find(card, tagExtendedLength)
	if errors.Is(err, tlv.ErrNotFound) || !announcesExtended(history.Value) {
		return 0, nil
	}
	if err != nil {
		return 0, unexpected(objectRelatedData, "it has the extended length information twice")
	}
	// Two integers of two bytes: the command, then the answer.
	c := limits.Children
	if len(c) != 2 || c[0].Tag != tagInteger || c[1].Tag != tagInteger || len(c[0].Value) != 2 || len(c[1].Value) != 2 {
		return 0, unexpected("the extended length information", "it is not two numbers of two bytes")
	}
	return int(c[0].Value[0])<<8 | int(c[0].Value[1]), nil
}

// The third byte of the card capabilities says what the card takes (ISO/IEC 7816-4, clause 12.1.1.9).
const (
	capabilitiesTag    = 0x73 // compact form: tag 7, three bytes
	capabilityExtended = 0x40
)

// announcesExtended reads the historical bytes: a category byte 00, objects in the compact form (one byte
// with the tag and the length, then the value) and three bytes of status at the end.
func announcesExtended(b []byte) bool {
	if len(b) < 4 || b[0] != 0x00 {
		return false
	}
	for b = b[1 : len(b)-3]; len(b) > 0; {
		n := 1 + int(b[0]&0x0F)
		if n > len(b) {
			return false
		}
		if b[0] == capabilitiesTag {
			return b[3]&capabilityExtended != 0
		}
		b = b[n:]
	}
	return false
}
