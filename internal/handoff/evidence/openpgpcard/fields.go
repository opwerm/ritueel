package openpgpcard

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	"ritueel.id/ritueel/internal/handoff/evidence/attest"
)

// The extensions of the key's certificate that are read, by the last number of their object identifier under
// the arc of the maker's OpenPGP attestation ([arc]). Each was measured on a YubiKey 5 with firmware 5.8.0
// (docs/research/yubikey-openpgp-attestation-fields-2026-12-24.md). The maker documents .10 (FIPS) and .11
// (CSPN) too; no card that has one was measured, so the two are read as extensions that are not known.
const (
	extName        = 1 // the name of the cardholder, a UTF8String
	extSource      = 2 // the source of the key, an INTEGER
	extFirmware    = 3 // the firmware, an OCTET STRING of 3 bytes
	extFingerprint = 4 // the fingerprint that the card holds for the key, an OCTET STRING of 20 bytes
	extCreated     = 5 // the creation time that the card holds for the key, an OCTET STRING of 4 bytes
	extCounter     = 6 // the signature counter, an INTEGER, only for the signature key
	extSerial      = 7 // the serial number of the card, an INTEGER
	extTouch       = 8 // the touch setting, an OCTET STRING of 1 byte
	extFormFactor  = 9 // the form factor, an OCTET STRING of 1 byte
)

// arc is the arc of the extensions of the maker's OpenPGP attestation.
func arc() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 5} }

// sourceGenerated is the source of a key that the card made itself. The maker documents 0 for a key that was
// imported, and says that such a key is not attested.
const sourceGenerated = 1

// fields is what the extensions of the key's certificate say. Each value is read and not judged, apart from
// its form: [Verifier.Verify] judges them.
type fields struct {
	source      uint64
	firmware    [3]byte
	fingerprint [20]byte
	created     uint32
	serial      string // in decimal, with no leading zero
	touch       string // off, on, cached, and the same with ", fixed" when the setting cannot be changed
	formFactor  string // in decimal, empty when the certificate does not have it
	unread      []string
}

// createdTime is the creation time that the card holds.
func (f *fields) createdTime() time.Time { return time.Unix(int64(f.created), 0).UTC() }

// parseFields reads the extensions of the arc of the maker's OpenPGP attestation out of a key's certificate.
// The source, the firmware, the fingerprint, the creation time, the serial number and the touch setting must
// be there; the name of the cardholder, the signature counter and the form factor may be left out, and the
// first two are held to their form and not returned. It refuses a value of another type or length, bytes after
// a value, an extension that stands twice, one that is missing, a touch setting that is not known, and an
// extension of the arc that is marked critical: no certificate of the maker marks one, and a critical one
// asks for a reader that knows it. An extension of the arc that is not known and is not critical is named in
// unread. Extensions outside the arc are not read here. The errors are fixed words.
func parseFields(exts []pkix.Extension) (*fields, error) {
	f := &fields{}
	base := arc()
	seen := map[string]bool{}
	var unread []asn1.ObjectIdentifier
	for _, e := range exts {
		if len(e.Id) < len(base) || !e.Id[:len(base)].Equal(base) {
			continue
		}
		id := e.Id.String()
		if seen[id] {
			return nil, errors.New("the key's certificate has an extension of the attestation twice")
		}
		seen[id] = true
		if e.Critical {
			return nil, errors.New("the key's certificate has a critical extension of the attestation")
		}
		if len(e.Id) != len(base)+1 {
			unread = append(unread, e.Id)
			continue
		}
		known, err := f.take(e.Id[len(base)], e.Value)
		if err != nil {
			return nil, err
		}
		if !known {
			unread = append(unread, e.Id)
		}
	}
	for _, r := range []struct {
		n    int
		name string
	}{
		{extSource, "the source of the key"}, {extFirmware, "the firmware"}, {extFingerprint, "the fingerprint"},
		{extCreated, "the creation time"}, {extSerial, "the serial number"}, {extTouch, "the touch setting"},
	} {
		if !seen[base.String()+"."+strconv.Itoa(r.n)] {
			return nil, errors.New("the key's certificate does not say " + r.name)
		}
	}
	slices.SortFunc(unread, slices.Compare)
	for _, id := range unread {
		f.unread = append(f.unread, id.String())
	}
	return f, nil
}

// take reads the value of the extension with the number n under the arc. It reports false for a number that is
// not known, whose value it does not read.
func (f *fields) take(n int, value []byte) (known bool, err error) {
	switch n {
	case extName:
		if text, ok := primitive(value, asn1.TagUTF8String); !ok || !utf8.Valid(text) {
			return true, errors.New("the name of the cardholder in the attestation is not one UTF8String")
		}
	case extSource:
		n, ok := attest.Uint(value)
		if !ok {
			return true, errors.New("the source of the key in the attestation is not one INTEGER")
		}
		f.source = n
	case extFirmware:
		b, ok := octets(value, len(f.firmware))
		if !ok {
			return true, errors.New("the firmware in the attestation is not an OCTET STRING of 3 bytes")
		}
		copy(f.firmware[:], b)
	case extFingerprint:
		b, ok := octets(value, len(f.fingerprint))
		if !ok {
			return true, errors.New("the fingerprint in the attestation is not an OCTET STRING of 20 bytes")
		}
		copy(f.fingerprint[:], b)
	case extCreated:
		b, ok := octets(value, 4)
		if !ok {
			return true, errors.New("the creation time in the attestation is not an OCTET STRING of 4 bytes")
		}
		f.created = binary.BigEndian.Uint32(b)
	case extCounter:
		if _, ok := attest.Uint(value); !ok {
			return true, errors.New("the signature counter in the attestation is not one INTEGER")
		}
	case extSerial:
		n, ok := attest.Uint(value)
		if !ok || n == 0 {
			return true, errors.New("the serial number in the attestation is not one positive INTEGER")
		}
		f.serial = strconv.FormatUint(n, 10)
	case extTouch:
		b, ok := octets(value, 1)
		if !ok {
			return true, errors.New("the touch setting in the attestation is not an OCTET STRING of 1 byte")
		}
		if f.touch = touchWords(b[0]); f.touch == "" {
			return true, errors.New("the touch setting in the attestation is not one that is known")
		}
	case extFormFactor:
		b, ok := octets(value, 1)
		if !ok {
			return true, errors.New("the form factor in the attestation is not an OCTET STRING of 1 byte")
		}
		f.formFactor = strconv.Itoa(int(b[0]))
	default:
		return false, nil
	}
	return true, nil
}

// touchWords is a touch setting in the words that the OpenPGP applet of this program uses for it, and "" for a
// byte that is no setting. 0, 1 and 3 were measured; 2 and 4 are documented by the maker.
func touchWords(b byte) string {
	switch b {
	case 0:
		return "off"
	case 1:
		return "on"
	case 2:
		return "on, fixed"
	case 3:
		return "cached"
	case 4:
		return "cached, fixed"
	}
	return ""
}

// primitive reads one universal, primitive DER value of the tag and nothing after it, and returns its content.
func primitive(der []byte, tag int) ([]byte, bool) {
	var v asn1.RawValue
	rest, err := asn1.Unmarshal(der, &v)
	if err != nil || len(rest) != 0 || v.Class != asn1.ClassUniversal || v.Tag != tag || v.IsCompound {
		return nil, false
	}
	return v.Bytes, true
}

// octets reads one OCTET STRING of exactly n bytes and nothing after it.
func octets(der []byte, n int) ([]byte, bool) {
	b, ok := primitive(der, asn1.TagOctetString)
	return b, ok && len(b) == n
}

// fingerprintText is the fingerprint in the form that package openpgp writes one.
func (f *fields) fingerprintText() string { return hex.EncodeToString(f.fingerprint[:]) }
