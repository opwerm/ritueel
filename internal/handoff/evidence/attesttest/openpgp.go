package attesttest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"slices"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/openpgp"
)

// The numbers of the extensions of an OpenPGP key certificate, under the arc 1.3.6.1.4.1.41482.5, for
// [CardFields].
const (
	CardName        = 1
	CardSource      = 2
	CardFirmware    = 3
	CardFingerprint = 4
	CardCreated     = 5
	CardCounter     = 6
	CardSerial      = 7
	CardTouch       = 8
	CardFormFactor  = 9
)

// CardFields are the extensions that a card writes into the certificate of a key of its OpenPGP applet, each
// as the raw bytes of its value, so that a test can write a wrong one. [CardFieldsOf] gives the right ones for
// a subkey; a test changes the copy it got.
type CardFields struct {
	// Values maps the number of an extension under the arc to its value.
	Values map[int][]byte
	// Critical marks the extensions with these numbers critical.
	Critical map[int]bool
	// More are written after the ones of Values, as they are.
	More []pkix.Extension
}

// CardFieldsOf returns what a card with the made-up serial number 12345678 and firmware 5.8.0 writes for a
// signature key that it made itself, whose fingerprint and creation time are those of the subkey packet at the
// start of the file, with the touch setting on: the form that was measured
// (docs/research/yubikey-openpgp-attestation-fields-2026-12-24.md).
func CardFieldsOf(t testing.TB, subkeyFile []byte) CardFields {
	t.Helper()
	s := subkeyOf(t, subkeyFile)
	fp, err := hex.DecodeString(s.Fingerprint())
	if err != nil {
		t.Fatal(err)
	}
	return CardFields{Values: map[int][]byte{
		CardName:        {0x0c, 0x00},
		CardSource:      Integer(t, 1),
		CardFirmware:    Octets(t, 5, 8, 0),
		CardFingerprint: Octets(t, fp...),
		CardCreated:     Octets(t, binary.BigEndian.AppendUint32(nil, uint32(s.Created().Unix()))...),
		CardCounter:     Integer(t, 3),
		CardSerial:      Integer(t, 12345678),
		CardTouch:       Octets(t, 1),
		CardFormFactor:  Octets(t, 1),
	}}
}

// subkeyOf reads the subkey at the start of a subkey file.
func subkeyOf(t testing.TB, file []byte) *openpgp.Subkey {
	t.Helper()
	first, _, err := openpgp.SplitSubkeyFile(file, handoff.MaxPrimaries)
	if err != nil {
		t.Fatalf("attesttest: the subkey file: %v", err)
	}
	s, err := openpgp.ReadSubkey(first)
	if err != nil {
		t.Fatalf("attesttest: the subkey: %v", err)
	}
	return s
}

func subkeyKey(t testing.TB, file []byte) *ecdsa.PublicKey {
	t.Helper()
	return subkeyOf(t, file).PublicKey()
}

// With returns a copy of the fields with the value of the extension n written as it is.
func (f CardFields) With(n int, value []byte) CardFields {
	out := CardFields{Values: map[int][]byte{}, Critical: f.Critical, More: f.More}
	for k, v := range f.Values {
		out.Values[k] = v
	}
	out.Values[n] = value
	return out
}

// Without returns a copy of the fields with the extension n left out.
func (f CardFields) Without(n int) CardFields {
	out := f.With(n, nil)
	delete(out.Values, n)
	return out
}

// Extensions writes the extensions in the order of their numbers, and More after them.
func (f CardFields) Extensions() []pkix.Extension {
	var numbers []int
	for n := range f.Values {
		numbers = append(numbers, n)
	}
	slices.Sort(numbers)
	var out []pkix.Extension
	for _, n := range numbers {
		out = append(out, pkix.Extension{Id: CardExtension(n), Critical: f.Critical[n], Value: bytes.Clone(f.Values[n])})
	}
	return append(out, f.More...)
}

// CardExtension is the object identifier of the extension with the numbers under the arc.
func CardExtension(n ...int) asn1.ObjectIdentifier {
	return append(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 5}, n...)
}

// Integer is a DER INTEGER.
func Integer(t testing.TB, n int64) []byte { return der(t, big.NewInt(n)) }

// Octets is a DER OCTET STRING of the bytes.
func Octets(t testing.TB, b ...byte) []byte { return der(t, append([]byte{}, b...)) }

func der(t testing.TB, v any) []byte {
	t.Helper()
	b, err := asn1.Marshal(v)
	if err != nil {
		t.Fatalf("attesttest: a value: %v", err)
	}
	return b
}

// SubkeyFile is a Public-Subkey packet of the P-384 key with the creation time, and nothing after it: the part
// of the file `<stem>.subkey.pgp` that an evidence verifier reads. It holds no back-signature, so no checker
// accepts it.
func SubkeyFile(t testing.TB, key *ecdsa.PublicKey, created time.Time) []byte {
	t.Helper()
	point, err := key.Bytes()
	if err != nil {
		t.Fatalf("attesttest: the key of a subkey: %v", err)
	}
	body := binary.BigEndian.AppendUint32([]byte{4}, uint32(created.Unix()))
	body = append(body, 19, 5, 0x2B, 0x81, 0x04, 0x00, 0x22) // ECDSA on P-384
	body = binary.BigEndian.AppendUint16(body, uint16(new(big.Int).SetBytes(point).BitLen()))
	body = append(body, point...)
	return append([]byte{0xC0 | 14, byte(len(body))}, body...)
}
