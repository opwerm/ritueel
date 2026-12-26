package openpgp_test

import (
	"bytes"
	"testing"

	"ritueel.id/ritueel/internal/openpgp"
)

func TestKeyMaterialsAreOneForOneKeyUnderEveryAlgorithmOctet(t *testing.T) {
	t.Parallel()
	of := func(algo, created byte, parts ...[]byte) string {
		body := append([]byte{4, 0, 0, 0, created, algo}, bytes.Join(parts, nil)...)
		got, err := openpgp.KeyMaterials(wrap(14, body))
		if err != nil || len(got) != 1 {
			t.Fatalf("algorithm %d: %v", algo, err)
		}
		return got[0]
	}
	// number is a multiprecision integer whose first octet has its top bit set, or the point 0x40.
	number := func(b []byte) []byte {
		bits := len(b) * 8
		if b[0] == 0x40 {
			bits--
		}
		return append([]byte{byte(bits >> 8), byte(bits)}, b...)
	}
	raw := bytes.Repeat([]byte{0x9c}, 32)
	old := number(append([]byte{0x40}, raw...))
	n, e := number(bytes.Repeat([]byte{0xd1}, 256)), []byte{0, 17, 1, 0, 1}
	p384 := []byte{5, 0x2b, 0x81, 0x04, 0x00, 0x22}
	point := number(bytes.Repeat([]byte{0x84}, 97))
	kdf := []byte{3, 1, 9, 9}
	curve25519 := []byte{10, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01}
	ed25519 := []byte{9, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01}
	for name, pair := range map[string][2]string{
		"RSA to encrypt":         {of(1, 1, n, e), of(2, 2, n, e)},
		"RSA to sign":            {of(1, 1, n, e), of(3, 1, n, e)},
		"ECDSA and ECDH":         {of(19, 1, p384, point), of(18, 2, p384, point, kdf)},
		"X25519 and its old way": {of(25, 1, raw), of(18, 2, curve25519, old, kdf)},
		"Ed25519 and EdDSA":      {of(27, 1, raw), of(22, 2, ed25519, old)},
	} {
		if pair[0] != pair[1] {
			t.Errorf("%s: two values for one key", name)
		}
	}
	for name, pair := range map[string][2]string{
		"a signing and an agreement key of the same octets": {of(27, 1, raw), of(25, 1, raw)},
		"another point": {of(19, 1, p384, point), of(19, 1, p384, number(bytes.Repeat([]byte{0x85}, 97)))},
	} {
		if pair[0] == pair[1] {
			t.Errorf("%s: one value for two keys", name)
		}
	}
}
