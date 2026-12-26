package ceremony

import (
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp"
)

// Of the subkeys that cannot be read, only one of another algorithm is passed over: any other one stops, since it may be a bound key.
func TestABirthPassesOverAnotherAlgorithmOnly(t *testing.T) {
	t.Parallel()
	// a Public-Subkey packet: version 4, a creation time, then the algorithm and what follows it
	packet := func(rest ...byte) []byte {
		body := append([]byte{4, 0x60, 0, 0, 0}, rest...)
		return append([]byte{0xCE, byte(len(body))}, body...)
	}
	const ecdh, ecdsa = 18, 19
	if keys, err := boundKeys(packet(ecdh, 1, 2, 3)); err != nil || len(keys) != 0 {
		t.Errorf("another algorithm: %v %v", keys, err)
	}
	// ECDSA on P-384 with a point that is cut
	if _, err := boundKeys(packet(ecdsa, 5, 0x2B, 0x81, 0x04, 0x00, 0x22, 0xFF)); err == nil {
		t.Error("a damaged P-384 subkey is passed over")
	}
}

// The certificate of a person with an encryption subkey is read by the next birth: that key is none of a card birth.
func TestABirthPassesOverAnEncryptionSubkey(t *testing.T) {
	t.Parallel()
	scalar, err := openpgp.GenerateEncryptionScalar(nil)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := openpgp.NewEncryptionSubkey(scalar, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if keys, err := boundKeys(sub.Packet()); err != nil || len(keys) != 0 {
		t.Errorf("an encryption subkey: %v %v", keys, err)
	}
}
