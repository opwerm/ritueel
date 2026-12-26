package openpgp

import (
	"slices"
	"testing"
)

// One point under two algorithm numbers is one key: ECDSA (19), and ECDH (18) with its parameters after the point.
func TestSameKeyMaterialAcrossAlgorithms(t *testing.T) {
	// version, creation time, algorithm, a curve of one octet and a point of 9 bits
	body := func(algo byte, rest ...byte) []byte {
		return slices.Concat([]byte{4, 0, 0, 0, 1, algo, 1, 0x2a, 0, 9, 1, 2}, rest)
	}
	if !sameKeyMaterial(body(19), body(18, 3, 1, 8, 7)) {
		t.Error("the same point under another algorithm is taken for another key")
	}
}
