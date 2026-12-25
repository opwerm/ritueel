package openpgp

import "testing"

// ArmourPrivate is the armour of a secret block, so that a test can put other packets in the form that is written.
var ArmourPrivate = armourPrivate

// SameKeyMaterial is the comparison of two key packet bodies that refuses a key that a certificate has already.
var SameKeyMaterial = sameKeyMaterial

// BackSignatureCount is the number of embedded signatures in either area of the body of a signature.
func BackSignatureCount(t testing.TB, body []byte) int {
	t.Helper()
	a, err := splitSig(body)
	if err != nil {
		t.Fatal(err)
	}
	return count(a.hashed, spEmbeddedSignature) + count(a.unhashed, spEmbeddedSignature)
}
