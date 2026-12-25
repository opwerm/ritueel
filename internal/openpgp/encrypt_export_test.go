package openpgp

import "testing"

// BackSignatureCount is the number of embedded signatures in either area of the body of a signature.
func BackSignatureCount(t testing.TB, body []byte) int {
	t.Helper()
	a, err := splitSig(body)
	if err != nil {
		t.Fatal(err)
	}
	return count(a.hashed, spEmbeddedSignature) + count(a.unhashed, spEmbeddedSignature)
}
