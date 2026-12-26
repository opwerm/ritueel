package openpgp

// CheckPlacedForTest is the last comparison of [MergeSubkeyRevocations]. No input of that function reaches its
// refusal: certifications of others stand on user IDs, before every place of a revocation.
var CheckPlacedForTest = checkPlaced

// SubkeyRevocationWithForTest is r with the signature packet that change makes of its own: a caller of the package
// cannot make a revocation that does not verify.
func SubkeyRevocationWithForTest(r *SubkeyRevocation, change func(sig []byte) []byte) *SubkeyRevocation {
	c := *r
	c.sig = change(r.Signature())
	return &c
}
