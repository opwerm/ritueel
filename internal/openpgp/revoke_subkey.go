package openpgp

import (
	"bytes"
	"crypto/sha256"
)

// MergeSubkeyRevocations puts revocations of subkeys into the certificate of a main key, each after the signatures of
// its subkey. The certificate may hold certifications of other keys: every packet that it has stays, byte for byte and
// in its order. cert is not changed.
//
// It refuses with an [ErrParams] a certificate whose primary is revoked, no revocation and an empty one, and with an
// [ErrMerge] a subkey that the certificate does not have or holds revoked, one subkey given twice, a revocation that
// is not by the primary or does not verify, and one that does not revoke the subkey. The certificate without the
// certifications of others is read again with the reader of the package, which verifies every signature.
func MergeSubkeyRevocations(cert []byte, revocations ...*SubkeyRevocation) ([]byte, error) {
	if len(revocations) == 0 {
		return nil, fail(ErrParams, "there is nothing to merge")
	}
	own, _, err := SplitCertifications(cert)
	if err != nil {
		return nil, err
	}
	k, err := ReadForeignCertificate(own, HeldDigest{sum: sha256.Sum256(own)})
	if err != nil {
		return nil, err
	}
	if err := snapUsable(&k.snap); err != nil {
		return nil, err
	}
	held := map[string]bool{} // revoked or not, by fingerprint
	for _, s := range k.Subkeys {
		held[s.Fingerprint] = s.Revoked
	}
	adds := make([]Addition, 0, len(revocations))
	given := map[string]bool{}
	for i, r := range revocations {
		if r == nil || len(r.sig) == 0 {
			return nil, fail(ErrParams, "revocation %d is empty", i)
		}
		fp := r.Fingerprint()
		revoked, ok := held[fp]
		switch {
		case !ok:
			return nil, fail(ErrMerge, "the subkey of revocation %d is not in the certificate", i)
		case revoked:
			return nil, fail(ErrMerge, "the subkey of revocation %d is revoked already", i)
		case given[fp]:
			return nil, fail(ErrMerge, "the subkey of revocation %d is given twice", i)
		}
		given[fp] = true
		adds = append(adds, r)
	}
	merged, err := mergeInto(k, adds, nil) // it holds that each named subkey reads back as revoked
	if err != nil {
		return nil, err
	}
	// The same places in the certificate as it stands, with the certifications of others.
	res, _, _, err := placeAdditions(&ForeignKey{cert: cert, snap: k.snap}, adds)
	if err != nil {
		return nil, err
	}
	if err := checkPlaced(res, merged); err != nil {
		return nil, err
	}
	return res, CertExtends(cert, res)
}

// checkPlaced holds res, without the certifications of others, to the certificate that the reader verified.
func checkPlaced(res, verified []byte) error {
	if own, _, err := SplitCertifications(res); err != nil || !bytes.Equal(own, verified) {
		return fail(ErrMerge, "the certificate with the revocations is not the one that was verified")
	}
	return nil
}
