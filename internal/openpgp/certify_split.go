package openpgp

import (
	"bytes"
	"slices"
)

// SplitCertifications parts a certificate that holds certifications of other keys into the certificate of what its
// primary signed and the certification packets of others. It takes out every signature of the type 0x10 on a user
// ID that names, in its hashed area, an issuer fingerprint other than the primary's, and nothing else. It verifies
// nothing: a caller reads the first result with [ReadForeignCertificate], reads each of the others with
// [ReadCertificationFile], and holds the certificate to [MergeCertifications] of the two. It refuses with an
// [ErrCertification] a certificate that is not the whole packets of a public key with the shortest headers.
func SplitCertifications(cert []byte) (own []byte, others [][]byte, err error) {
	if len(cert) == 0 || len(cert) > MaxForeignKeyBytes {
		return nil, nil, fail(ErrCertification, "the certificate is empty or longer than MaxForeignKeyBytes (%d bytes)", MaxForeignKeyBytes)
	}
	if err := checkCertificateFraming(cert); err != nil {
		return nil, nil, fail(ErrCertification, "the certificate: %v", err)
	}
	pkts, err := certPackets(cert)
	if err != nil {
		return nil, nil, fail(ErrCertification, "the certificate does not split into packets")
	}
	fp, err := foreignFingerprint(pkts[0].body)
	if err != nil {
		return nil, nil, fail(ErrCertification, "the primary key has no fingerprint")
	}
	named := append([]byte{4}, fp...)
	onUserID := false
	for _, p := range pkts {
		if p.tag != tagSignature {
			onUserID = p.tag == tagUserID
		} else if onUserID {
			if a, err := splitSig(p.body); err == nil && a.sigType == sigGenericCertification {
				if issuer, ok := find(a.hashed, spIssuerFingerprint); ok && !bytes.Equal(issuer, named) {
					others = append(others, slices.Clone(p.raw))
					continue
				}
			}
		}
		own = append(own, p.raw...)
	}
	return own, others, nil
}
