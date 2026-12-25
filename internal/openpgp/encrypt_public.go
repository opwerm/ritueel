package openpgp

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"time"
)

// This file reads the public half of an encryption subkey out of a certificate, for a card that takes its private half.

// encryptionPointEnd is how many bytes of the body of an encryption subkey stand from the first byte of its point to the
// end: the point and the KDF parameters.
var encryptionPointEnd = EncryptionScalarLen + len(encryptionKDF)

// CertificateEncryptionKey returns the public point, 32 bytes in the form of RFC 7748, and the creation time of the
// subkey with the fingerprint of 40 lower-case hexadecimal digits. The certificate is read against its digest, as
// [ReadForeignCertificate] reads it. The subkey must be in the certificate, bound by the primary, not revoked, have the
// key flags 0x0C alone and be an encryption subkey in the form that [NewEncryptionSubkey] writes: anything else is false
// with no error. With revokedToo a revoked subkey is held as well: a card that still has it must be able to take another.
// An error is a certificate that does not read. ends is when the subkey expires, zero when it does not: whether that
// time passed is for the caller to judge.
func CertificateEncryptionKey(cert []byte, digest HeldDigest, fingerprint string, revokedToo bool) (point []byte, created, ends time.Time, held bool, err error) {
	k, err := ReadForeignCertificate(cert, digest)
	if err != nil {
		return nil, time.Time{}, time.Time{}, false, err
	}
	bound := false
	for _, s := range k.Subkeys {
		if s.Fingerprint == fingerprint && s.InCertificate && s.Bound && (revokedToo || !s.Revoked) && s.Flags == flagEncrypt {
			bound, ends = true, s.Expires
		}
	}
	if !bound {
		return nil, time.Time{}, time.Time{}, false, nil
	}
	packets, err := certPackets(cert)
	if err != nil {
		return nil, time.Time{}, time.Time{}, false, err
	}
	for _, p := range packets {
		if p.tag != tagSubkey {
			continue
		}
		fp, err := foreignFingerprint(p.body)
		if err != nil || hex.EncodeToString(fp) != fingerprint {
			continue
		}
		at := len(p.body) - encryptionPointEnd
		if at < 5 {
			break
		}
		created = time.Unix(int64(binary.BigEndian.Uint32(p.body[1:5])), 0).UTC()
		point = bytes.Clone(p.body[at : at+EncryptionScalarLen])
		// the body is the one that this package writes for that time and point, byte for byte
		if !bytes.Equal(encryptionBody(created, point), p.body) {
			break
		}
		return point, created, ends, true, nil
	}
	return nil, time.Time{}, time.Time{}, false, nil
}
