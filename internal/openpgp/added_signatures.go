package openpgp

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"time"
)

// This file says which signature packets a certificate holds and on what each stands. It verifies nothing: a caller
// reads the certificate with [ReadForeignCertificate] and judges the certifications of others with
// [ReadStoredCertificationFile].

// PlacedSignature is one signature packet of a certificate with the component that it stands on.
type PlacedSignature struct {
	// Subkey is the fingerprint of the subkey that the signature stands on, and UserID the text of the user ID. Both are
	// empty for a signature on the primary key itself.
	Subkey, UserID string
	// Type is the signature type, and Issuer the issuer fingerprint of the hashed area, "" when it has none.
	Type   uint8
	Issuer string
	// Created is the signature creation time, and Expires the end of the signature itself, zero when it states none.
	Created, Expires time.Time
	// SHA256 is the digest of the signature packet.
	SHA256 [sha256.Size]byte
}

// PlacedSignatures lists the signatures of a certificate, which may hold certifications of other keys, in the order of
// the certificate. It refuses with an [ErrMerge] bytes that do not split into the packets of a public key, a signature
// that does not read and a component of another kind than a user ID or a subkey.
func PlacedSignatures(cert []byte) ([]PlacedSignature, error) {
	differs := func() ([]PlacedSignature, error) {
		return nil, fail(ErrMerge, "the certificate does not read as a key with its user IDs, subkeys and signatures")
	}
	if len(cert) == 0 || len(cert) > MaxForeignKeyBytes {
		return differs()
	}
	pkts, err := certPackets(cert)
	if err != nil || len(pkts) == 0 || pkts[0].tag != tagPublicKey {
		return differs()
	}
	var out []PlacedSignature
	subkey, user := "", ""
	for _, p := range pkts[1:] {
		switch p.tag {
		case tagUserID:
			subkey, user = "", string(p.body)
			if user == "" {
				return differs()
			}
		case tagSubkey:
			fp, err := foreignFingerprint(p.body)
			if err != nil {
				return differs()
			}
			subkey, user = hex.EncodeToString(fp), ""
		case tagSignature:
			a, err := splitSig(p.body)
			if err != nil {
				return differs()
			}
			s := PlacedSignature{Subkey: subkey, UserID: user, Type: a.sigType, SHA256: sha256.Sum256(p.raw)}
			if fp, ok := find(a.hashed, spIssuerFingerprint); ok && len(fp) > 1 {
				s.Issuer = hex.EncodeToString(fp[1:])
			}
			if t, ok := find(a.hashed, spCreationTime); ok && len(t) == 4 {
				s.Created = time.Unix(int64(binary.BigEndian.Uint32(t)), 0).UTC()
				if life, ok := find(a.hashed, spSigExpiration); ok && len(life) == 4 && binary.BigEndian.Uint32(life) != 0 {
					s.Expires = s.Created.Add(time.Duration(binary.BigEndian.Uint32(life)) * time.Second)
				}
			}
			out = append(out, s)
		default:
			return differs()
		}
	}
	return out, nil
}

// AddedSignatures lists the signatures that after holds and before does not. It refuses with an [ErrMerge] a pair that
// differs by anything else than added signature packets: a packet that is gone, moved or changed, and any other packet
// that is new.
func AddedSignatures(before, after []byte) ([]PlacedSignature, error) {
	differs := func() ([]PlacedSignature, error) {
		return nil, fail(ErrMerge, "the certificate differs by more than added signatures")
	}
	if err := CertExtends(before, after); err != nil {
		return differs()
	}
	old, err := certPackets(before)
	if err != nil {
		return differs()
	}
	now, err := certPackets(after)
	if err != nil {
		return differs()
	}
	placed, err := PlacedSignatures(after)
	if err != nil {
		return differs()
	}
	var out []PlacedSignature
	i, n := 0, 0 // the next packet of before, and the next signature of after
	for _, p := range now {
		isSig := p.tag == tagSignature
		if i < len(old) && bytes.Equal(p.raw, old[i].raw) {
			i++
		} else {
			if !isSig {
				return differs()
			}
			out = append(out, placed[n])
		}
		if isSig {
			n++
		}
	}
	if i != len(old) {
		return differs()
	}
	return out, nil
}
