package openpgp

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"io"
	"math/big"
	"time"
)

// This file makes the encryption subkey of a person (record 0008, rule 10): X25519, made in software, as the older
// form that GnuPG reads and a card holds: ECDH (algorithm 18) on the curve Curve25519, with its KDF parameters
// (RFC 9580, sections 5.5.5.6 and 9.2). The private half is a scalar of 32 bytes in the form of RFC 7748, little-endian
// and clamped. This package holds no scalar: a caller passes it in and clears it.

const (
	// EncryptionScalarLen is the length of the scalar of an encryption subkey in bytes.
	EncryptionScalarLen = 32

	// flagEncrypt is the key flags octet of the encryption subkey: communications (0x04) and storage (0x08).
	flagEncrypt = 0x04 | 0x08
)

// curve25519OID is the object identifier of Curve25519 in ECDH keys as OpenPGP writes it (RFC 9580, section 9.2),
// with its length octet.
var curve25519OID = []byte{10, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01}

// encryptionKDF is the KDF field of the subkey (RFC 9580, section 5.5.5.6): three octets follow, the reserved 1,
// SHA-256 (8) and AES-128 (7).
var encryptionKDF = []byte{3, 1, 8, 7}

// EncryptionSubkey is the public half of an encryption subkey: the point and the creation time, which together fix the
// fingerprint. The zero value holds nothing and is refused.
type EncryptionSubkey struct {
	k     *key
	point []byte // 32 bytes, the form of RFC 7748
}

// GenerateEncryptionScalar reads a new scalar from rnd (the system's random source when rnd is nil) and clamps it
// before it returns it. The caller clears it. The error holds no byte of it.
func GenerateEncryptionScalar(rnd io.Reader) ([]byte, error) {
	if rnd == nil {
		rnd = rand.Reader
	}
	s := make([]byte, EncryptionScalarLen)
	if _, err := io.ReadFull(rnd, s); err != nil {
		clear(s)
		return nil, fail(ErrParams, "the random source gave no %d bytes", EncryptionScalarLen)
	}
	s[0] &= 0xF8
	s[31] &= 0x7F
	s[31] |= 0x40
	return s, nil
}

// clamped tells whether s is 32 bytes in the clamped form of RFC 7748, section 5.
func clamped(s []byte) bool {
	return len(s) == EncryptionScalarLen && s[0]&0x07 == 0 && s[31]&0xC0 == 0x40
}

// encryptionPoint is the public point of a clamped scalar. A scalar of another length or one that is not clamped is an
// [ErrParams]: GnuPG expects the clamped form, so no other form is used anywhere. crypto/ecdh keeps a copy of the
// scalar in its private key, which cannot be cleared.
func encryptionPoint(scalar []byte) ([]byte, error) {
	if !clamped(scalar) {
		return nil, fail(ErrParams, "the scalar is not %d bytes in the clamped form of RFC 7748", EncryptionScalarLen)
	}
	priv, err := ecdh.X25519().NewPrivateKey(scalar)
	if err != nil {
		return nil, fail(ErrParams, "the scalar is not an X25519 private key")
	}
	return priv.PublicKey().Bytes(), nil
}

// encryptionBody is the body of the version 4 key packet of an encryption subkey: version, time, algorithm, curve, the
// point as 0x40 and its 32 bytes, and the KDF parameters.
func encryptionBody(created time.Time, point []byte) []byte {
	body := []byte{4}
	body = append(body, u32(unixU32(created))...)
	body = append(body, algoECDH)
	body = append(body, curve25519OID...)
	body = append(body, mpi(new(big.Int).SetBytes(append([]byte{0x40}, point...)))...)
	return append(body, encryptionKDF...)
}

// NewEncryptionSubkey makes the encryption subkey of a clamped scalar and a creation time. A scalar that is not clamped,
// or a time that has a fraction of a second or is outside the years 1970 to 2106, is an [ErrParams]. The packet is read
// again with the reader of the package and with go-crypto before it is returned. Nothing of the scalar is kept.
func NewEncryptionSubkey(scalar []byte, created time.Time) (*EncryptionSubkey, error) {
	if err := checkTime("the creation time of the key", created); err != nil {
		return nil, err
	}
	point, err := encryptionPoint(scalar)
	if err != nil {
		return nil, err
	}
	body := encryptionBody(created, point)
	if _, err := parseForeignPublic("the encryption subkey", body, true, true); err != nil {
		return nil, fail(ErrParams, "the key packet does not read back: %v", err)
	}
	fp, err := foreignFingerprint(body)
	if err != nil {
		return nil, err
	}
	pkt := wrap(tagSubkey, body)
	pk, err := agreePublic(pkt, body, fp, true)
	if err != nil {
		return nil, fail(ErrParams, "the key packet does not read back: %v", err)
	}
	return &EncryptionSubkey{
		k:     &key{pk: pk, created: created.UTC(), body: body, packet: pkt, fp: fp, keyID: fp[12:]},
		point: point,
	}, nil
}

// Packet is a copy of the Public-Subkey packet, with its header. It is nil for a nil or zero value.
func (s *EncryptionSubkey) Packet() []byte {
	if s == nil || s.k == nil {
		return nil
	}
	return bytes.Clone(s.k.packet)
}

// Fingerprint is the version 4 fingerprint: 40 lower-case hexadecimal digits. It is empty for a nil or zero value.
func (s *EncryptionSubkey) Fingerprint() string {
	if s == nil || s.k == nil {
		return ""
	}
	return hex.EncodeToString(s.k.fp)
}

// Created is the creation time, in UTC. It is the zero time for a nil or zero value.
func (s *EncryptionSubkey) Created() time.Time {
	if s == nil || s.k == nil {
		return time.Time{}
	}
	return s.k.created
}

// PublicKey is a copy of the public point: the 32 bytes of RFC 7748, as a card gives them. It is nil for a nil or zero
// value.
func (s *EncryptionSubkey) PublicKey() []byte {
	if s == nil || s.k == nil {
		return nil
	}
	return bytes.Clone(s.point)
}
