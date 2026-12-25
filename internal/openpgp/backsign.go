package openpgp

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"encoding/asn1"
	"fmt"
	"io"
	"math/big"
	"time"
)

// This file writes what a requester sends for a subkey (docs/reference/hand-off-contract.md, "OpenPGP
// subkey", "The request"): the Public-Subkey packet of a key that a card or another key store made, and the
// back-signatures by that key. What it writes is read again with the readers of request.go before it is
// returned. That proves its form and its signatures. It does not prove what the certifier judges at its own
// time: a time of signing that lies in the certifier's future is made here and refused there.

// rawSignatureSize is the size of an ECDSA P-384 signature as a card gives it: r and s, 48 bytes each, big
// endian, with their leading zeros.
const rawSignatureSize = 96

// DigestSigner signs with the private key of a subkey. It is given the 48 bytes of a SHA-384 digest and
// returns r and s of an ECDSA P-384 signature, 48 bytes each: 96 bytes. The OpenPGP application of a card
// answers in this form, for its signature key and for its authentication key. A signer is asked once for each
// signature and never a second time: a card may want a touch for each. Nothing that it returns is used before
// it verified with the public key of the subkey.
type DigestSigner interface {
	Sign(digest []byte) ([]byte, error)
}

// NewSubkey makes the subkey of a public key and its creation time, which together fix the fingerprint. The
// key store keeps no creation time, or one of its own, so the caller chooses the time and keeps it. The
// packet ([Subkey.Packet]) is written here and read by [ReadSubkey]. A key that is nil, is not on P-384 or is
// not a point of the curve, or a time that has a fraction of a second or is outside the years 1970 to 2106,
// is an [ErrParams]. Nothing is returned with an error.
func NewSubkey(pub *ecdsa.PublicKey, created time.Time) (*Subkey, error) {
	if pub == nil {
		return nil, fail(ErrParams, "there is no key")
	}
	k, err := newKey(pub, created)
	if err != nil {
		return nil, err
	}
	return ReadSubkey(wrap(tagSubkey, k.body))
}

// Packet is a copy of the Public-Subkey packet, with its header: the first packet of the file
// `<stem>.subkey.pgp`. It is nil for a nil or zero value.
func (s *Subkey) Packet() []byte {
	if s == nil || s.k == nil {
		return nil
	}
	return bytes.Clone(s.k.packet)
}

// BackSign makes the back-signatures of a subkey: for each primary, in the order given, one signature packet
// of type 0x19 (the primary key binding) by the subkey over that primary and the subkey, with ECDSA and
// SHA-384. The hashed area holds the time at and the issuer fingerprint of the subkey, the unhashed area the
// issuer key ID of the subkey, and nothing else, as the contract page says. The contract asks for them for a
// subkey that signs and for one that authenticates; a primary may be of any kind that [NewPrimaryKey] or
// [AdoptedPrimaryKey] takes.
//
// Every parameter is checked before the signer is asked for the first signature. No signer, no subkey, no
// primary, a primary that is there twice or whose key is the subkey's own, and a time that is not whole
// seconds in the years 1970 to 2106 or is before the creation of the subkey or of a primary, are an
// [ErrParams]. A signer that fails, that panics, or whose answer is not 96 bytes or does not verify with the
// subkey, is an [ErrSignature]; the error of the signer is wrapped too. Each finished packet is checked with
// [VerifyBackSignature]. Nothing is returned with an error, also when an earlier signature was good.
func BackSign(s DigestSigner, sub *Subkey, primaries []*PrimaryKey, at time.Time) ([][]byte, error) {
	if isNil(s) {
		return nil, fail(ErrParams, "there is no signer")
	}
	if sub == nil || sub.k == nil {
		return nil, fail(ErrParams, "there is no subkey")
	}
	if err := checkTime("the time of the back-signature", at); err != nil {
		return nil, err
	}
	if at.Before(sub.k.created) {
		return nil, fail(ErrParams, "the time of the back-signature is before the creation of the subkey")
	}
	if len(primaries) == 0 {
		return nil, fail(ErrParams, "there is no primary")
	}
	// The list is copied, so that what is checked is what is signed.
	held := make([]*PrimaryKey, 0, len(primaries))
	seen := make(map[string]bool, len(primaries))
	for _, p := range primaries {
		switch {
		case p == nil || p.k == nil:
			return nil, fail(ErrParams, "there is no primary")
		case seen[p.Fingerprint()]:
			return nil, fail(ErrParams, "a primary is there twice")
		case p.k.ec != nil && p.k.ec.Equal(sub.k.ec):
			return nil, fail(ErrParams, "the public point of the subkey is the primary's own")
		case at.Before(p.k.created):
			return nil, fail(ErrParams, "the time of the back-signature is before the creation of the primary")
		}
		seen[p.Fingerprint()] = true
		held = append(held, &PrimaryKey{k: p.k})
	}
	out := make([][]byte, 0, len(held))
	for _, p := range held {
		body, err := signWith(nil, rawSigner{s}, signKey{algo: algoECDSA, ec: sub.k.ec}, sigSpec{
			sigType: sigPrimaryKeyBinding,
			hashed: []subpacket{
				{typ: spCreationTime, data: u32(unixU32(at))},
				sub.k.issuerFingerprint(),
			},
			unhashed: []subpacket{sub.k.issuerKeyID()},
			data:     [][]byte{hashPrefix(p.k.body), hashPrefix(sub.k.body)},
		})
		if err != nil {
			return nil, err
		}
		pkt := wrap(tagSignature, body)
		if err := VerifyBackSignature(pkt, p, sub, at); err != nil {
			return nil, fail(ErrSignature, "the back-signature does not read back as it was built: %v", err)
		}
		out = append(out, pkt)
	}
	return out, nil
}

// rawSigner is a [DigestSigner] as the signing step takes it: it writes the r and s of the answer as the DER
// value that [signWith] checks with the public key. It names no public key, because signWith is given it.
type rawSigner struct{ s DigestSigner }

func (rawSigner) Public() crypto.PublicKey { return nil }

func (r rawSigner) Sign(_ io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	raw, err := r.s.Sign(digest)
	if err != nil {
		return nil, err
	}
	if len(raw) != rawSignatureSize {
		return nil, fmt.Errorf("the answer is %d bytes, not the %d bytes of r and s", len(raw), rawSignatureSize)
	}
	const half = rawSignatureSize / 2
	return asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(raw[:half]), new(big.Int).SetBytes(raw[half:])})
}
