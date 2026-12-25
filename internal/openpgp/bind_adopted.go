package openpgp

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"time"

	"ritueel.id/ritueel/internal/pki"
)

// This file binds a new signing or authentication subkey under the primary of an adopted key and merges it into the
// person's certificate (record 0008, rules 7 and 9). The subkey and its back-signature come from outside, as they do for
// [BindSubkey]: the key is born on a card or in another key store, and its private half is never here.

// AdoptedBindParams names the subkey that the primary of an adopted key binds at a ceremony.
type AdoptedBindParams struct {
	// CeremonyTime is the creation time of the binding, in whole seconds. It must be after the newest signature that
	// counts in the key, as for every signature of an adopted key.
	CeremonyTime time.Time
	// Subkey is the Public-Subkey packet, held to the rules of [BindParams]: version 4, ECDSA on P-384, whatever the
	// algorithm of the primary is.
	Subkey []byte
	// BackSig is the back-signature by the subkey over this primary, held to the rules of [BindParams].
	BackSig []byte
	// Capability is "sign" (key flag 0x02) or "authenticate" (0x20) and nothing else.
	Capability string
}

// AdoptedBinding is a new subkey of an adopted key with its binding, as [BindAdoptedSubkey] or
// [BindAdoptedEncryptionSubkey] made it and as [MergeBindings] takes it. The zero value holds nothing and is refused by the merge.
type AdoptedBinding struct {
	signed
	primary    []byte // the public key packet of the primary that made it
	sub        *key
	flag       byte
	capability string
	at, ends   time.Time
}

// Packets are the two packets that a certificate gets: the Public-Subkey packet, with the shortest header of the
// new format, and the binding.
func (b *AdoptedBinding) Packets() []byte {
	if b == nil || b.sub == nil {
		return nil
	}
	return append(wrap(tagSubkey, b.sub.body), b.sig...)
}

// Fingerprint is the fingerprint of the subkey: 40 lower-case hexadecimal digits. It is empty for a nil or zero value.
func (b *AdoptedBinding) Fingerprint() string {
	if b == nil || b.sub == nil {
		return ""
	}
	return hex.EncodeToString(b.sub.fp)
}

// Capability is "sign", "authenticate" or "encrypt". It is empty for a nil or zero value.
func (b *AdoptedBinding) Capability() string {
	if b == nil {
		return ""
	}
	return b.capability
}

// Ends is the instant the subkey ends, in UTC. It is the zero time for a nil or zero value.
func (b *AdoptedBinding) Ends() time.Time {
	if b == nil {
		return time.Time{}
	}
	return b.ends
}

func (b *AdoptedBinding) place() placement {
	return placement{kind: placeNewSubkey, target: b.sub.fp, packets: [][]byte{wrap(tagSubkey, b.sub.body), b.sig}, typ: sigSubkeyBinding}
}

// BindAdoptedSubkey binds a subkey under the primary of an adopted key: RSA with 4096 bits, Ed25519 or ECDSA on
// P-384. The request is held to the rules of [BindSubkey] by the same code, and the binding (type 0x18) has the same
// subpackets in the same order; only the algorithm of the signature is the primary's, always with SHA-384.
//
// The subkey ends 13 calendar months after the ceremony, at the instant that an intermediate certificate issued at the
// same ceremony would (record 0008, rule 7; docs/reference/hand-off-contract.md, "What comes back"). The end is not a
// parameter, so that no caller can choose another. It is not held to the end of the primary: the primary is extended
// at each use, and a caller that does not extend it must look at its end first.
//
// It refuses with an [ErrParams] a nil issuer, another capability, and a ceremony time that the signing for an adopted
// key refuses; with an [ErrRequest] a subkey or a back-signature that breaks a rule, a subkey that is the primary's own
// key, a key that the certificate of the issuer already has as a subkey (revoked or not, and whatever creation time it
// has there), and a back-signature that the certificate could not hold byte for byte; and with an [ErrAdoptionLimit] a
// subkey that the certificate has no room for. All of this is refused before the signer is asked. The signer is
// asked once, and nothing is returned with an error.
//
// The room is counted for this one subkey. Several subkeys of one ceremony are made with one issuer at one time and
// merged by one call of [MergeBindings], which refuses them together if they do not fit together.
func BindAdoptedSubkey(rnd io.Reader, a *AdoptedIssuer, p AdoptedBindParams) (*AdoptedBinding, error) {
	if a == nil || a.ident == nil {
		return nil, fail(ErrParams, "there is no issuer")
	}
	pl, err := planAdopted(a.ident, &a.snap, p)
	if err != nil {
		return nil, err
	}
	prep := pl.prep
	body, err := a.sign(rnd, prep.spec)
	if err != nil {
		return nil, err
	}
	pkt, err := prep.finish(body)
	if err != nil {
		return nil, err
	}
	if got, err := tbsOfPacket(prep.spec.data, body); err != nil || !bytes.Equal(got, pl.tbs) {
		return nil, fail(ErrSignature, "the binding does not hash the bytes that were built for it")
	}
	return &AdoptedBinding{
		signed:     signed{sig: pkt, planned: sha256.Sum256(pl.tbs)},
		primary:    bytes.Clone(a.ident.packet),
		sub:        prep.sub,
		flag:       prep.flag,
		capability: p.Capability,
		at:         p.CeremonyTime.UTC(),
		ends:       pl.ends,
	}, nil
}

// PlannedBinding is what [BindAdoptedSubkey] would sign for a request, as [PlanAdoptedBinding] makes it with no signer.
type PlannedBinding struct {
	// Fingerprint is the fingerprint of the subkey: 40 lower-case hexadecimal digits.
	Fingerprint string
	// Created is the creation time of the subkey and Ends the instant it ends, both in UTC.
	Created, Ends time.Time
	// Digest is the SHA-256 of the bytes that the signature hashes: the PlannedDigest of the binding that is made.
	Digest [sha256.Size]byte
}

// PlanAdoptedBinding plans the binding of one subkey under the primary of k, with no signer. It runs the code that
// [BindAdoptedSubkey] runs before it asks its signer, so it refuses what that refuses and gives the digest that it signs.
// A nil key, a key that no reader made and a key whose primary is revoked are an [ErrParams].
func PlanAdoptedBinding(k *ForeignKey, p AdoptedBindParams) (*PlannedBinding, error) {
	if k == nil {
		return nil, fail(ErrParams, "there is no key")
	}
	ident, err := identOf(&k.snap)
	if err != nil {
		return nil, err
	}
	pl, err := planAdopted(ident, &k.snap, p)
	if err != nil {
		return nil, err
	}
	return &PlannedBinding{
		Fingerprint: hex.EncodeToString(pl.prep.sub.fp),
		Created:     pl.prep.sub.created,
		Ends:        pl.ends,
		Digest:      sha256.Sum256(pl.tbs),
	}, nil
}

// adoptedPlan is a binding under an adopted primary before it is signed.
type adoptedPlan struct {
	prep *preparedBinding
	ends time.Time
	tbs  []byte
}

// planAdopted holds a request to every rule of a binding under the primary ident of the snapshot s. Nothing is signed.
func planAdopted(ident *key, s *fkSnapshot, p AdoptedBindParams) (*adoptedPlan, error) {
	flag, err := capabilityFlag(p.Capability)
	if err != nil {
		return nil, err
	}
	if err := checkSigTime(s, p.CeremonyTime); err != nil {
		return nil, err
	}
	ends, err := pki.AddMonths(p.CeremonyTime, pki.IntermediateValidityMonths)
	if err != nil {
		return nil, fail(ErrParams, "the ceremony time does not take %d months: %v", pki.IntermediateValidityMonths, err)
	}
	prep, err := prepareBinding(ident, p.CeremonyTime, flag, p.Subkey, p.BackSig, ends)
	if err != nil {
		return nil, err
	}
	if hasKey(s, prep.sub) {
		return nil, fail(ErrRequest, "the certificate already has this key as a subkey")
	}
	back, err := splitSig(prep.backBody)
	if err != nil {
		return nil, fail(ErrRequest, "the back-signature does not parse")
	}
	// The reader of the certificate writes the unhashed area of a back-signature itself, in the shortest form. One that
	// is written longer would verify and be merged into a certificate that the reader does not write.
	if !bytes.Equal(emitBody(back, prep.sub.fp, nil), prep.backBody) {
		return nil, fail(ErrRequest, "the unhashed area of the back-signature is not in the shortest form, which is the only one that the certificate holds")
	}
	tbs, err := sigTBS(prep.spec, s.body[5]) // the algorithm of the primary, which every reader of the snapshot checked
	if err != nil {
		return nil, err
	}
	if err := checkBindingRoom(s, prep, &back, tbs); err != nil {
		return nil, err
	}
	return &adoptedPlan{prep: prep, ends: ends, tbs: tbs}, nil
}

// sameKeyMaterial tells whether two version 4 key packet bodies hold the same key: the algorithm and the public
// numbers, which follow the version and the creation time. The creation time is left out, since the same key with
// another one has another fingerprint and is still the same key. So are the KDF parameters of an ECDH key, for the same
// reason: its key is the curve and the point.
func sameKeyMaterial(a, b []byte) bool {
	return len(a) > 5 && len(b) > 5 && bytes.Equal(keyMaterial(a), keyMaterial(b))
}

// keyMaterial is what sameKeyMaterial compares of a body of more than 5 bytes. A body of an ECDH key that is too short
// for its own lengths is compared whole.
func keyMaterial(body []byte) []byte {
	m := body[5:]
	if m[0] != algoECDH || len(m) < 2 {
		return m
	}
	at := 2 + int(m[1]) // past the algorithm, the length of the curve identifier and the identifier
	if len(m) < at+2 {
		return m
	}
	end := at + 2 + (int(binary.BigEndian.Uint16(m[at:]))+7)/8
	if len(m) < end {
		return m
	}
	return m[:end]
}

// hasKey tells whether the certificate of the snapshot holds the key of sub as a subkey.
func hasKey(s *fkSnapshot, sub *key) bool {
	for _, have := range s.subkeys {
		if sameKeyMaterial(have.body, sub.body) {
			return true
		}
	}
	return false
}

// checkBindingRoom holds the certificate with one new subkey to the limits of the reader that reads it back, so that
// what is signed can be merged. The charges are those of the reader: a binding costs three verifications and three
// passes over what it hashes, and its back-signature one verification and two passes (see [certHashCharge]). An
// encryption subkey has no back-signature, and back is nil for it.
func checkBindingRoom(s *fkSnapshot, p *preparedBinding, back *sigAreas, tbs []byte) error {
	if len(s.subkeys) >= MaxForeignSubkeys {
		return fail(ErrAdoptionLimit, "the certificate would have more than MaxForeignSubkeys (%d) subkeys", MaxForeignSubkeys)
	}
	return checkGrowth(s, bindingGrowth(s, p, back, tbs))
}

// bindingGrowth is what one new subkey with its binding adds to the certificate of the snapshot, as [checkBindingRoom] charges it.
func bindingGrowth(s *fkSnapshot, p *preparedBinding, back *sigAreas, tbs []byte) certGrowth {
	verifs, hashed := 3, 3*int64(len(tbs))
	if back != nil {
		backHashed := len(back.fields) + 6
		for _, d := range p.spec.data {
			backHashed += len(d)
		}
		verifs, hashed = verifs+1, hashed+2*int64(backHashed)
	}
	return certGrowth{
		packets: 2,
		size:    len(wrap(tagSubkey, p.sub.body)) + sigPacketBound(p.spec, s.body[5]),
		sigs:    1,
		verifs:  verifs,
		hashed:  hashed,
	}
}

// MergeBindings adds new subkeys with their bindings to the kept certificate of the adopted key, at its end and in the
// order given. The old certificate is the start of the result, byte for byte. The certificate is read against the digest
// that the caller holds for it, as [ReadForeignCertificate] reads it, and it need not be the one that the issuer was made
// from: a certificate that has grown since takes the binding too.
//
// It refuses with an [ErrMerge] a certificate whose primary is not the one that made the binding, one that already has
// the key as a subkey (revoked or not), two bindings of one key, and a result that passes a limit of the reader; and
// with an [ErrParams] a certificate whose primary is revoked, no binding and an empty one. Before it returns, it reads
// the result again with the reader of the package, which verifies every signature, and with go-crypto, and holds each
// new subkey to the flags, the time and the end of its binding.
func MergeBindings(cert []byte, digest HeldDigest, bindings ...*AdoptedBinding) ([]byte, error) {
	if len(bindings) == 0 {
		return nil, fail(ErrParams, "there is nothing to merge")
	}
	for i, b := range bindings {
		if b == nil || b.sub == nil {
			return nil, fail(ErrParams, "binding %d is empty", i)
		}
	}
	k, err := ReadForeignCertificate(cert, digest)
	if err != nil {
		return nil, err
	}
	if err := snapUsable(&k.snap); err != nil {
		return nil, err
	}
	adds := make([]Addition, 0, len(bindings))
	for i, b := range bindings {
		if !bytes.Equal(b.primary, k.snap.packet) {
			return nil, fail(ErrMerge, "binding %d was made by another primary key than the one of the certificate", i)
		}
		if hasKey(&k.snap, b.sub) {
			return nil, fail(ErrMerge, "the certificate already has the key of binding %d as a subkey", i)
		}
		for j, o := range bindings[:i] {
			if sameKeyMaterial(o.sub.body, b.sub.body) {
				return nil, fail(ErrMerge, "bindings %d and %d are for one key", j, i)
			}
		}
		adds = append(adds, b)
	}
	return mergeInto(k, adds, func(rk *ForeignKey) error {
		if !bytes.HasPrefix(rk.cert, k.cert) {
			return fail(ErrMerge, "the result does not start with the old certificate")
		}
		for i, b := range bindings {
			if !boundAs(rk, b) {
				return fail(ErrMerge, "the subkey of binding %d does not read back as it was bound", i)
			}
		}
		return nil
	})
}

// boundAs tells whether the key that was read holds the subkey of b with that one binding and what it says.
func boundAs(k *ForeignKey, b *AdoptedBinding) bool {
	for _, s := range k.Subkeys {
		if s.Fingerprint == b.Fingerprint() {
			return s.InCertificate && s.Bound && !s.Revoked && len(s.Signatures) == 1 &&
				s.Flags == b.flag && s.BoundAt.Equal(b.at) && s.Expires.Equal(b.ends)
		}
	}
	return false
}
