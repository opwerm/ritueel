package openpgp

import (
	"bytes"
	"crypto/sha256"
	"io"
	"time"

	"ritueel.id/ritueel/internal/pki"
)

// This file binds an encryption subkey under the primary of an adopted key (record 0008, rules 7 and 10). The binding
// has the key flags 0x0C and no back-signature, since a key that cannot sign makes none. It is apart from the bindings
// of the hand-off contract ([BindSubkey] and [BindAdoptedSubkey]), which know a key that signs and one that
// authenticates, and [VerifyBinding] refuses it.

// BindAdoptedEncryptionSubkey binds sub under the primary of an adopted key, at the ceremony time at. The binding (type
// 0x18) has in its hashed area the creation time, the key flags 0x0C, the key expiration time marked critical and the
// issuer fingerprint, and in its unhashed area the issuer key ID and nothing else. The subkey ends 13 calendar months
// after the ceremony, as every subkey does. An encryption subkey that the certificate has already stays.
//
// It refuses with an [ErrParams] a nil issuer, a nil or zero subkey, a ceremony time that the signing for an adopted key
// refuses or that is before the creation of the subkey; with an [ErrRequest] a key that the certificate already has as a
// subkey; and with an [ErrAdoptionLimit] a subkey that the certificate has no room for. All of this is refused before
// the signer is asked. The signer is asked once, and nothing is returned with an error. The result is merged with
// [MergeBindings].
func BindAdoptedEncryptionSubkey(rnd io.Reader, a *AdoptedIssuer, sub *EncryptionSubkey, at time.Time) (*AdoptedBinding, error) {
	if a == nil || a.ident == nil {
		return nil, fail(ErrParams, "there is no issuer")
	}
	pl, err := planEncryption(a.ident, &a.snap, sub, at)
	if err != nil {
		return nil, err
	}
	prep, tbs, ends := pl.prep, pl.tbs, pl.ends
	body, err := a.sign(rnd, prep.spec)
	if err != nil {
		return nil, err
	}
	pkt, err := prep.finishEncryption(body)
	if err != nil {
		return nil, err
	}
	if got, err := tbsOfPacket(prep.spec.data, body); err != nil || !bytes.Equal(got, tbs) {
		return nil, fail(ErrSignature, "the binding does not hash the bytes that were built for it")
	}
	return &AdoptedBinding{
		signed:     signed{sig: pkt, planned: sha256.Sum256(tbs)},
		primary:    bytes.Clone(a.ident.packet),
		sub:        sub.k,
		flag:       flagEncrypt,
		capability: "encrypt",
		at:         at.UTC(),
		ends:       ends,
	}, nil
}

// PlanAdoptedEncryptionSubkey plans the binding of sub under the primary of k at the ceremony time at, with no signer, so that a plan is refused
// before anything is asked of anyone. It runs the code that [BindAdoptedEncryptionSubkey] runs before it asks its signer, so it refuses what that
// refuses. extension is the number of new self-signatures that extend the key in the same ceremony: they are counted beside the binding, with
// upper bounds for their sizes. A nil key, a key whose primary is revoked and a negative count are an [ErrParams].
func PlanAdoptedEncryptionSubkey(k *ForeignKey, sub *EncryptionSubkey, at time.Time, extension int) error {
	if k == nil || extension < 0 {
		return fail(ErrParams, "there is no key or no count of signatures")
	}
	ident, err := identOf(&k.snap)
	if err != nil {
		return err
	}
	pl, err := planEncryption(ident, &k.snap, sub, at)
	if err != nil || extension == 0 {
		return err
	}
	longest := 0
	for _, u := range k.snap.users {
		if !u.revoked {
			longest = max(longest, len(u.text))
		}
	}
	self := sigPacketBound(longestSelfSignature(ident), k.snap.body[5])
	g := bindingGrowth(&k.snap, pl.prep, nil, pl.tbs)
	g.packets += extension
	g.sigs += extension
	g.verifs += extension
	g.size += extension * self
	// what one of them covers is at most the key, the user ID and its own fields, and the reader hashes it twice
	g.hashed += int64(extension) * 2 * int64(len(hashPrefix(ident.body))+5+longest+self+6)
	return checkGrowth(&k.snap, g)
}

// planEncryption holds the binding of an encryption subkey under the primary ident of the snapshot s to every rule. Nothing is signed.
func planEncryption(ident *key, s *fkSnapshot, sub *EncryptionSubkey, at time.Time) (*adoptedPlan, error) {
	if sub == nil || sub.k == nil {
		return nil, fail(ErrParams, "there is no subkey")
	}
	if err := checkSigTime(s, at); err != nil {
		return nil, err
	}
	if sub.k.created.After(at) {
		return nil, fail(ErrParams, "the subkey was created after the ceremony time")
	}
	ends, err := pki.AddMonths(at, pki.IntermediateValidityMonths)
	if err != nil {
		return nil, fail(ErrParams, "the ceremony time does not take %d months: %v", pki.IntermediateValidityMonths, err)
	}
	life, err := lifetime("the expiry of the subkey", sub.k.created, ends, at)
	if err != nil {
		return nil, err
	}
	if hasKey(s, sub.k) {
		return nil, fail(ErrRequest, "the certificate already has this key as a subkey")
	}
	prep := &preparedBinding{
		primary: ident, sub: sub.k, subkey: bytes.Clone(sub.k.packet), at: at, flag: flagEncrypt, life: life,
		spec: encryptionBindingSpec(ident, sub.k, at, life),
	}
	tbs, err := sigTBS(prep.spec, s.body[5])
	if err != nil {
		return nil, err
	}
	if err := checkBindingRoom(s, prep, nil, tbs); err != nil {
		return nil, err
	}
	return &adoptedPlan{prep: prep, ends: ends, tbs: tbs}, nil
}

// encryptionBindingSpec is the binding of the encryption subkey sub under primary, made at the time at, for life seconds
// after the creation of the subkey.
func encryptionBindingSpec(primary, sub *key, at time.Time, life uint32) sigSpec {
	return sigSpec{
		sigType: sigSubkeyBinding,
		hashed: []subpacket{
			{typ: spCreationTime, data: u32(unixU32(at))},
			{typ: spKeyFlags, data: []byte{flagEncrypt}},
			{typ: spKeyExpiration, critical: true, data: u32(life)},
			primary.issuerFingerprint(),
		},
		unhashed: []subpacket{primary.issuerKeyID()},
		data:     [][]byte{hashPrefix(primary.body), hashPrefix(sub.body)},
	}
}

// finishEncryption is [preparedBinding.finish] for an encryption subkey: the binding verifies with the primary, has no
// embedded signature and says what the specification says.
func (p *preparedBinding) finishEncryption(body []byte) ([]byte, error) {
	pkt := wrap(tagSignature, body)
	sig, err := readBack(pkt, p.primary)
	if err != nil {
		return nil, err
	}
	if err := p.primary.pk.VerifyKeySignature(p.sub.pk, sig); err != nil {
		return nil, fail(ErrSignature, "the binding does not verify: %v", err)
	}
	if sig.SigType != sigSubkeyBinding || !sig.CreationTime.Equal(p.at) || sig.EmbeddedSignature != nil ||
		sig.KeyLifetimeSecs == nil || *sig.KeyLifetimeSecs != p.life ||
		!sig.FlagsValid || !sig.FlagEncryptCommunications || !sig.FlagEncryptStorage ||
		sig.FlagCertify || sig.FlagSign || sig.FlagAuthenticate || sig.FlagSplitKey || sig.FlagGroupKey {
		return nil, fail(ErrSignature, "the binding does not read back as it was built")
	}
	return pkt, nil
}
