package openpgp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"slices"
	"time"
)

// This file renews what ends in a certificate of a primary: the binding of a subkey that stands, and the self-signatures of the primary. The key, the
// subkey and the key flags stay as they are and the end is later. Nothing old is removed: the new signatures are added, and the newest one counts.
//
// A certification of another key is renewed with what makes a first one: [PlanCertification], [Certify] and [MergeCertifications] at a later time, and
// [CertificationFile] of the old certifications and the new ones.
//
// Measured with GnuPG 2.4.9 and sqv 1.5.0: a binding that embeds the old back-signature again, unchanged, is read as valid after the old end and
// before the new one. A back-signature with a signature expiration time is ignored by GnuPG, and sqv refuses the subkey from that time on, whatever the
// newer binding says; the one shape that [BindSubkey] accepts has no such time.

// RenewBindingParams names the subkey whose binding is renewed.
type RenewBindingParams struct {
	// CeremonyTime is the creation time of the binding, in whole seconds, after the newest signature that counts in the key.
	CeremonyTime time.Time
	// Subkey is the fingerprint of the subkey: 40 lower-case hexadecimal digits.
	Subkey string
	// Ends is the new end of the subkey, after its end now and not after the end of the primary.
	Ends time.Time
	// Extension is the extension of the primary that the same ceremony makes with the same issuer, or nil. With it, its end is the end of the primary.
	Extension *Extension
}

// RenewedBinding is a new binding of a subkey that the certificate has, as [RenewBinding] made it and as [MergeRenewal] takes it. The zero value holds
// nothing and is refused.
type RenewedBinding struct {
	signed
	fp   []byte // the 20 bytes of the fingerprint of the subkey
	flag byte
	at   time.Time
	ends time.Time
}

// Signature is the binding packet, whole.
func (b *RenewedBinding) Signature() []byte {
	if b == nil {
		return nil
	}
	return bytes.Clone(b.sig)
}

// Fingerprint is the fingerprint of the subkey: 40 lower-case hexadecimal digits. It is empty for a nil or zero value.
func (b *RenewedBinding) Fingerprint() string {
	if b == nil {
		return ""
	}
	return hex.EncodeToString(b.fp)
}

// Ends is the new end of the subkey, in UTC.
func (b *RenewedBinding) Ends() time.Time {
	if b == nil {
		return time.Time{}
	}
	return b.ends
}

func (b *RenewedBinding) place() placement {
	return placement{kind: placeSubkey, target: b.fp, packets: [][]byte{b.sig}, typ: sigSubkeyBinding}
}

// RenewBinding signs a new binding of the subkey p.Subkey of the key k with its issuer a: the same subkey and key flags, the end p.Ends. For a subkey
// that signs or authenticates, the back-signature that the newest binding embeds is embedded again, after it was verified once more, so the subkey is not
// asked for anything. k is the certificate that a was made from, without certifications of other keys.
//
// It refuses with an [ErrRequest] a subkey that the certificate does not hold bound, one that it holds revoked, and one whose stored back-signature is not
// in the shape of [BindParams].BackSig; with an [ErrParams] a nil issuer or key, an issuer of another certificate, an extension of another one, key flags
// other than sign, authenticate and encrypt, a time that is not after the newest signature that counts, an end that is not after the end that the subkey
// has, and an end after the end of the primary. All of this is refused before the signer is asked. The signer is asked once, and nothing is returned with
// an error.
func RenewBinding(rnd io.Reader, a *AdoptedIssuer, k *ForeignKey, p RenewBindingParams) (*RenewedBinding, error) {
	if a == nil || a.ident == nil {
		return nil, fail(ErrParams, "there is no issuer")
	}
	if k == nil || sha256.Sum256(k.cert) != a.cert {
		return nil, fail(ErrParams, "the key is not the certificate that the issuer was made from")
	}
	if p.Extension != nil && (p.Extension.plan == nil || p.Extension.base != a.cert) {
		return nil, fail(ErrParams, "the extension was made on another certificate")
	}
	primaryEnd := a.snap.expiry().earliest // zero is a key that never ends
	if p.Extension != nil {
		primaryEnd = p.Extension.plan.End
	}
	sub, prep, err := renewable(a.ident, &a.snap, k, p.CeremonyTime, p.Subkey, p.Ends, primaryEnd)
	if err != nil {
		return nil, err
	}
	tbs, err := sigTBS(prep.spec, a.pub.algo)
	if err != nil {
		return nil, err
	}
	body, err := a.sign(rnd, prep.spec)
	if err != nil {
		return nil, err
	}
	finish := prep.finish
	if sub.Flags == flagEncrypt {
		finish = prep.finishEncryption
	}
	pkt, err := finish(body)
	if err != nil {
		return nil, err
	}
	return &RenewedBinding{
		signed: signed{sig: pkt, planned: sha256.Sum256(tbs)},
		fp:     prep.sub.fp,
		flag:   sub.Flags,
		at:     p.CeremonyTime.UTC(),
		ends:   p.Ends.UTC(),
	}, nil
}

// renewable holds a renewal of the binding of the subkey with the fingerprint fp to its rules and makes the
// specification of the new binding. Nothing is signed.
func renewable(ident *key, s *fkSnapshot, k *ForeignKey, at time.Time, fp string, ends, primaryEnd time.Time) (ForeignSubkey, *preparedBinding, error) {
	var none ForeignSubkey
	i := slices.IndexFunc(k.Subkeys, func(x ForeignSubkey) bool { return x.Fingerprint == fp && x.InCertificate && x.Bound })
	if i < 0 {
		return none, nil, fail(ErrRequest, "the certificate has no such subkey with a binding")
	}
	sub := k.Subkeys[i]
	if everRevoked(sub) {
		return none, nil, fail(ErrRequest, "the subkey is revoked")
	}
	if sub.Flags != flagSign && sub.Flags != flagAuthenticate && sub.Flags != flagEncrypt {
		return none, nil, fail(ErrParams, "the key flags of the subkey are not sign, authenticate or encrypt")
	}
	if err := checkSigTime(s, at); err != nil {
		return none, nil, err
	}
	if sub.Expires.IsZero() || !ends.After(sub.Expires) {
		return none, nil, fail(ErrParams, "the new end is not after the end that the subkey has")
	}
	if !primaryEnd.IsZero() && ends.After(primaryEnd) {
		return none, nil, fail(ErrParams, "the new end is after the end of the primary")
	}
	prep, err := prepareRenewal(ident, k.cert, sub, at, ends)
	if err != nil {
		return none, nil, err
	}
	return sub, prep, nil
}

// PlanRenewal gives, with no signer, the SHA-256 of the bytes that each new binding of a renewal signs: the
// PlannedDigest of what [RenewBinding] makes at the time at with the end ends, one for each subkey in the order given.
// k is the certificate without the certifications of others, full the certificate as it is stored, and ext the plan of
// the extension of the primary in the same ceremony, or nil.
//
// It refuses what [RenewBinding] refuses and, with an [ErrAdoptionLimit], a renewal that the certificate has no room
// for: all of the extension and of the bindings together, before anything is signed.
func PlanRenewal(k *ForeignKey, full []byte, ext *AdoptionPlan, at, ends time.Time, subkeys []string) ([][sha256.Size]byte, error) {
	if k == nil {
		return nil, fail(ErrParams, "there is no key")
	}
	ident, err := identOf(&k.snap)
	if err != nil {
		return nil, err
	}
	s := &k.snap
	algo := s.body[5]
	primaryEnd := s.expiry().earliest
	var g certGrowth
	if ext != nil {
		primaryEnd = ext.End
		for _, st := range ext.steps {
			g.packets++
			g.sigs++
			g.verifs++
			g.hashed += 2 * int64(len(st.tbs))
			g.size += sigPacketBound(st.spec, algo)
		}
	}
	out := make([][sha256.Size]byte, 0, len(subkeys))
	for n, fp := range subkeys {
		if slices.Contains(subkeys[:n], fp) {
			return nil, fail(ErrParams, "a subkey is given twice")
		}
		sub, prep, err := renewable(ident, s, k, at, fp, ends, primaryEnd)
		if err != nil {
			return nil, err
		}
		if len(sub.Signatures) >= MaxForeignSignatures {
			return nil, fail(ErrAdoptionLimit, "a subkey would have more than MaxForeignSignatures (%d) signatures", MaxForeignSignatures)
		}
		tbs, err := sigTBS(prep.spec, algo)
		if err != nil {
			return nil, err
		}
		// a binding costs what it costs in [checkBindingRoom], its back-signature counted as long as itself
		g.packets++
		g.sigs++
		g.verifs += 4
		g.hashed += 3*int64(len(tbs)) + 2*int64(len(tbs)+len(prep.backBody))
		g.size += sigPacketBound(prep.spec, algo)
		out = append(out, sha256.Sum256(tbs))
	}
	if err := checkGrowth(s, g); err != nil {
		return nil, err
	}
	if len(full)+g.size > MaxForeignKeyBytes {
		return nil, fail(ErrAdoptionLimit, "the certificate would be longer than MaxForeignKeyBytes (%d bytes)", MaxForeignKeyBytes)
	}
	return out, nil
}

// everRevoked tells whether the subkey is revoked, or holds a revocation that a newer binding outranks: a renewal binds no such subkey again.
func everRevoked(sub ForeignSubkey) bool {
	return sub.Revoked || sub.UnreadableRevocations != 0 ||
		slices.ContainsFunc(sub.Signatures, func(s ForeignSignature) bool { return s.Type == sigSubkeyRevoke && s.Status.Counts() })
}

// prepareRenewal makes the specification of the new binding of sub from the certificate, with the code of a first binding.
func prepareRenewal(primary *key, cert []byte, sub ForeignSubkey, at, ends time.Time) (*preparedBinding, error) {
	pkts, err := certPackets(cert)
	if err != nil {
		return nil, fail(ErrParams, "the certificate does not split into packets")
	}
	n := slices.IndexFunc(pkts, func(p certPacket) bool {
		fp, err := foreignFingerprint(p.body)
		return p.tag == tagSubkey && err == nil && hex.EncodeToString(fp) == sub.Fingerprint
	})
	if n < 0 {
		return nil, fail(ErrRequest, "the certificate has no such subkey")
	}
	packet := wrap(tagSubkey, pkts[n].body)
	if sub.Flags != flagEncrypt {
		back := embeddedOf(newestSignature(pkts, n, sigSubkeyBinding))
		if back == nil {
			return nil, fail(ErrRequest, "the newest binding of the subkey embeds no back-signature")
		}
		flag := sub.Flags
		return prepareBinding(primary, at, flag, packet, wrap(tagSignature, back), ends)
	}
	fp, err := foreignFingerprint(pkts[n].body)
	if err != nil {
		return nil, err
	}
	pk, err := agreePublic(packet, pkts[n].body, fp, true)
	if err != nil {
		return nil, fail(ErrRequest, "the subkey does not read: %v", err)
	}
	k := &key{pk: pk, created: sub.Created, body: bytes.Clone(pkts[n].body), packet: packet, fp: fp, keyID: fp[12:]}
	life, err := lifetime("the expiry of the subkey", k.created, ends, at)
	if err != nil {
		return nil, err
	}
	return &preparedBinding{primary: primary, sub: k, subkey: packet, at: at, flag: flagEncrypt, life: life,
		spec: encryptionBindingSpec(primary, k, at, life)}, nil
}

// embeddedOf is the body of the embedded signature of a signature packet, of the hashed area or else of the unhashed one, or nil.
func embeddedOf(pkt []byte) []byte {
	_, body, _, err := splitPacket(pkt)
	if err != nil {
		return nil
	}
	a, err := splitSig(body)
	if err != nil {
		return nil
	}
	if e, ok := find(a.hashed, spEmbeddedSignature); ok {
		return e
	}
	e, _ := find(a.unhashed, spEmbeddedSignature)
	return e
}

// RenewalExtension gives the parameters that extend a primary of a person ([NewPersonPrimary]) to the end ends, for [PlanAdoption] and
// [ExtendAdopted]: every live user ID is signed again as it is, and the user ID that is primary stays so. k is the certificate without certifications of
// other keys. It refuses with an [ErrParams] no key, a key that has no end or no primary user ID, and an end that is not after the one that the key has.
// The other rules (the time, at most 36 months) are those of the plan.
func RenewalExtension(k *ForeignKey, at, ends time.Time) (AdoptionParams, error) {
	var none AdoptionParams
	if k == nil {
		return none, fail(ErrParams, "there is no key")
	}
	now := k.snap.expiry().earliest
	if now.IsZero() || !ends.After(now) {
		return none, fail(ErrParams, "the new end is not after the end that the key has")
	}
	i, ok := k.snap.primaryUserID()
	if !ok {
		return none, fail(ErrParams, "the key has no primary user ID")
	}
	return AdoptionParams{CeremonyTime: at, ExpiresAt: ends, PrimaryUserID: string(k.snap.users[i].text)}, nil
}

// ReleaseExtension is [RenewalExtension] for the primary of a release key ([NewPrimary]): the new self-signature is the one that [ExtendPrimary] makes,
// so the certificate stays one that [ReadKeyring] reads. A key of another form is refused by the plan.
func ReleaseExtension(k *ForeignKey, at, ends time.Time) (AdoptionParams, error) {
	if k == nil {
		return AdoptionParams{}, fail(ErrParams, "there is no key")
	}
	if now := k.snap.expiry().earliest; now.IsZero() || !ends.After(now) {
		return AdoptionParams{}, fail(ErrParams, "the new end is not after the end that the key has")
	}
	return AdoptionParams{CeremonyTime: at, ExpiresAt: ends, Release: true}, nil
}

// MergeRenewal adds an extension of the primary, renewed bindings, or both to a stored certificate, which may hold certifications of other keys. Every
// packet of cert stays, byte for byte and in its order. A new self-signature goes after the older ones of its user ID and before the certifications of
// others, which is where [MergeCertifications] of the new certificate would put them; a binding goes after the older ones of its subkey. cert is not
// changed.
//
// The extension must be of the certificate without the certifications of others. It refuses with an [ErrParams] nothing to add, an empty binding and a
// certificate whose primary is revoked, and with an [ErrMerge] a binding of a subkey that the certificate does not have or holds revoked, two bindings
// of one subkey, a binding by another primary, one that ends after the primary of the result, and a result that does not read back as it was signed.
func MergeRenewal(cert []byte, ext *Extension, bindings ...*RenewedBinding) ([]byte, error) {
	own, others, err := SplitCertifications(cert)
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
	var adds []Addition
	if ext != nil {
		if err := checkBase(ext, k.cert); err != nil {
			return nil, err
		}
		if _, err := mergeAdoption(k, ext); err != nil { // it holds the additions to their plan
			return nil, err
		}
		adds = ext.Additions()
	}
	seen := map[string]bool{}
	for i, b := range bindings {
		if b == nil || len(b.sig) == 0 {
			return nil, fail(ErrParams, "binding %d is empty", i)
		}
		fp := b.Fingerprint()
		switch {
		case seen[fp]:
			return nil, fail(ErrMerge, "the subkey of binding %d is given twice", i)
		case !slices.ContainsFunc(k.Subkeys, func(s ForeignSubkey) bool { return s.Fingerprint == fp && s.InCertificate && !everRevoked(s) }):
			return nil, fail(ErrMerge, "the certificate has no such subkey, or holds it revoked, for binding %d", i)
		}
		seen[fp] = true
		adds = append(adds, b)
	}
	renewed, err := mergeInto(k, adds, func(rk *ForeignKey) error {
		for i, b := range bindings {
			if !slices.ContainsFunc(rk.Subkeys, func(s ForeignSubkey) bool {
				return s.Fingerprint == b.Fingerprint() && s.Bound && !s.Revoked && s.Flags == b.flag && s.BoundAt.Equal(b.at) && s.Expires.Equal(b.ends)
			}) {
				return fail(ErrMerge, "the subkey of binding %d does not read back as it was bound", i)
			}
			if end := rk.snap.expiry().earliest; !end.IsZero() && b.ends.After(end) {
				return fail(ErrMerge, "binding %d ends after the primary: the extension of the same ceremony is not given", i)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	res, err := withOthers(cert, renewed, others)
	if err != nil {
		return nil, err
	}
	return res, CertExtends(cert, res)
}

// withOthers puts the certifications of others of the certificate cert into renewed, each after the signatures of its user ID, in their order.
func withOthers(cert, renewed []byte, others [][]byte) ([]byte, error) {
	if len(others) == 0 {
		return renewed, nil
	}
	old, err := certPackets(cert)
	if err != nil {
		return nil, fail(ErrMerge, "the certificate does not split into packets")
	}
	isOther := map[string]bool{}
	for _, o := range others {
		isOther[string(o)] = true
	}
	byUser := map[string][]byte{}
	user := ""
	for _, p := range old {
		switch {
		case p.tag == tagUserID:
			user = string(p.body)
		case isOther[string(p.raw)]:
			byUser[user] = append(byUser[user], p.raw...)
		}
	}
	pkts, err := certPackets(renewed)
	if err != nil {
		return nil, fail(ErrMerge, "the result does not split into packets")
	}
	var out []byte
	var pending []byte
	for _, p := range pkts {
		if p.tag != tagSignature {
			out = append(out, pending...)
			pending = nil
			if p.tag == tagUserID {
				pending = byUser[string(p.body)]
			}
		}
		out = append(out, p.raw...)
	}
	out = append(out, pending...)
	if len(out) > MaxForeignKeyBytes {
		return nil, fail(ErrMerge, "the result is longer than MaxForeignKeyBytes (%d bytes)", MaxForeignKeyBytes)
	}
	return out, nil
}

// ExtendCertificate adds a new self-signature of [ExtendPrimary] to a certificate of [NewPrimary], at its end: the form of the keyring file. It refuses
// with an [ErrCertificateForm] bytes that are not such a certificate, and with an [ErrParams] a certificate of another key, creation time or user ID than
// p names, one with a certification that does not verify or with [MaxCertifications] of them, a ceremony time that is not after the newest one, and an end
// that is not after the end that the newest one gives. All of this is refused before the signer is asked. Nothing is returned with an error.
func ExtendCertificate(rnd io.Reader, p PrimaryParams, cert []byte) ([]byte, error) {
	c, err := SplitCertificate(cert)
	if err != nil {
		return nil, err
	}
	g, err := newPrimarySigner(rnd, p)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(c.Key, g.packet) || !bytes.Equal(c.UserID, wrap(tagUserID, []byte(p.UserID))) {
		return nil, fail(ErrParams, "the certificate is not of this key, creation time and user ID")
	}
	if len(c.Signatures) >= MaxCertifications {
		return nil, fail(ErrParams, "the certificate has %d certifications already", MaxCertifications)
	}
	last := certification{created: g.created}
	for _, sig := range c.Signatures {
		if last, err = checkCertification(sig, g.key, p.UserID, last.created); err != nil {
			return nil, fail(ErrParams, "a certification of the certificate is refused: %v", err)
		}
	}
	if !p.CeremonyTime.After(last.created) {
		return nil, fail(ErrParams, "the ceremony time is not after the newest certification")
	}
	if !p.ExpiresAt.After(g.created.Add(time.Duration(last.life) * time.Second)) {
		return nil, fail(ErrParams, "the new end is not after the end that the key has")
	}
	sig, err := ExtendPrimary(rnd, p)
	if err != nil {
		return nil, err
	}
	return append(bytes.Clone(cert), sig...), nil
}
