package openpgp

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/hex"
	"io"
	"math/big"
	"slices"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// This file signs the plan of an adoption (adopt_plan.go) and the revocations that belong to it, through the
// [AdoptedIssuer]. What a builder returns is a set of additions that the merge of an adoption puts into the certificate.
// A signature is returned only after the checks of the end of this file, and never with an error.

// Addition is a signature of the primary of an adopted key, with the packets that go with it, as a builder
// returns it and as the merge takes it. The set of types that are additions is closed: the methods that
// say where an addition goes are unexported, and a certification of ANOTHER key is none of them.
type Addition interface {
	// Signature is the signature packet, whole.
	Signature() []byte
	// PlannedDigest is the SHA-256 that the plan gave for this signature: of the bytes that it hashed. An
	// [AdoptedBinding] has no plan of its bytes, since its subkey is born in the ceremony, and gives the
	// SHA-256 of the bytes that it hashed.
	PlannedDigest() [sha256.Size]byte

	place() placement
}

type placeKind uint8

const (
	placeKeyRevocation placeKind = iota + 1 // right after the primary key packet
	placeDirectKey                          // after the other signatures of the key
	placeUserID                             // after the last signature of a user ID that the certificate has
	placeNewUserID                          // after the last user ID and before the first subkey
	placeSubkey                             // after the last signature of a subkey that the certificate has
	placeNewSubkey                          // at the end of the certificate
)

// placement says where an addition goes and what it must be.
type placement struct {
	kind    placeKind
	target  []byte   // the user ID text, or the 20 bytes of the fingerprint of the subkey
	packets [][]byte // the packets to write, in order
	typ     byte     // the type that the signature must have
	life    uint32   // the key expiration time that the signature sets, 0 if none
}

// signed is what every addition holds: the signature packet and the digest that was planned for it.
type signed struct {
	sig     []byte
	planned [sha256.Size]byte
	life    uint32
}

func (s signed) Signature() []byte                { return bytes.Clone(s.sig) }
func (s signed) PlannedDigest() [sha256.Size]byte { return s.planned }

// SelfCertification is a new self-signature (type 0x13) of a user ID that the key has.
type SelfCertification struct {
	signed
	text []byte
}

// UserID is the exact text of the user ID that it signs.
func (a *SelfCertification) UserID() string { return string(a.text) }
func (a *SelfCertification) place() placement {
	return placement{kind: placeUserID, target: a.text, packets: [][]byte{a.sig}, typ: sigPositiveCertification, life: a.life}
}

// NewUserID is a user ID that the key does not have, with its self-signature (type 0x13).
type NewUserID struct {
	signed
	text []byte
}

// UserID is the exact text of the new user ID.
func (a *NewUserID) UserID() string { return string(a.text) }

// Packet is the user ID packet, whole.
func (a *NewUserID) Packet() []byte { return wrap(tagUserID, a.text) }
func (a *NewUserID) place() placement {
	return placement{kind: placeNewUserID, target: a.text, packets: [][]byte{wrap(tagUserID, a.text), a.sig}, typ: sigPositiveCertification, life: a.life}
}

// DirectKeyCertification is the direct-key signature (type 0x1F) of the primary.
type DirectKeyCertification struct{ signed }

func (a *DirectKeyCertification) place() placement {
	return placement{kind: placeDirectKey, packets: [][]byte{a.sig}, typ: sigDirectKey, life: a.life}
}

// UserIDRevocation is the revocation (type 0x30) of a user ID that the key has, "no longer valid".
type UserIDRevocation struct {
	signed
	text []byte
}

// UserID is the exact text of the user ID that it revokes.
func (a *UserIDRevocation) UserID() string { return string(a.text) }
func (a *UserIDRevocation) place() placement {
	return placement{kind: placeUserID, target: a.text, packets: [][]byte{a.sig}, typ: sigCertRevocation}
}

// KeyRevocation is a revocation (type 0x20) of the primary key. A certificate holds it right after its
// primary key packet.
type KeyRevocation struct {
	signed
	reason Reason
}

// Reason is the reason of the revocation.
func (a *KeyRevocation) Reason() Reason { return a.reason }
func (a *KeyRevocation) place() placement {
	return placement{kind: placeKeyRevocation, packets: [][]byte{a.sig}, typ: sigKeyRevocation}
}

// SubkeyRevocation is the revocation (type 0x28) of a subkey that the certificate has.
type SubkeyRevocation struct {
	signed
	fp     []byte
	reason Reason
}

// Fingerprint is the fingerprint of the subkey: 40 lower-case hexadecimal digits.
func (a *SubkeyRevocation) Fingerprint() string { return hex.EncodeToString(a.fp) }

// Reason is the reason of the revocation.
func (a *SubkeyRevocation) Reason() Reason { return a.reason }
func (a *SubkeyRevocation) place() placement {
	return placement{kind: placeSubkey, target: a.fp, packets: [][]byte{a.sig}, typ: sigSubkeyRevoke}
}

// Extension is what [ExtendAdopted] made: the additions in the order of the plan, and the plan itself, which
// also lists the key revocations that are made apart by [RevokeAdoptedKey]. Its fields are unexported, so that
// the merge of an adoption ([MergeAdoption]) takes the whole of it and compares the additions with the plan that
// they were made from, one to one.
type Extension struct {
	additions      []Addition
	plan           *AdoptionPlan
	userAttributes int
	// base is the SHA-256 of the certificate of the key that the issuer was made from, which the plan was
	// made on. The merge takes no other certificate.
	base [sha256.Size]byte
}

// Additions are the signatures that were made, in the order of the plan (the key revocations of the plan are
// not among them), each with the digest that was planned for it. The slice is a copy.
func (e *Extension) Additions() []Addition { return slices.Clone(e.additions) }

// Plan is the whole plan, so that a caller compares every planned digest with the plan that it kept. It is a
// deep copy: nothing that a caller changes in it reaches the extension or the next copy.
func (e *Extension) Plan() *AdoptionPlan {
	c := *e.plan
	c.Signatures = make([]PlannedSignature, len(e.plan.Signatures))
	for i, s := range e.plan.Signatures {
		c.Signatures[i] = s.clone()
	}
	return &c
}

// UserAttributes is the number of user attributes that were not signed again.
func (e *Extension) UserAttributes() int { return e.userAttributes }

// ExtendAdopted signs the adoption of the key of a at p.CeremonyTime: the new self-signature of each kept live
// user ID (the primary flag only on the primary user ID), each new user ID with its self-signature, the
// direct-key signature and the revocation of each retired user ID. It plans with the same code as
// [PlanAdoption], on the snapshot of its issuer, and signs exactly the entries of that plan, in its order,
// that are not key revocations (those are the work of [RevokeAdoptedKey]). No signature is returned with an
// error; the signer is asked once for each signature.
//
// Each hashed area holds, in this order: the creation time (2), the key flags (27: one octet, as the source
// has it, written exactly when the source has the subpacket, also when the octet is 0), the primary flag (25, on
// the primary only), the key expiration time (9, critical, counted from the creation of the primary), the
// carried preferences of the source (11, 21, 22, 23, 30, 39, each at most 32 octets and without a critical bit)
// and the issuer fingerprint (33); the unhashed area holds the issuer key ID (16). The source of the self-
// signature of a user ID that the key has is the newest self-signature of that user ID; the source of a new
// user ID is that of the user ID that TemplateUserID names; the direct-key signature, which is made only when
// the key has one, takes its flags and preferences from its own newest direct-key signature. A user attribute
// is not signed again.
//
// The planning refuses with an [ErrParams]: a key whose primary is revoked; a ceremony time that is not in
// whole seconds, is before the key, or is not after the newest signature that counts; an end of the key that is
// not after the ceremony or is more than 36 months after it; a live user ID that is neither kept nor named in
// Retiring because its text cannot be signed again; a kept user ID that is held by SHA-1 and not named in
// ResignWeak; a new user ID that breaks the rule for one or that the key has; a primary user ID that is not a
// kept live one or a new one; a missing or unfit template; ResignWeakDirect wrongly set or missing; a retirement
// that names no live user ID; a result with no live user ID; a reason outside the four.
func ExtendAdopted(rnd io.Reader, a *AdoptedIssuer, p AdoptionParams) (*Extension, error) {
	return ExtendAdoptedEach(rnd, a, p, nil)
}

// ExtendAdoptedEach is [ExtendAdopted] for a ceremony that counts each signature before the next one is made (record 0005,
// rule 10): each is called with the entry of the plan and the addition, right after the signature was made and checked, and
// an error of it ends the work with that error and no extension. A nil each counts nothing.
func ExtendAdoptedEach(rnd io.Reader, a *AdoptedIssuer, p AdoptionParams, each func(PlannedSignature, Addition) error) (*Extension, error) {
	if a == nil || a.ident == nil {
		return nil, fail(ErrParams, "there is no issuer")
	}
	plan, err := planAdoption(&a.snap, p)
	if err != nil {
		return nil, err
	}
	ext := &Extension{plan: plan, userAttributes: plan.UserAttributes, base: a.cert}
	for _, ps := range plan.steps {
		if ps.Kind == PlannedKeyRevocation {
			continue
		}
		add, err := a.signPlanned(rnd, ps)
		if err != nil {
			return nil, err
		}
		if each != nil {
			if err := each(ps.clone(), add); err != nil {
				return nil, err
			}
		}
		ext.additions = append(ext.additions, add)
	}
	return ext, nil
}

// samePlanned tells whether two planned signatures are the same signature: the same kind, subject, type,
// creation time and reason, and the same digest of what they hash, which covers the content.
func samePlanned(a, b PlannedSignature) bool {
	return a.Kind == b.Kind && a.Subject == b.Subject && a.Type == b.Type && a.Created.Equal(b.Created) &&
		a.Reason == b.Reason && a.HasReason == b.HasReason && a.TBSSHA256 == b.TBSSHA256
}

// RevokeAdoptedKey signs the key revocation (type 0x20) that the plan holds as want, which is the value that
// [PlanKeyRevocation] returned or an entry of the list of a plan of an adoption. The entry is recomputed from the
// issuer and refused with an [ErrParams] when it differs, so that what is signed is what the person confirmed.
// The revocations of an adoption are made with the issuer of the key as it stood BEFORE the merge, at the
// one ceremony time of the adoption (the time of the entry); a key revoked already is refused. The signature is
// returned with the digest that was planned for it. The reason is not critical. A key revocation is stored
// apart and not merged at an adoption: the merge refuses it.
//
// The check is only as strong as the entry that the caller passes: a ceremony must pass the entry of the plan
// that the person confirmed, and never one planned anew from the same key, which would confirm itself.
func RevokeAdoptedKey(rnd io.Reader, a *AdoptedIssuer, want PlannedSignature) (*KeyRevocation, error) {
	if a == nil || a.ident == nil {
		return nil, fail(ErrParams, "there is no issuer")
	}
	if want.Kind != PlannedKeyRevocation {
		return nil, fail(ErrParams, "the planned signature is not a key revocation")
	}
	ps, err := planKeyRevocation(&a.snap, want.Created, want.Reason)
	if err != nil {
		return nil, err
	}
	if !samePlanned(ps.PlannedSignature, want) {
		return nil, fail(ErrParams, "the planned key revocation is not the one that this key and this reason give")
	}
	add, err := a.signPlanned(rnd, ps)
	if err != nil {
		return nil, err
	}
	return add.(*KeyRevocation), nil
}

// RevokeAdoptedSubkey signs the revocation of a subkey (type 0x28) that the plan holds as want, which is the
// value that [PlanSubkeyRevocation] returned (its Subject is the fingerprint of the subkey): it is recomputed
// from the issuer and refused with an [ErrParams] when it differs. The subkey is chosen from the snapshot, which
// holds the subkeys that the certificate has: a subkey that it does not have, or that it holds revoked, is
// refused. Like the revocations of an adoption, it is made with the issuer of the key as it stood before any merge.
func RevokeAdoptedSubkey(rnd io.Reader, a *AdoptedIssuer, want PlannedSignature) (*SubkeyRevocation, error) {
	if a == nil || a.ident == nil {
		return nil, fail(ErrParams, "there is no issuer")
	}
	if want.Kind != PlannedSubkeyRevocation {
		return nil, fail(ErrParams, "the planned signature is not a subkey revocation")
	}
	ps, err := planSubkeyRevocation(&a.snap, want.Created, want.Subject, want.Reason)
	if err != nil {
		return nil, err
	}
	if !samePlanned(ps.PlannedSignature, want) {
		return nil, fail(ErrParams, "the planned subkey revocation is not the one that this key and this reason give")
	}
	add, err := a.signPlanned(rnd, ps)
	if err != nil {
		return nil, err
	}
	return add.(*SubkeyRevocation), nil
}

// signPlanned signs one planned signature and checks it before it is an addition.
func (a *AdoptedIssuer) signPlanned(rnd io.Reader, ps plannedSig) (Addition, error) {
	body, err := a.sign(rnd, ps.spec)
	if err != nil {
		return nil, err
	}
	pkt := wrap(tagSignature, body)
	if err := a.checkPlanned(pkt, body, ps); err != nil {
		return nil, err
	}
	return additionOf(ps, pkt)
}

// additionOf is the addition that the signature packet pkt is for the planned entry ps: its kind and subject say which type it is. It does not look at
// the signature: the check before it is an addition is [AdoptedIssuer.checkPlanned], and the merge holds it to the plan again.
func additionOf(ps plannedSig, pkt []byte) (Addition, error) {
	s := signed{sig: bytes.Clone(pkt), planned: ps.TBSSHA256, life: ps.life}
	switch {
	case ps.Kind == PlannedSelfSignature && ps.NewUserID:
		return &NewUserID{signed: s, text: []byte(ps.Subject)}, nil
	case ps.Kind == PlannedSelfSignature:
		return &SelfCertification{signed: s, text: []byte(ps.Subject)}, nil
	case ps.Kind == PlannedDirectKey:
		return &DirectKeyCertification{signed: s}, nil
	case ps.Kind == PlannedUserIDRevocation:
		return &UserIDRevocation{signed: s, text: []byte(ps.Subject)}, nil
	case ps.Kind == PlannedKeyRevocation:
		return &KeyRevocation{signed: s, reason: ps.Reason}, nil
	}
	fp, err := hex.DecodeString(ps.Subject)
	if err != nil {
		return nil, fail(ErrSignature, "the subject of a subkey revocation is not a fingerprint")
	}
	return &SubkeyRevocation{signed: s, fp: fp, reason: ps.Reason}, nil
}

// checkPlanned is the check before a builder returns, in five steps: the shape of the packet as it was
// built (both areas byte for byte, the fixed fields, the hash tag); the signature values verified with the
// public key of the primary over the SHA-384 of the bytes that were planned, so that the digest that the plan
// gave is the digest that was signed; the go-crypto verification for the type of the signature, which checks
// the signature and not its type; the type compared by hand; and the fields that go-crypto parsed compared with
// what was asked.
func (a *AdoptedIssuer) checkPlanned(pkt, body []byte, ps plannedSig) error {
	bad := func(what string) error {
		return fail(ErrSignature, "the signature does not read back as it was planned: %s", what)
	}
	sig, err := readBack(pkt, a.ident)
	if err != nil {
		return err
	}
	areas, err := splitSig(body)
	if err != nil {
		return bad("its fields")
	}
	hl := len(areas.fields) - 6
	ul := int(body[6+hl])<<8 | int(body[7+hl])
	digest := sha512.Sum384(ps.tbs)
	if areas.sigType != ps.spec.sigType || areas.algo != a.pub.algo || areas.hash != hashSHA384 ||
		!bytes.Equal(areas.fields[6:], encodeArea(ps.spec.hashed)) || !bytes.Equal(body[8+hl:8+hl+ul], encodeArea(ps.spec.unhashed)) ||
		len(areas.rest) < 2 || !bytes.Equal(areas.rest[:2], digest[:2]) {
		return bad("its areas, its type or its hash tag")
	}
	// the bytes recomputed from the specification, and from the packet itself, are the planned bytes and their
	// SHA-256 is the planned digest
	fromSpec, err := sigTBS(ps.spec, a.pub.algo)
	if err != nil {
		return err
	}
	fromPacket, err := tbsOfPacket(ps.spec.data, body)
	if err != nil {
		return err
	}
	if !bytes.Equal(fromSpec, ps.tbs) || !bytes.Equal(fromPacket, ps.tbs) || sha256.Sum256(ps.tbs) != ps.TBSSHA256 {
		return bad("the bytes that it hashes are not the planned bytes")
	}
	if err := verifyPlanned(a.pub, digest[:], areas.rest[2:]); err != nil {
		return err
	}
	pk := a.ident.pk
	var verr error
	switch ps.Kind {
	case PlannedSelfSignature, PlannedUserIDRevocation:
		verr = pk.VerifyUserIdSignature(ps.Subject, pk, sig)
	case PlannedDirectKey:
		verr = pk.VerifyDirectKeySignature(sig)
	case PlannedKeyRevocation:
		verr = pk.VerifyRevocationSignature(sig)
	case PlannedSubkeyRevocation:
		var sub *packet.PublicKey
		if sub, verr = goCryptoSubkey(ps.sub); verr == nil {
			verr = pk.VerifySubkeyRevocationSignature(sig, sub)
		}
	}
	if verr != nil {
		return fail(ErrSignature, "the signature does not verify with the library: %v", verr)
	}
	if byte(sig.SigType) != ps.Type || sig.Hash != crypto.SHA384 || !sig.CreationTime.Equal(ps.Created) ||
		sig.SigLifetimeSecs != nil || !bytes.Equal(sig.IssuerFingerprint, a.ident.fp) {
		return bad("its type, hash, time or issuer")
	}
	if (ps.life == 0) != (sig.KeyLifetimeSecs == nil) || (sig.KeyLifetimeSecs != nil && *sig.KeyLifetimeSecs != ps.life) {
		return bad("its key expiration time")
	}
	if ps.FlagsWritten != sig.FlagsValid || (sig.FlagsValid && libraryFlags(sig) != ps.KeyFlags&0xBF) {
		return bad("its key flags")
	}
	if ps.Primary != (sig.IsPrimaryId != nil && *sig.IsPrimaryId) {
		return bad("its primary flag")
	}
	if ps.HasReason != (sig.RevocationReason != nil) ||
		(ps.HasReason && (byte(*sig.RevocationReason) != ps.Reason.Code || sig.RevocationReasonText != ps.Reason.Text)) {
		return bad("its reason")
	}
	return nil
}

// libraryFlags is the first octet of the key flags as the library parsed them.
func libraryFlags(sig *packet.Signature) byte {
	var f byte
	for bit, on := range map[byte]bool{
		packet.KeyFlagCertify: sig.FlagCertify, packet.KeyFlagSign: sig.FlagSign,
		packet.KeyFlagEncryptCommunications: sig.FlagEncryptCommunications, packet.KeyFlagEncryptStorage: sig.FlagEncryptStorage,
		packet.KeyFlagSplitKey: sig.FlagSplitKey, packet.KeyFlagAuthenticate: sig.FlagAuthenticate, packet.KeyFlagGroupKey: sig.FlagGroupKey,
	} {
		if on {
			f |= bit
		}
	}
	return f
}

// goCryptoSubkey reads the public subkey packet of a subkey from its body.
func goCryptoSubkey(body []byte) (*packet.PublicKey, error) {
	p, err := packet.Read(bytes.NewReader(wrap(tagSubkey, body)))
	if err != nil {
		return nil, err
	}
	pk, ok := p.(*packet.PublicKey)
	if !ok {
		return nil, errFrame
	}
	return pk, nil
}

// verifyPlanned verifies the values of a finished signature (what follows its hash tag) with the public key
// over the digest, with the standard library: the inverse of [signKey.values]. It is the proof that the digest
// that was planned is the one that was signed.
func verifyPlanned(k signKey, digest, vals []byte) error {
	notOver := func() error { return fail(ErrSignature, "the signature is not over the digest that was planned") }
	first, rest, err := readMPI(vals)
	if err != nil {
		return notOver()
	}
	switch k.algo {
	case algoRSA:
		if k.rsa == nil || len(rest) != 0 || len(first) > k.rsa.Size() {
			return notOver()
		}
		raw := make([]byte, k.rsa.Size())
		copy(raw[len(raw)-len(first):], first)
		if rsa.VerifyPKCS1v15(k.rsa, crypto.SHA384, digest, raw) != nil {
			return notOver()
		}
	case algoEdDSA:
		second, tail, err := readMPI(rest)
		if err != nil || len(tail) != 0 || len(first) > 32 || len(second) > 32 {
			return notOver()
		}
		raw := make([]byte, ed25519.SignatureSize)
		copy(raw[32-len(first):32], first)
		copy(raw[ed25519.SignatureSize-len(second):], second)
		if len(k.ed) != ed25519.PublicKeySize || !ed25519.Verify(k.ed, digest, raw) {
			return notOver()
		}
	case algoECDSA:
		second, tail, err := readMPI(rest)
		if err != nil || len(tail) != 0 || k.ec == nil {
			return notOver()
		}
		der, err := asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(first), new(big.Int).SetBytes(second)})
		if err != nil || !ecdsa.VerifyASN1(k.ec, digest, der) {
			return notOver()
		}
	default:
		return notOver()
	}
	return nil
}
