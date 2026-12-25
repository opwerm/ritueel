package openpgp

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/pki"
)

// This file makes the primary that a person gets on a card (record 0008, "A person's primary is certify-only,
// OpenPGP version 4, ECDSA P-384"): a certificate with one to [MaxPersonUserIDs] user IDs, each with one positive
// certification of the primary. As with an adoption, the plan is made first, with no signer, and says for each
// signature the SHA-256 of the bytes that it hashes. [NewPersonPrimary] signs exactly the entries of that plan. The
// key revocations of such a primary are made by [RevocationSignature], which needs the key, the creation time and
// the ceremony time only.

// MaxPersonUserIDs is the most user IDs that [PlanPersonPrimary] writes into a new primary.
const MaxPersonUserIDs = 8

// personMonths is the most months after the ceremony that the end of a person's new primary may be.
const personMonths = 36

// personPreferences are the preference and feature subpackets of a self-signature of a new primary, in the order
// of [carriedTypes]: a new key has no earlier signature to carry them from.
func personPreferences() []subpacket {
	return []subpacket{
		{typ: 11, data: []byte{9, 8, 7}},  // symmetric: AES-256, AES-192, AES-128
		{typ: 21, data: []byte{9, 10, 8}}, // hash: SHA-384, SHA-512, SHA-256
		{typ: 22, data: []byte{2, 3, 1}},  // compression: ZLIB, BZip2, ZIP
		{typ: 23, data: []byte{0x80}},     // key server: no-modify
		{typ: 30, data: []byte{0x01}},     // features: the modification detection code
	}
}

// PersonPrimaryParams are the parameters of a new primary of a person: one ceremony, at one moment.
type PersonPrimaryParams struct {
	// CreationTime is the OpenPGP creation time of the primary. It fixes the fingerprint. Whole seconds.
	CreationTime time.Time
	// CeremonyTime is the time that every signature carries. Whole seconds, not before CreationTime.
	CeremonyTime time.Time
	// ExpiresAt is the end of the key, after CeremonyTime and at most 36 months after it.
	ExpiresAt time.Time
	// UserIDs are the user IDs in the order in which they stand in the certificate. The first is the primary user
	// ID. There are one to [MaxPersonUserIDs] of them, and no two are the same.
	UserIDs []NewIdentity
	// Test says that the key is a test key. The name of every user ID of a test key ends " (TEST ONLY)", and no
	// user ID of any other key says "test only" in any spelling.
	Test bool
}

// PersonPrimaryPlan is the list of the signatures of a new primary, one for each user ID. Its fields are
// unexported, so that what is signed is what was planned.
type PersonPrimaryPlan struct {
	steps []plannedSig
	snap  fkSnapshot // the body and the fingerprint of the primary, and nothing else
	ident *key
}

// Signatures are the planned signatures, in the order of the user IDs. It is a copy.
func (p *PersonPrimaryPlan) Signatures() []PlannedSignature {
	if p == nil {
		return nil
	}
	out := make([]PlannedSignature, len(p.steps))
	for i, s := range p.steps {
		out[i] = s.clone()
	}
	return out
}

// Fingerprint is the fingerprint of the primary: 40 lower-case hexadecimal digits.
func (p *PersonPrimaryPlan) Fingerprint() string {
	if p == nil || p.ident == nil {
		return ""
	}
	return hex.EncodeToString(p.ident.fp)
}

// PlanPersonPrimary plans the self-signatures of a new primary of a person with the public key pub, which must be
// ECDSA on P-384. It needs no signer. It refuses with an [ErrParams] a key of another kind, a time that is not in
// whole seconds, a ceremony before the key, an end that is not after the ceremony or is more than 36 months after
// it, no user ID or more than [MaxPersonUserIDs], a user ID that breaks the rule for a new one or is given twice,
// and a user ID whose test mark does not fit the key. The text of an error names a user ID by its place in the
// list. It returns no plan with an error.
func PlanPersonPrimary(pub crypto.PublicKey, p PersonPrimaryParams) (*PersonPrimaryPlan, error) {
	k, err := newKey(pub, p.CreationTime)
	if err != nil {
		return nil, err
	}
	if err := checkTime("the ceremony time", p.CeremonyTime); err != nil {
		return nil, err
	}
	if p.CeremonyTime.Before(p.CreationTime) {
		return nil, fail(ErrParams, "the ceremony time is before the creation time of the key")
	}
	life, err := lifetime("the end of the key", k.created, p.ExpiresAt, p.CeremonyTime)
	if err != nil {
		return nil, err
	}
	limit, err := pki.AddMonths(p.CeremonyTime, personMonths)
	if err != nil {
		return nil, fail(ErrParams, "the ceremony time does not take %d months: %v", personMonths, err)
	}
	if p.ExpiresAt.After(limit) {
		return nil, fail(ErrParams, "the end of the key is more than %d months after the ceremony time", personMonths)
	}
	if err := checkPersonIdentities(p.UserIDs, p.Test); err != nil {
		return nil, err
	}
	plan := &PersonPrimaryPlan{snap: fkSnapshot{body: k.body, fp: k.fp}, ident: k}
	for i, n := range p.UserIDs {
		text := []byte(n.Text())
		c := sigContent{
			flags: flagCertify, flagsWritten: true, primary: i == 0, life: life, end: p.ExpiresAt.UTC(),
			prefs: personPreferences(),
		}
		ps := plannedSig{
			PlannedSignature: PlannedSignature{Kind: PlannedSelfSignature, Subject: string(text), Index: -1, NewUserID: true, Type: sigPositiveCertification},
			spec:             certifySpec(&plan.snap, sigPositiveCertification, p.CeremonyTime, c, userIDData(&plan.snap, text)),
			life:             life, text: text,
		}
		c.show(&ps.PlannedSignature)
		ps.Created = p.CeremonyTime.UTC()
		ps, err := finishPlan(&plan.snap, ps)
		if err != nil {
			return nil, err
		}
		plan.steps = append(plan.steps, ps)
	}
	return plan, nil
}

// checkPersonIdentities holds the user IDs of a new primary to their number, to the rule for a new user ID, to
// being different and to the test mark of the key.
func checkPersonIdentities(ids []NewIdentity, test bool) error {
	if len(ids) == 0 || len(ids) > MaxPersonUserIDs {
		return fail(ErrParams, "a primary of a person has 1 to %d user IDs, not %d", MaxPersonUserIDs, len(ids))
	}
	seen := make(map[string]bool, len(ids))
	for i, n := range ids {
		if err := n.check(); err != nil {
			return fail(ErrParams, "UserIDs[%d] is refused: %v", i, err)
		}
		text := n.Text()
		switch {
		case seen[strings.ToLower(text)]:
			return fail(ErrParams, "UserIDs[%d] is given twice, in this or another letter case", i)
		case test && !HasTestMark(text):
			return fail(ErrParams, "UserIDs[%d] is of a test key and its name does not end %q", i, strings.TrimSpace(testMark))
		case !test && strings.Contains(strings.ToLower(text), "test only"):
			return fail(ErrParams, "UserIDs[%d] says that the key is a test key, and it is none", i)
		}
		seen[strings.ToLower(text)] = true
	}
	return nil
}

// NewPersonPrimary signs a plan of [PlanPersonPrimary] with s, which must hold the key of the plan, and returns the
// public certificate: the primary key packet, then each user ID packet with its self-signature, and no subkey. The
// signer is asked once for each signature, in the order of the plan, and is given the SHA-384 digest of the bytes
// whose SHA-256 the plan says. Each signature is verified and read back before the next one, and the whole
// certificate is read by the strict reader and by go-crypto before it is returned. Nothing is returned with an error.
func NewPersonPrimary(rnd io.Reader, s crypto.Signer, plan *PersonPrimaryPlan) ([]byte, error) {
	return NewPersonPrimaryStep(rnd, s, plan, nil, nil)
}

// NewPersonPrimaryStep is [NewPersonPrimary] for a caller that keeps a count of the signatures: before is called
// with each entry of the plan before the signer is asked for it, and after with its signature packet, verified,
// before the next entry. An error of either stops the making and is returned as it is. Each may be nil.
func NewPersonPrimaryStep(rnd io.Reader, s crypto.Signer, plan *PersonPrimaryPlan, before func(PlannedSignature) error, after func(pkt []byte) error) ([]byte, error) {
	if plan == nil || plan.ident == nil || len(plan.steps) == 0 {
		return nil, fail(ErrParams, "there is no plan")
	}
	if isNil(s) {
		return nil, fail(ErrParams, "there is no key")
	}
	if !samePublic(plan.ident.ec, s) {
		return nil, fail(ErrParams, "the public key of the signer is not the key of the plan")
	}
	a := &AdoptedIssuer{ident: plan.ident, snap: plan.snap, pub: signKey{algo: algoECDSA, ec: plan.ident.ec}, s: s}
	out := bytes.Clone(plan.ident.packet)
	for _, ps := range plan.steps {
		if before != nil {
			if err := before(ps.clone()); err != nil {
				return nil, err
			}
		}
		add, err := a.signPlanned(rnd, ps)
		if err != nil {
			return nil, err
		}
		if after != nil {
			if err := after(add.Signature()); err != nil {
				return nil, err
			}
		}
		out = append(out, wrap(tagUserID, ps.text)...)
		out = append(out, add.Signature()...)
	}
	if err := checkPersonCertificate(out, plan); err != nil {
		return nil, err
	}
	return out, nil
}

// checkPersonCertificate reads the finished certificate as a later ceremony does: the strict reader writes it
// again byte for byte, with every user ID of the plan live and the first one primary.
func checkPersonCertificate(cert []byte, plan *PersonPrimaryPlan) error {
	k, err := readForeignCertificate(cert, HeldDigest{sum: sha256.Sum256(cert)})
	if err != nil {
		return fail(ErrSignature, "the certificate does not read back: %v", err)
	}
	if !bytes.Equal(k.snap.fp, plan.ident.fp) || len(k.snap.users) != len(plan.steps) {
		return fail(ErrSignature, "the certificate does not read back with the key and the user IDs of the plan")
	}
	i, ok := k.snap.primaryUserID()
	if !ok || string(k.snap.users[i].text) != plan.steps[0].Subject {
		return fail(ErrSignature, "the certificate does not read back with the primary user ID of the plan")
	}
	return checkMergeLibrary(plan.ident.fp, cert, userSet(plan.steps), nil, nil, plan.steps[0].End)
}

// userSet is the set of the subjects of the steps.
func userSet(steps []plannedSig) map[string]bool {
	out := make(map[string]bool, len(steps))
	for _, s := range steps {
		out[s.Subject] = true
	}
	return out
}
