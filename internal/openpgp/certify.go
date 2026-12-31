package openpgp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/pki"
)

// This file certifies the user IDs of one primary by another one: the OpenPGP vouch of record 0007 and
// docs/reference/transitions.md, "The OpenPGP certification". It is a type 0x10 signature with SHA-384 for each user
// ID. Its hashed area holds the creation time, the expiration time of the signature (13 calendar months, critical) and
// the issuer fingerprint, and its unhashed area holds the issuer key ID. It has no other subpacket, so it is
// exportable, carries no trust and no notation. The signer is an [AdoptedIssuer], made from the certificate of the
// issuer: RSA-4096, Ed25519 or ECDSA on P-384, so it is an adopted key or a primary of [NewPersonPrimary]. The plan is
// made first, with no signer. certify_read.go verifies what is made here.

// ErrCertification marks a certification, or a file of certifications, that the reader refuses, and a
// certification that cannot be put into a certificate.
var ErrCertification = errors.New("openpgp: refused certification")

const (
	// sigGenericCertification is the type of the certification of another key (RFC 9580, section 5.2.1).
	sigGenericCertification = 0x10
	// certificationMonths is the life of a certification.
	certificationMonths = 13
)

// CertificationParams are the parameters of the certifications of one ceremony.
type CertificationParams struct {
	// CeremonyTime is the creation time of every certification, in whole seconds, not before either key was made
	// and before the end of either key.
	CeremonyTime time.Time
	// UserIDs are the exact texts of the user IDs of the target that are certified, in the order of the
	// signatures. Each is a live user ID of the target. No user ID is certified that is not named.
	UserIDs []string
}

// PlannedCertification is one certification of a plan.
type PlannedCertification struct {
	// Issuer and Target are the fingerprints of the two primaries: 40 lower-case hexadecimal digits.
	Issuer, Target string
	// UserID is the exact text of the user ID of the target.
	UserID string
	// Created and Expires are the creation time and the end of the signature, in UTC.
	Created, Expires time.Time
	// TBSSHA256 is the SHA-256 of the exact bytes that the signature hashes. The signing step hashes the same bytes
	// with SHA-384.
	TBSSHA256 [sha256.Size]byte
}

// certParty is one of the two primaries of a certification, as the builder and the reader use it.
type certParty struct {
	snap  fkSnapshot
	ident *key
	pub   signKey
	cert  []byte // the certificate that the reader wrote
	// stored is true when a certification that stands already is read: see [ReadStoredCertificationFile].
	stored bool
}

// partyOf makes a party of a key that a reader made. A key whose primary is revoked is an [ErrParams], unless a
// stored certification is read.
func partyOf(k *ForeignKey, stored bool) (certParty, error) {
	if k == nil {
		return certParty{}, fail(ErrParams, "there is no key")
	}
	snap := k.snap
	if stored {
		snap.revoked = false
	}
	ident, err := identOf(&snap)
	if err != nil {
		return certParty{}, err
	}
	pub, err := parseForeignPublic("the primary key", k.snap.body, true, true)
	if err != nil {
		return certParty{}, fail(ErrParams, "the primary key does not read: %v", err)
	}
	sk, _, err := signKeyOf(pub)
	if err != nil {
		return certParty{}, err
	}
	return certParty{snap: k.snap, ident: ident, pub: sk, cert: bytes.Clone(k.cert), stored: stored}, nil
}

// isTestKey tells whether the key is a test key, by the test mark of its user IDs, revoked ones too: the name of
// every user ID of a test key ends " (TEST ONLY)", and no user ID of any other key says "test only". A key with
// user IDs of both kinds is neither, and is an [ErrParams].
func isTestKey(s *fkSnapshot) (bool, error) {
	marked, plain := 0, 0
	for _, u := range s.users {
		switch text := string(u.text); {
		case HasTestMark(text):
			marked++
		case !strings.Contains(strings.ToLower(text), "test only"):
			plain++
		}
	}
	switch len(s.users) {
	case marked:
		return true, nil
	case plain:
		return false, nil
	}
	return false, fail(ErrParams, "the user IDs of a key do not agree on whether it is a test key")
}

// certParties makes the two parties. It refuses a key that certifies itself, and a test key with a real one in
// either direction.
func certParties(issuer, target *ForeignKey) (iss, tgt certParty, err error) {
	return certPartiesOf(issuer, target, false)
}

// certPartiesOf is [certParties] with the choice to read a certification that stands already.
func certPartiesOf(issuer, target *ForeignKey, stored bool) (iss, tgt certParty, err error) {
	if iss, err = partyOf(issuer, stored); err != nil {
		return iss, tgt, fail(ErrParams, "the issuer: %v", err)
	}
	if tgt, err = partyOf(target, stored); err != nil {
		return iss, tgt, fail(ErrParams, "the target: %v", err)
	}
	if bytes.Equal(iss.ident.fp, tgt.ident.fp) {
		return iss, tgt, fail(ErrParams, "a key does not certify itself")
	}
	issTest, err := isTestKey(&iss.snap)
	if err != nil {
		return iss, tgt, fail(ErrParams, "the issuer: %v", err)
	}
	tgtTest, err := isTestKey(&tgt.snap)
	if err != nil {
		return iss, tgt, fail(ErrParams, "the target: %v", err)
	}
	if issTest != tgtTest {
		return iss, tgt, fail(ErrParams, "one key is a test key and the other is not")
	}
	return iss, tgt, nil
}

// checkCertificationTime holds the creation time of a certification to the life of both keys.
func checkCertificationTime(iss, tgt *certParty, t, issuerEnd time.Time) error {
	if err := checkTime("the ceremony time", t); err != nil {
		return err
	}
	for _, p := range []struct {
		name string
		s    *fkSnapshot
	}{{"issuer", &iss.snap}, {"target", &tgt.snap}} {
		if t.Before(p.s.created) {
			return fail(ErrParams, "the ceremony time is before the creation time of the %s", p.name)
		}
		// a zero end is a key that never ends
		end := p.s.expiry().earliest
		if p.s == &iss.snap && !issuerEnd.IsZero() {
			end = issuerEnd
		}
		if !end.IsZero() && !t.Before(end) {
			return fail(ErrParams, "the %s has ended at the ceremony time", p.name)
		}
	}
	return nil
}

// checkCertificationSources holds the two keys of a new certification to one answer of when each ends: the newest
// direct-key signature and the newest self-signature of every live user ID say the same end, and none of them has a
// signature expiration time, so no live user ID is one whose self-signature has expired or will expire. It is a rule
// of the plan only: a certification that was made must stay readable after a key is renewed.
func checkCertificationSources(iss, tgt *certParty) error {
	for _, p := range []struct {
		name string
		s    *fkSnapshot
	}{{"issuer", &iss.snap}, {"target", &tgt.snap}} {
		switch e := p.s.expiry(); {
		case !e.agree:
			return fail(ErrParams, "the self-signatures of the %s do not agree on when the key ends", p.name)
		case e.marked:
			return fail(ErrParams, "a self-signature of the %s that says when the key ends has a signature expiration time", p.name)
		}
	}
	return nil
}

// liveUserID tells whether the key has this user ID and does not hold it revoked.
func liveUserID(s *fkSnapshot, text string) bool {
	return slices.ContainsFunc(s.users, func(u snapUserID) bool { return !u.revoked && string(u.text) == text })
}

// hasUserID tells whether the key has this user ID, revoked or not.
func hasUserID(s *fkSnapshot, text string) bool {
	return slices.ContainsFunc(s.users, func(u snapUserID) bool { return string(u.text) == text })
}

// certificationEnd is the end of a certification that was made at t.
func certificationEnd(t time.Time) (time.Time, error) {
	end, err := pki.AddMonths(t, certificationMonths)
	if err != nil {
		return time.Time{}, fail(ErrParams, "the ceremony time does not take %d months: %v", certificationMonths, err)
	}
	return end, checkTime("the end of the certification", end)
}

// certificationSpec is the specification of one certification: the only place that says what one holds.
func certificationSpec(iss, tgt *certParty, t, end time.Time, text []byte) sigSpec {
	fp, id := issuerSubpackets(&iss.snap)
	return sigSpec{
		sigType: sigGenericCertification,
		hashed: []subpacket{
			{typ: spCreationTime, data: u32(unixU32(t))},
			{typ: spSigExpiration, critical: true, data: u32(uint32(end.Unix() - t.Unix()))},
			fp,
		},
		unhashed: []subpacket{id},
		data:     userIDData(&tgt.snap, text),
	}
}

type certStep struct {
	PlannedCertification
	spec sigSpec
}

// CertificationPlan is the list of the certifications of one issuer over one target.
type CertificationPlan struct {
	steps    []certStep
	iss, tgt certParty
	// issuerEnd is the end that the issuer gets before it signs, as [PlanRenewedCertification] took it; zero without one.
	issuerEnd time.Time
}

// Certifications are the planned certifications, in the order of the parameters. It is a copy.
func (p *CertificationPlan) Certifications() []PlannedCertification {
	if p == nil {
		return nil
	}
	out := make([]PlannedCertification, len(p.steps))
	for i, s := range p.steps {
		out[i] = s.PlannedCertification
	}
	return out
}

// SignedBytes are the bytes that each planned certification hashes, in the order of the parameters. The signer signs
// their SHA-384 digest. As with [PrimarySelfSignedBytes], a run holds the digest that a card is asked for to them.
func (p *CertificationPlan) SignedBytes() ([][]byte, error) {
	if p == nil {
		return nil, fail(ErrParams, "there is no plan")
	}
	var out [][]byte
	for _, s := range p.steps {
		tbs, err := sigTBS(s.spec, p.iss.pub.algo)
		if err != nil {
			return nil, err
		}
		out = append(out, tbs)
	}
	return out, nil
}

// PlanCertification plans the certifications of user IDs of target by issuer, with no signer. It refuses with an
// [ErrParams] a key that no reader made, a revoked key, a key that certifies itself, a test key with a real one, a ceremony time that is not in
// whole seconds, is before either key or is at or after the end of either key, no user ID, a user ID that the target
// does not have or holds revoked, a user ID that is named twice, and one that is not UTF-8 or holds a control or
// format character or a line separator. It also refuses an issuer or a target whose self-signatures do not agree on
// when the key ends, or have a signature expiration time. The readers make neither of these last two checks, on the
// keys or on the user ID: a certification that was made stays readable. It returns no plan with an error.
func PlanCertification(issuer, target *ForeignKey, p CertificationParams) (*CertificationPlan, error) {
	return planCertification(issuer, target, p, time.Time{})
}

// PlanRenewedCertification is [PlanCertification] in a ceremony that first extends the issuer to the end issuerEnd: the
// issuer may have ended at the ceremony time, and it has not ended when the certifications are signed. A zero issuerEnd
// is no extension.
func PlanRenewedCertification(issuer, target *ForeignKey, p CertificationParams, issuerEnd time.Time) (*CertificationPlan, error) {
	return planCertification(issuer, target, p, issuerEnd)
}

// Fits refuses, with an [ErrAdoptionLimit], certifications that the certificate of the target or the file of
// certifications, as they are, have no room for. Nothing needs to be signed to know it.
func (p *CertificationPlan) Fits(cert, file []byte) error {
	if p == nil {
		return fail(ErrParams, "there is no plan")
	}
	added := 0
	for _, s := range p.steps {
		added += sigPacketBound(s.spec, p.iss.snap.body[5])
	}
	switch {
	case len(cert)+added > MaxForeignKeyBytes:
		return fail(ErrAdoptionLimit, "the certificate would be longer than MaxForeignKeyBytes (%d bytes)", MaxForeignKeyBytes)
	case len(file)+added > maxCertificationFile:
		return fail(ErrAdoptionLimit, "the file of certifications would be longer than %d bytes", maxCertificationFile)
	}
	return nil
}

func planCertification(issuer, target *ForeignKey, p CertificationParams, issuerEnd time.Time) (*CertificationPlan, error) {
	iss, tgt, err := certParties(issuer, target)
	if err != nil {
		return nil, err
	}
	if err := checkCertificationTime(&iss, &tgt, p.CeremonyTime, issuerEnd); err != nil {
		return nil, err
	}
	if err := checkCertificationSources(&iss, &tgt); err != nil {
		return nil, err
	}
	end, err := certificationEnd(p.CeremonyTime)
	if err != nil {
		return nil, err
	}
	if len(p.UserIDs) == 0 || len(p.UserIDs) > MaxForeignUserIDs {
		return nil, fail(ErrParams, "1 to %d user IDs are certified, not %d", MaxForeignUserIDs, len(p.UserIDs))
	}
	plan := &CertificationPlan{iss: iss, tgt: tgt, issuerEnd: issuerEnd}
	for i, text := range p.UserIDs {
		if !liveUserID(&tgt.snap, text) {
			return nil, fail(ErrParams, "UserIDs[%d] is not a live user ID of the target", i)
		}
		if slices.Contains(p.UserIDs[:i], text) {
			return nil, fail(ErrParams, "UserIDs[%d] is named twice", i)
		}
		if err := checkExistingUserID([]byte(text)); err != nil {
			return nil, fail(ErrParams, "UserIDs[%d]: %v", i, err)
		}
		spec := certificationSpec(&iss, &tgt, p.CeremonyTime, end, []byte(text))
		tbs, err := sigTBS(spec, iss.pub.algo)
		if err != nil {
			return nil, err
		}
		plan.steps = append(plan.steps, certStep{
			PlannedCertification: PlannedCertification{
				Issuer: hex.EncodeToString(iss.ident.fp), Target: hex.EncodeToString(tgt.ident.fp), UserID: text,
				Created: p.CeremonyTime.UTC(), Expires: end, TBSSHA256: sha256.Sum256(tbs),
			},
			spec: spec,
		})
	}
	return plan, nil
}

// Certification is one certification that was verified: [Certify] made it, or a reader of certify_read.go read it.
// Its fields are unexported, so that a merge takes nothing else.
type Certification struct {
	sig              []byte
	text             []byte
	self             []byte // a self-certification of the user ID by the target, for the file
	issuer, target   []byte // the fingerprints
	targetBody       []byte // the body of the primary key packet of the target
	created, expires time.Time
	tbs              [sha256.Size]byte
}

// Signature is the signature packet, whole.
func (c *Certification) Signature() []byte { return bytes.Clone(c.sig) }

// UserID is the exact text of the user ID of the target that is certified.
func (c *Certification) UserID() string { return string(c.text) }

// Issuer is the fingerprint of the primary that made it: 40 lower-case hexadecimal digits.
func (c *Certification) Issuer() string { return hex.EncodeToString(c.issuer) }

// Target is the fingerprint of the primary whose user ID it certifies.
func (c *Certification) Target() string { return hex.EncodeToString(c.target) }

// Created is the creation time of the signature, in UTC.
func (c *Certification) Created() time.Time { return c.created }

// Expires is the end of the signature, in UTC.
func (c *Certification) Expires() time.Time { return c.expires }

// ValidAt tells whether t is in the life of the signature. The readers read no clock: this is for the caller.
func (c *Certification) ValidAt(t time.Time) bool { return !t.Before(c.created) && t.Before(c.expires) }

// SignedSHA256 is the SHA-256 of the bytes that the signature hashes, as the plan gives it.
func (c *Certification) SignedSHA256() [sha256.Size]byte { return c.tbs }

// Certify signs a plan of [PlanCertification] with a, the issuer of the certificate that the plan was made for. The
// signer is asked once for each certification, in the order of the plan. Each signature is verified by the reader of
// this package and by go-crypto, and is over the planned bytes. Nothing is returned with an error.
func Certify(rnd io.Reader, a *AdoptedIssuer, plan *CertificationPlan) ([]*Certification, error) {
	return CertifyEach(rnd, a, plan, nil)
}

// CertifyEach is [Certify] for a ceremony that counts each signature before the next one is made: each is called with
// the place of the certification in the plan, from 0, and the certification, right after the signature was made and
// checked, and an error of it ends the work with that error and no certification. A nil each counts nothing.
func CertifyEach(rnd io.Reader, a *AdoptedIssuer, plan *CertificationPlan, each func(int, *Certification) error) ([]*Certification, error) {
	if a == nil || a.ident == nil {
		return nil, fail(ErrParams, "there is no issuer")
	}
	if plan == nil || len(plan.steps) == 0 {
		return nil, fail(ErrParams, "there is no plan")
	}
	if !bytes.Equal(a.ident.body, plan.iss.ident.body) {
		return nil, fail(ErrParams, "the issuer is not the issuer of the plan")
	}
	out := make([]*Certification, 0, len(plan.steps))
	for _, st := range plan.steps {
		body, err := a.sign(rnd, st.spec)
		if err != nil {
			return nil, err
		}
		c, err := checkCertificationOfOther(wrap(tagSignature, body), &plan.iss, &plan.tgt, st.UserID, plan.issuerEnd)
		if err != nil {
			return nil, fail(ErrSignature, "the certification does not read back as it was planned: %v", err)
		}
		if c.tbs != st.TBSSHA256 || !c.created.Equal(st.Created) || !c.expires.Equal(st.Expires) {
			return nil, fail(ErrSignature, "the certification does not read back as it was planned")
		}
		if each != nil {
			if err := each(len(out), c); err != nil {
				return nil, err
			}
		}
		out = append(out, c)
	}
	return out, nil
}
