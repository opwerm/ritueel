package ceremony

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
)

// This file is the make step of a change of the adopted key: the signatures that the plan lists, each one checked by code that did not make it and
// counted in the journal before the next is made, and the new certificate, which is held to the old one. The steps that every change shares are
// [changeMaker]; what is signed is the [changeOp]'s.

// The steps of the make step of a change, which a [*StoppedError] names.
const (
	// StepChangeSign is the making of the signatures of a change, with a line in the journal for each.
	StepChangeSign = "change-sign"
	// StepChangeCertificate is the making of the new certificate from the old one and the new signatures.
	StepChangeCertificate = "change-certificate"
)

// The checks of the make step of a change, as the transcript names them.
const (
	CheckedChangeKeyFile     = "the key file, against the certificate of the bundle"
	CheckedChangeRootCard    = "the key on the root card, against the certificate of the bundle"
	CheckedChangeSignatures  = "each signature, by a second library"
	CheckedChangeCertificate = "the new certificate, which holds every packet of the old one in its order"
	// CheckedFoundKeys stands in place of the check of a key and of signatures when the plan only adds keys.
	CheckedFoundKeys = "each signature of the main key on the added keys"
)

// ChangeMade is what the make step of a change returns: the new certificate in its two forms and the signatures that were counted.
type ChangeMade struct {
	Label       string
	Fingerprint string
	// Certificate is the new certificate, Armoured its armoured form and CertificateSHA256 its digest.
	Certificate       []byte
	Armoured          []byte
	CertificateSHA256 string
	// Signatures are the signatures in the order of the plan, and Journal the lines that were written for them.
	Signatures []MadeAdoptSignature
	Journal    JournalRead
	// Checked are the checks that passed, in fixed words.
	Checked []string
	// Births are the keys that a card made, in the order of the plan, and BirthJournal the lines that were written for them; both are empty for a
	// change that makes no key.
	Births       []MadeBirth
	BirthJournal JournalRead
	// set is the next trust set of a change that the published key signed, nil for any other.
	set *MainSet
}

// changeMaker makes the signatures of a change.
type changeMaker struct {
	env     Env
	plan    *PlanOut
	issuer  *openpgp.AdoptedIssuer
	old     []byte               // the certificate that the bundle holds
	held    openpgp.HeldDigest   // its digest, from the record
	primary *packet.PublicKey    // the adopted key as the second library reads it
	journal Journal              // the journal of signatures of the attempt
	made    []MadeAdoptSignature // the signatures that were counted
	lines   [][]byte
	cut     bool // a line was tried and its write failed: it may stand
	merging bool // every signature was made and counted
	// touch has the root card expect the next signature of a renewal or of an extension, which what names.
	touch func(what string) error
	// With a root card: announce says what the binding that comes next is of, join makes the certificate from the
	// extension, nil for none, and the bindings, and set is the trust set that join made.
	announce func(sub PlanSubkey, fingerprint string) error
	join     func(ext *openpgp.Extension, made []*openpgp.AdoptedBinding) ([]byte, error)
	set      *MainSet
	// revoking says which subkey the revocation that comes next is of.
	revoking func(sub personalstate.CardSubkey) error
	// tell tells the events of the run.
	tell *lineTeller
}

// next returns the entry of the plan for the signature that is made next, held to the kind and the subject that the operation is about to sign.
func (m *changeMaker) next(ctx context.Context, kind, subject string) (changeSignature, error) {
	if err := ctx.Err(); err != nil {
		return changeSignature{}, err
	}
	planned := m.plan.changeSignatures()
	i := len(m.made)
	if i >= len(planned) || planned[i].n != int64(i)+1 || planned[i].kind != kind || planned[i].subject != subject {
		return changeSignature{}, ownf("the signature %d is not the one that the plan lists at that place", i+1)
	}
	m.tell.sign()
	return planned[i], nil
}

// count writes the line of a signature that was made and checked, before anything else is signed: a stop after it leaves a journal that says so.
func (m *changeMaker) count(s changeSignature, pkt []byte) error {
	if err := m.countBy(s, m.plan.changeKey().fingerprint, pkt); err != nil {
		return err
	}
	m.tell.full()
	return nil
}

// countBy is count for a signature of another key than the adopted one: the back signature of a new key. Its line in the events ends later, when the
// request of the key stands.
func (m *changeMaker) countBy(s changeSignature, key string, pkt []byte) error {
	at, err := m.env.now()
	if err != nil {
		return err
	}
	sum := digestHex(pkt)
	line := files.SignatureLine{At: timeText(at), N: s.n, Kind: s.kind, Key: key, SignatureSHA256: sum}
	raw, err := line.Canonical()
	if err != nil {
		return ownErr(err, "the line of the signature %d cannot be written", s.n)
	}
	if err := m.journal.Append(raw); err != nil {
		m.cut = true
		return ownErr(err, "the line of the signature %d was not written", s.n)
	}
	m.lines = append(m.lines, bytes.Clone(raw))
	m.made = append(m.made, MadeAdoptSignature{N: s.n, Kind: s.kind, Subject: s.subject, Key: key, SignatureSHA256: sum})
	m.tell.counted()
	return nil
}

// makeChange is the make step of a change: the issuer over the opened key, the signatures of the operation, and the new certificate, which must hold
// every packet of the old one in its order, read back as a later ceremony reads it, and be one key for a second library. key is nil for a plan that signs
// nothing, and then there is no issuer that an operation could sign with.
func makeChange(ctx context.Context, m *changeMaker, op *changeOp, key crypto.Signer) (*ChangeMade, error) {
	k := m.plan.changeKey()
	var err error
	if !m.plan.SignsNothing() {
		if m.issuer, err = openpgp.NewAdoptedIssuer(op.key, key); err != nil {
			return nil, ownErr(err, "the issuer of the adopted key was not made")
		}
	}
	if m.primary, err = libraryKey(m.old); err != nil {
		return nil, ownErr(err, "the second library does not read the adopted key")
	}
	if hex.EncodeToString(m.primary.Fingerprint) != k.fingerprint {
		return nil, ownf("the second library reads another key than the adopted one")
	}
	var cert []byte
	if err := guardMake("signer", func() (e error) { cert, e = op.make(ctx, m); return e }); err != nil {
		return nil, err
	}
	if !sameSignatures(m.plan.changeSignatures(), m.made) {
		return nil, ownf("the signatures that were made are not those that the plan lists")
	}
	if err := openpgp.CertExtends(m.old, cert); err != nil {
		return nil, ownErr(err, "the new certificate does not hold every packet of the old one in its order")
	}
	own := cert
	if m.join != nil { // the certificate of the published key holds the certification by the adopted key
		if own, _, err = openpgp.SplitCertifications(cert); err != nil {
			return nil, ownErr(err, "the new certificate does not split")
		}
	}
	if _, err := readBackCertificateJustMade(own); err != nil {
		return nil, err
	}
	ents, err := pgp.ReadKeyRing(bytes.NewReader(cert))
	if err != nil || len(ents) != 1 || hex.EncodeToString(ents[0].PrimaryKey.Fingerprint) != k.fingerprint {
		return nil, ownErr(err, "the second library does not read the new certificate as the one adopted key")
	}
	armoured, err := openpgp.ArmourPublicKey(cert)
	if err != nil {
		return nil, ownErr(err, "the armoured form was not made")
	}
	if err := armourReadsBack(armoured, cert); err != nil {
		return nil, err
	}
	checked := []string{CheckedChangeKeyFile, CheckedChangeSignatures, CheckedChangeCertificate}
	switch {
	case m.plan.SignsOnRootCard():
		checked[0] = CheckedChangeRootCard
	case m.plan.SignsNothing():
		checked = []string{CheckedFoundKeys, CheckedChangeCertificate}
	}
	return &ChangeMade{
		Label: k.label, Fingerprint: k.fingerprint,
		Certificate: cert, Armoured: armoured, CertificateSHA256: digestHex(cert),
		Signatures: slices.Clone(m.made), Journal: JournalRead{Lines: slices.Clone(m.lines)},
		Checked: checked,
	}, nil
}

// records are the requests as the record holds them, in the order of the subkeys of the plan: those that stood before the run, and those of the keys
// that the card made, which the run filled into born.
func (b *boundPlan) records() []files.RecordRequest {
	out := slices.Clone(b.requests)
	for i, x := range b.born {
		if i < len(out) {
			out[i] = x.recorded
		}
	}
	return out
}

// op is the operation of a plan that binds subkeys: the signatures that extend the key, when the plan has them, then one binding for each subkey, in the
// order of the plan. The certificate is made after the last signature: the extension goes in first, and then all bindings at its end at once.
func (b *boundPlan) op() *changeOp {
	return &changeOp{plan: b.out, key: b.key, make: func(ctx context.Context, m *changeMaker) ([]byte, error) {
		var ext *openpgp.Extension
		if b.extend != nil {
			var err error
			if ext, err = b.extend.sign(ctx, m); err != nil {
				return nil, err
			}
		}
		made := make([]*openpgp.AdoptedBinding, 0, len(b.params))
		for i, params := range b.params {
			sub := b.out.Bindings.Subkeys[i]
			s, err := m.next(ctx, files.KindSubkeyBinding, sub.Request)
			if err != nil {
				return nil, err
			}
			fingerprint, tbs := sub.Fingerprint, s.tbs
			if fingerprint == "" { // a key that a card made: its binding is derived, and planned from its finished request
				x, ok := b.born[i]
				if !ok {
					return nil, ownf("the binding %d is of a key that the card did not make", s.n)
				}
				params, fingerprint, tbs = x.params, x.fingerprint, x.tbs
			}
			if m.announce != nil {
				if err := m.announce(sub, fingerprint); err != nil {
					return nil, err
				}
			}
			binding, err := openpgp.BindAdoptedSubkey(nil, m.issuer, params)
			if err != nil {
				return nil, ownErr(err, "the binding %d was not made", s.n)
			}
			if fmt.Sprintf("%x", binding.PlannedDigest()) != tbs || binding.Fingerprint() != fingerprint {
				return nil, ownf("the binding %d is not the one that the plan lists: the digest of what it signs, or the subkey, differs", s.n)
			}
			if err := bindingVerifies(m.primary, binding, b.out.Time); err != nil {
				return nil, ownErr(err, "the binding %d does not verify", s.n)
			}
			if err := m.count(s, binding.Signature()); err != nil {
				return nil, err
			}
			made = append(made, binding)
		}
		return m.merge(ctx, ext, made...)
	}}
}

// merge makes the new certificate after the last signature: the extension goes in first, when there is one, and then all bindings at its end at once.
func (m *changeMaker) merge(ctx context.Context, ext *openpgp.Extension, made ...*openpgp.AdoptedBinding) ([]byte, error) {
	m.merging = true
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if m.join != nil {
		return m.join(ext, made)
	}
	base, held := m.old, m.held
	if ext != nil {
		var err error
		if base, err = openpgp.MergeAdoption(m.old, m.held, ext); err != nil {
			return nil, ownErr(err, "the new self-signatures were not added to the certificate")
		}
		if held, err = openpgp.ParseHeldDigest(digestHex(base)); err != nil { // the bytes made a line above
			return nil, ownErr(err, "the digest of the extended certificate is not in its form")
		}
	}
	cert, err := openpgp.MergeBindings(base, held, made...)
	if err != nil {
		return nil, ownErr(err, "the new subkeys were not added to the certificate")
	}
	return cert, nil
}

// bindingVerifies has the second library verify a binding: it is made by the adopted key over the subkey at the ceremony time, says what the subkey may
// do, and for a subkey that signs holds the signature of the subkey over the adopted key.
func bindingVerifies(primary *packet.PublicKey, b *openpgp.AdoptedBinding, at time.Time) error {
	r := bytes.NewReader(b.Packets())
	first, err := packet.Read(r)
	if err != nil {
		return ownErr(err, "the subkey packet does not read")
	}
	sub, ok := first.(*packet.PublicKey)
	if !ok || !sub.IsSubkey || hex.EncodeToString(sub.Fingerprint) != b.Fingerprint() {
		return ownf("the first packet is not the subkey")
	}
	second, err := packet.Read(r)
	if err != nil {
		return ownErr(err, "the signature packet does not read")
	}
	sig, ok := second.(*packet.Signature)
	if !ok || r.Len() != 0 {
		return ownf("the subkey is not followed by one signature")
	}
	if err := primary.VerifyKeySignature(sub, sig); err != nil {
		return ownErr(err, "the library refuses it")
	}
	sign, authenticate, encrypt := b.Capability() == "sign", b.Capability() == "authenticate", b.Capability() == "encrypt"
	if sig.SigType != packet.SigTypeSubkeyBinding || sig.Hash != crypto.SHA384 || !sig.CreationTime.Equal(at) || !bytes.Equal(sig.IssuerFingerprint, primary.Fingerprint) ||
		!sig.FlagsValid || sig.FlagSign != sign || sig.FlagAuthenticate != authenticate || sig.FlagCertify ||
		sig.FlagEncryptCommunications != encrypt || sig.FlagEncryptStorage != encrypt {
		return ownf("its type, hash, time, issuer or capability is not what the plan says")
	}
	if sig.KeyLifetimeSecs == nil || !sub.CreationTime.Add(time.Duration(*sig.KeyLifetimeSecs)*time.Second).Equal(b.Ends()) {
		return ownf("the end of the subkey is not what the plan says")
	}
	return nil
}

// certificateHeld is the digest of the certificate that the bundle holds, as the newest record lists it, held to the bytes that are used.
func certificateHeld(cert []byte, listed string) (openpgp.HeldDigest, error) {
	held, err := openpgp.ParseHeldDigest(listed)
	if err != nil {
		return held, ownErr(err, "the digest that the record holds for the certificate is not in its form")
	}
	if sum := sha256.Sum256(cert); hex.EncodeToString(sum[:]) != listed {
		return held, ownf("the certificate is not the one that the record lists")
	}
	return held, nil
}
