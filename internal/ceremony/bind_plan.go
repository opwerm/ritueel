package ceremony

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cloudkms"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/handoff/evidence/attest"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

// ReasonBindingRefused is a subkey that passed the checks of the hand-off contract and that cannot be added to the certificate of the key: it has the key
// already, or it has no room for it (exit code 3, beside [ReasonKeyRevoked] and [ReasonTimeBeforeKey]).
const ReasonBindingRefused = "binding-refused"

// ChangeInputs is what the plan of a change of the adopted key needs beside the bundle.
type ChangeInputs struct {
	// Evidence are the verifiers of the key stores (check 7 of the hand-off contract). A software key needs none. A request of a store that has none
	// here is refused as not built.
	Evidence map[handoff.Store]handoff.EvidenceVerifier

	// signing is the session that reads a signing key in the cloud key service; [ChangeInputs.through] sets it.
	signing *cloudkms.SigningAdmin
}

// boundPlan is the plan of a ceremony that binds subkeys with what the run signs from: the parameters of each binding, in the order of the plan.
type boundPlan struct {
	out    *PlanOut
	params []openpgp.AdoptedBindParams
	// requests is what the record holds of each request, by its place in the subkeys of the plan; it is empty at the place of a key that a card makes.
	requests []files.RecordRequest
	key      *openpgp.ForeignKey
	// extend is the extension of the key that is signed first, nil when the key is not extended.
	extend *extensionPlan
	// born is what the binding of each key that a card made is signed from, by its place in the subkeys of the plan; the run fills it.
	born map[int]bornSubkey
}

// MakeBindingPlan builds the plan of a ceremony that binds subkeys, made elsewhere, under the adopted key, from a Found that [Find] made with the change
// bind-subkey. It holds each request to all the checks of the hand-off contract, against the certificate that the newest record of the bundle lists, and
// plans each binding with the code that signs it later, so that the plan lists the digest of the exact bytes of every signature. It reads the clock once,
// needs no key and asks for no passphrase, and writes nothing. No plan is returned with an error.
//
// A key that has ended, or that ends before a subkey of the plan, is extended first in the same ceremony ([KeyExtension]): its new self-signatures come
// before the bindings, and the plan and its words say the new end. A key that lasts long enough keeps its end.
func MakeBindingPlan(ctx context.Context, f *Found, in ChangeInputs, env Env) (*PlanOut, error) {
	b, err := makeBindingPlan(ctx, f, in, env)
	if err != nil {
		return nil, err
	}
	return b.out, nil
}

func makeBindingPlan(ctx context.Context, f *Found, in ChangeInputs, env Env) (*boundPlan, error) {
	if ctx == nil {
		return nil, errors.New("ceremony: there is no context")
	}
	if !f.Binds() || f.Key == nil || f.Facts == nil || f.State == nil || len(f.binds) != len(f.Applies) {
		return nil, errors.New("there is no subkey to bind, so there is no plan")
	}
	t, err := env.now()
	if err != nil {
		return nil, err
	}
	program, err := env.program()
	if err != nil {
		return nil, fmt.Errorf("the digest of the program cannot be computed, so no plan is made: %w", err)
	}
	fk, err := bindingKey(f, t)
	if err != nil {
		return nil, err
	}
	st := f.Key
	signer := f.rootSigner()
	doc := &bindPlanDoc{
		Version:          files.FormatVersion,
		Ceremony:         ceremonyName(t),
		Command:          files.CommandApply,
		MadeAt:           timeText(t),
		Ritueel:          &program,
		CeremonyTime:     timeText(t),
		Applies:          slices.Clone(f.Applies),
		LeavesOut:        slices.Clone(f.LeavesOut),
		LastRecordSHA256: f.State.End,
		Root:             planRoot(st, signer),
		Bindings: &Bindings{
			RootCard:          signer,
			Label:             st.Label,
			Fingerprint:       st.Fingerprint,
			Algorithm:         fk.Primary.Algorithm.String(),
			CertificateSHA256: st.CertificateSHA256,
			End:               endWord(st.End),
		},
		BaseSequence:  f.Facts.TrustSequence,
		TrustSequence: f.Facts.NextSequence(),
	}
	for _, w := range f.Wanted {
		doc.Wanted = append(doc.Wanted, files.FileRef{Path: w.Path, SHA256: files.Digest(w.Data)})
	}
	out := &boundPlan{key: fk, born: map[int]bornSubkey{}}
	var needed time.Time // the end of the subkey that ends last
	var backs []BindSignature
	for _, b := range f.binds {
		var sub PlanSubkey
		var sig BindSignature
		var params openpgp.AdoptedBindParams
		var recorded files.RecordRequest
		var err error
		if b.delegation.Cloud != nil {
			if doc.CloudSigningKey, err = planCloudKey(b.delegation); err != nil {
				return nil, err
			}
			doc.Version = doc.version()
		}
		if b.makesKey() {
			var born CardBirth
			var back BindSignature
			if err := roomForNewKey(fk, b.delegation, t); err != nil {
				return nil, err
			}
			if k := doc.CloudSigningKey; k != nil {
				sub, born, back, sig, err = planCloudBirth(b.delegation, st, k.KeyPlace(), t)
			} else if sub, born, back, sig, err = planBirth(b, st, t); err == nil {
				doc.Bindings.CardSerial = b.card.SerialKey()
			}
			backs = append(backs, back)
			doc.Births = append(doc.Births, born)
		} else {
			if b.notOurs != nil {
				return nil, b.notOurs
			}
			if k := doc.CloudSigningKey; k != nil && in.signing == nil {
				admin, _, err := env.signingAdmin(ctx, k)
				if err != nil {
					return nil, err
				}
				if in, err = in.through(admin); err != nil {
					return nil, err
				}
			}
			sub, sig, params, recorded, err = planOneBinding(ctx, f, b, in, fk, t)
			if k := doc.CloudSigningKey; k != nil && err == nil {
				k.KeyARN, _ = recorded.Evidence["key_arn"].(string)
			}
			err = b.withWaysOut(err, doc.CloudSigningKey)
		}
		if err != nil {
			return nil, err
		}
		ends, err := planTime(sub.Ends)
		if err != nil {
			return nil, ownErr(err, "the end of a subkey cannot be read again; nothing was written")
		}
		if ends.After(needed) {
			needed = ends
		}
		for _, s := range doc.Bindings.Subkeys {
			if sub.Fingerprint != "" && s.Fingerprint == sub.Fingerprint {
				return nil, refused(ReasonBindingRefused, "the requests %s and %s are for one subkey", jsonset.EscapeExact(s.Request), jsonset.EscapeExact(sub.Request))
			}
		}
		doc.Bindings.Subkeys = append(doc.Bindings.Subkeys, sub)
		doc.Signatures = append(doc.Signatures, sig)
		if !b.makesKey() {
			for suffix, data := range b.request.Files {
				doc.Inputs = append(doc.Inputs, files.FileRef{Path: requestPath(b.request.Stem, suffix), SHA256: files.Digest(data)})
			}
		}
		out.params = append(out.params, params)
		out.requests = append(out.requests, recorded)
	}
	if len(doc.Births) > 0 {
		if err := roomForAll(fk, len(doc.Bindings.Subkeys)); err != nil {
			return nil, err
		}
	}
	doc.Touches = touchesOf(doc.Births)
	doc.Bindings.Writes = changeWrites(doc.TrustSequence, st.Fingerprint, doc.Bindings.born())
	if out.extend, err = planExtension(st, fk, f.Root, f.wantedEnd, needed, t); err != nil {
		return nil, err
	}
	if x := out.extend; x != nil {
		doc.Bindings.Extension = x.doc
		doc.Signatures = append(slices.Clone(x.sigs), doc.Signatures...)
		doc.LeavesOut = f.leavesOutAfter(x.end)
	}
	// a new key signs at its birth, before the adopted key signs anything
	doc.Signatures = append(backs, doc.Signatures...)
	for i := range doc.Signatures {
		doc.Signatures[i].N = int64(i) + 1
	}
	slices.SortFunc(doc.Inputs, func(x, y files.FileRef) int { return strings.Compare(x.Path, y.Path) })
	raw, err := canonjson.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("the plan cannot be written: %w", err)
	}
	if out.out, err = ReadPlanOut(raw); err != nil {
		return nil, err
	}
	if doc.CloudSigningKey != nil { // such a plan binds one key
		out.out.cloudMadeBy = f.binds[0].madeBy
	}
	return out, nil
}

// roomForNewKey refuses a certificate that has no room for a key that a card is to make, before any card is opened. The key does not exist yet, so a
// placeholder of the same kind is made here, held to the code that plans the binding of a standing request, and thrown away: nothing of it is in the
// plan, in a text or in a digest.
func roomForNewKey(fk *openpgp.ForeignKey, d *wanted.Delegation, t time.Time) error {
	fail := func(err error) error {
		return ownErr(err, "whether the certificate has room for a new key could not be found out; nothing was written")
	}
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return fail(err)
	}
	sub, err := openpgp.NewSubkey(&key.PublicKey, t)
	if err != nil {
		return fail(err)
	}
	primary, err := openpgp.AdoptedPrimaryKey(fk)
	if err != nil {
		return fail(err)
	}
	backs, err := openpgp.BackSign(placeholderKey{key}, sub, []*openpgp.PrimaryKey{primary}, t)
	if err != nil {
		return fail(err)
	}
	_, err = openpgp.PlanAdoptedBinding(fk, openpgp.AdoptedBindParams{CeremonyTime: t, Subkey: sub.Packet(), BackSig: backs[0], Capability: d.Capability})
	switch {
	case errors.Is(err, openpgp.ErrAdoptionLimit):
		return refused(ReasonBindingRefused, "the new key for the delegation %s cannot be bound: %s", jsonset.EscapeExact(d.Name), errText(err))
	case err != nil:
		return fail(err)
	}
	return nil
}

// roomForAll refuses a plan with births whose subkeys, taken together, are more than the certificate may hold. Each was held to the limits alone, and the
// keys of a card are made before the merge could refuse them together.
func roomForAll(fk *openpgp.ForeignKey, added int) error {
	have := 0
	for _, s := range fk.Subkeys {
		if s.InCertificate {
			have++
		}
	}
	if have+added > openpgp.MaxForeignSubkeys {
		return refused(ReasonBindingRefused, "the new subkeys cannot be bound together: the certificate would have more than %d subkeys", openpgp.MaxForeignSubkeys)
	}
	return nil
}

// placeholderKey signs the back signature of a placeholder as a card does: r and s, 48 bytes each.
type placeholderKey struct{ key *ecdsa.PrivateKey }

// Sign implements [openpgp.DigestSigner].
func (p placeholderKey) Sign(digest []byte) ([]byte, error) {
	r, s, err := ecdsa.Sign(rand.Reader, p.key, digest)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 96)
	r.FillBytes(out[:48])
	s.FillBytes(out[48:])
	return out, nil
}

// bindingKey reads the certificate of the adopted key against the digest that the newest record lists, and refuses a key that binds nothing at t: one
// that is revoked, and one with a signature that is not older than the ceremony. A key that has ended is not refused: the ceremony extends it.
func bindingKey(f *Found, t time.Time) (*openpgp.ForeignKey, error) {
	cert, digest := signingCert(f.Key)
	return signingKeyAt(f.Key, cert, digest, t)
}

// signingKeyAt is [bindingKey] for the certificate cert of the active main key, whose digest is digest.
func signingKeyAt(st *personalstate.State, cert []byte, digest string, t time.Time) (*openpgp.ForeignKey, error) {
	held, err := openpgp.ParseHeldDigest(digest)
	if err != nil {
		return nil, ownErr(err, "the digest that the record holds for the certificate is not in its form; nothing was written")
	}
	fk, err := openpgp.ReadForeignCertificate(cert, held)
	if err != nil {
		return nil, ownErr(err, "the certificate of %s cannot be read again; nothing was written", signerWords(st))
	}
	basis := fk.SigningBasis()
	switch {
	case st.Revoked || fk.Primary.Revoked || basis.Revoked:
		return nil, refused(ReasonKeyRevoked, "%s is revoked, and a revoked key binds no subkey", signerWords(st))
	case !t.After(basis.Newest) || t.Before(fk.Primary.Created):
		return nil, refused(ReasonTimeBeforeKey, "the ceremony time %s is not after the newest signature of the key (%s): run it a second later, or check the clock of this machine", timeText(t), timeText(basis.Newest))
	}
	return fk, nil
}

// planOneBinding holds one request to the checks of the hand-off contract and plans its binding. It also returns what the record holds of the request:
// the digests are of the bytes that were checked here and that the binding is made from.
func planOneBinding(ctx context.Context, f *Found, b bindWanted, in ChangeInputs, fk *openpgp.ForeignKey, t time.Time) (PlanSubkey, BindSignature, openpgp.AdoptedBindParams, files.RecordRequest, error) {
	fail := func(err error) (PlanSubkey, BindSignature, openpgp.AdoptedBindParams, files.RecordRequest, error) {
		return PlanSubkey{}, BindSignature{}, openpgp.AdoptedBindParams{}, files.RecordRequest{}, err
	}
	stem, d := b.request.Stem, b.delegation
	verdict, err := checkBindRequest(ctx, f.Settings, b, in, fk, t)
	name := jsonset.EscapeExact("requests/" + stem)
	switch {
	case errors.Is(err, handoff.ErrNoVerifier):
		return fail(fmt.Errorf("%w: the request %s is for a key in a store whose evidence this version does not check, so it is not bound; nothing was written", ErrNotBuilt, name))
	case err != nil:
		return fail(fmt.Errorf("the request %s could not be checked, and nothing was written: %w", name, err))
	case verdict.Refused():
		if f.Key.Published() != nil && verdict.Code == handoff.CodeUnknownPrimary {
			if whose := madeForEarlier(f.Key, b.request); whose != "" {
				return fail(refused(ReasonRequestRefused, "the request %s was made for %s, and it is not used again: %s signs now; take the delegation out and write one with a new name, and make its request for %s", name, whose, signerWords(f.Key), signerWords(f.Key)))
			}
		}
		return fail(&RefusedError{Reasons: []string{ReasonRequestRefused, string(verdict.Code)},
			Msg: fmt.Sprintf("the request %s is refused (%s): %s; nothing was written", name, verdict.Code, verdict.Detail)})
	case !verdict.Accepted() || verdict.Subkey == nil || verdict.Evidence == nil:
		return fail(fmt.Errorf("the request %s passed no whole set of checks, and nothing was written", name))
	}
	proof, err := handoff.ReadProof(b.request.Files[handoff.FileProof])
	if err != nil {
		return fail(ownErr(err, "the proof of a request that was accepted cannot be read again; nothing was written"))
	}
	if d.Cloud != nil {
		if proof.Store != handoff.StoreKMS {
			return fail(refused(ReasonRequestRefused, "the request %s is for a key in the store %s, and signing_keys asks for one in the cloud key service", name, jsonset.EscapeExact(string(proof.Store))))
		}
		if err := in.judgeCloudKey(ctx, f, verdict.Evidence, b.request.Files[handoff.FileSubkey]); err != nil {
			return fail(err)
		}
	} else if SoftwareKey(f.Key) && proof.Store != handoff.StoreOpenPGPCard {
		return fail(refused(ReasonRequestRefused, "the request %s is for a key in the store %s, and the signing key of a software key is on a card", name, jsonset.EscapeExact(string(proof.Store))))
	}
	pkt, backs, err := openpgp.SplitSubkeyFile(b.request.Files[handoff.FileSubkey], 1)
	if err != nil || len(backs) != 1 {
		return fail(ownErr(err, "the subkey of a request that was accepted cannot be read again; nothing was written"))
	}
	params := openpgp.AdoptedBindParams{CeremonyTime: t, Subkey: pkt, BackSig: backs[0], Capability: verdict.Subkey.Capability}
	pl, err := openpgp.PlanAdoptedBinding(fk, params)
	switch {
	case errors.Is(err, openpgp.ErrRequest), errors.Is(err, openpgp.ErrAdoptionLimit):
		return fail(refused(ReasonBindingRefused, "the subkey of the request %s cannot be bound: %s", name, errText(err)))
	case err != nil:
		return fail(ownErr(err, "the binding of a subkey could not be planned; nothing was written"))
	case pl.Fingerprint != verdict.Subkey.Fingerprint:
		return fail(ownf("two readers of the request %s do not name one subkey; nothing was written", name))
	}
	sub := PlanSubkey{
		Delegation: d.Name, Request: stem, Store: string(proof.Store), Card: d.Card, Capability: params.Capability,
		Fingerprint: pl.Fingerprint, Created: timeText(pl.Created), Ends: timeText(pl.Ends),
	}
	if proof.Store == handoff.StoreOpenPGPCard {
		sub.Firmware, sub.Touch, sub.TouchWanted = verdict.Evidence.Firmware, verdict.Evidence.TouchPolicy, d.Touch
		sub.UnreadExtensions = verdict.Evidence.Details[attest.DetailUnread]
	}
	sig := BindSignature{
		Kind: files.KindSubkeyBinding, Subject: stem, Key: f.Key.Fingerprint, SigType: sigTypeSubkeyBinding,
		NotBefore: timeText(t), NotAfter: timeText(pl.Ends), TBSSHA256: hex.EncodeToString(pl.Digest[:]),
	}
	return sub, sig, params, recordedRequest(f.Settings, b, proof, verdict.Evidence, pl.Fingerprint), nil
}

// recordedRequest is what the record holds of a request that was accepted (docs/reference/ceremony-record.md, "The record"): the digests of its two
// files as they were checked, what the evidence said, and a copy of the policy and of the delegation that were applied.
func recordedRequest(s *wanted.Settings, b bindWanted, proof *handoff.Proof, e *handoff.Evidence, fingerprint string) files.RecordRequest {
	p, d := s.Policy, b.delegation
	return files.RecordRequest{
		Stem:          b.request.Stem,
		Type:          files.RequestTypeOpenPGPSubkey,
		RequestSHA256: files.Digest(b.request.Files[handoff.FileSubkey]),
		ProofSHA256:   files.Digest(b.request.Files[handoff.FileProof]),
		Store:         string(proof.Store),
		Key:           fingerprint,
		Evidence:      recordedEvidence(e),
		Policy: &files.RequestPolicy{
			Policy: files.PolicyCopy{
				Stores: slices.Clone(p.Stores), MinFirmware: p.MinFirmware, PINPolicy: slices.Clone(p.PINPolicy),
				RequireNameConstraints: p.RequireNameConstraints, ValidityMonths: int64(p.ValidityMonths),
			},
			Delegation: files.DelegationCopy{
				Type: d.Type, Root: d.Root, Capability: d.Capability, Card: d.Card, Touch: d.Touch, KMSReadRoles: maps.Clone(d.KMSReadRoles),
			},
		},
		Outcome:   files.RequestIssued,
		Artifacts: []files.FileRef{}, // no answer file is written
	}
}

// recordedEvidence is the member evidence of a request: that a key in a file is not protected, or what the verifier of its store returned.
func recordedEvidence(e *handoff.Evidence) map[string]any {
	if e.Unprotected {
		return map[string]any{files.EvidenceUnprotected: true}
	}
	out := map[string]any{}
	for name, value := range e.Details {
		if name == files.EvidencePolicyRead {
			out[name] = value == "true"
			continue
		}
		out[name] = value
	}
	for name, value := range map[string]string{files.EvidenceFirmware: e.Firmware, files.EvidenceTouch: e.TouchPolicy, files.EvidencePINPolicy: string(e.PINPolicy)} {
		if value != "" {
			out[name] = value
		}
	}
	return out
}

// checkBindRequest runs the nine checks of the hand-off contract on a request, with the policy of the bundle, the wanted delegation and the adopted key
// as the one primary, at the time of the ceremony. The evidence of a key on a card is held to the serial number of the card file that the delegation names,
// and to the touch setting that the delegation asks for, when it asks for one.
func checkBindRequest(ctx context.Context, s *wanted.Settings, b bindWanted, in ChangeInputs, fk *openpgp.ForeignKey, t time.Time) (handoff.Verdict, error) {
	checker, err := bindChecker(s, b, in, fk, t)
	if err != nil {
		return handoff.Verdict{}, err
	}
	return checker.Check(ctx, b.request)
}

// bindChecker is the checker of one delegation: the policy of the bundle, the delegation and the adopted key, at the time t.
func bindChecker(s *wanted.Settings, b bindWanted, in ChangeInputs, fk *openpgp.ForeignKey, t time.Time) (*handoff.Checker, error) {
	primary, err := openpgp.AdoptedPrimaryKey(fk)
	if err != nil {
		return nil, err
	}
	policy := handoff.Policy{MinFirmware: s.Policy.MinFirmware, ValidityMonths: s.Policy.ValidityMonths}
	for _, store := range s.Policy.Stores {
		policy.Stores = append(policy.Stores, handoff.Store(store))
	}
	for _, p := range s.Policy.PINPolicy {
		policy.PINPolicies = append(policy.PINPolicies, handoff.PINPolicy(p))
	}
	d := b.delegation
	return handoff.New(handoff.Config{
		Policy:     policy,
		Delegation: &handoff.Delegation{Name: d.Name, Type: handoff.Type(d.Type), Root: d.Root, Capability: d.Capability, CardSerial: b.card.SerialKey(), Touch: d.Touch},
		Adopted:    primary,
		Evidence:   in.Evidence,
		Now:        func() time.Time { return t },
	})
}

// requestPath is the path in the bundle of a file of a request.
func requestPath(stem, suffix string) string {
	return "requests/" + stem + "/" + stem + "." + suffix
}
