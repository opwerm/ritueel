package ceremony

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/wanted"
)

// The reason codes of a key that binds no subkey (exit code 3), beside [ReasonKeyRevoked] and [ReasonTimeBeforeKey].
const (
	// ReasonKeyExpired is an adopted key that has ended by the ceremony time of the plan.
	ReasonKeyExpired = "key-expired"
	// ReasonBindingRefused is a subkey that passed the checks of the hand-off contract and that cannot be added to the certificate of the key: it has the
	// key already, or it has no room for it.
	ReasonBindingRefused = "binding-refused"
)

// ChangeInputs is what the plan of a change of the adopted key needs beside the bundle.
type ChangeInputs struct {
	// Evidence are the verifiers of the key stores (check 7 of the hand-off contract). A software key needs none. A request of a store that has none
	// here is refused as not built.
	Evidence map[handoff.Store]handoff.EvidenceVerifier
}

// boundPlan is the plan of a ceremony that binds subkeys with what the run signs from: the parameters of each binding, in the order of the plan.
type boundPlan struct {
	out    *PlanOut
	params []openpgp.AdoptedBindParams
	key    *openpgp.ForeignKey
}

// MakeBindingPlan builds the plan of a ceremony that binds subkeys, made elsewhere, under the adopted key, from a Found that [Find] made with the change
// bind-subkey. It holds each request to all the checks of the hand-off contract, against the certificate that the newest record of the bundle lists, and
// plans each binding with the code that signs it later, so that the plan lists the digest of the exact bytes of every signature. It reads the clock once,
// needs no key and asks for no passphrase, and writes nothing. No plan is returned with an error.
//
// The plan says no word about the end of the adopted key: extending it is another change. A subkey that ends after the key is planned all the same, and
// the words of the plan say so.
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
		Root:             &files.PlanRoot{Label: st.Label, Store: storeSoftware, OpenPGP: st.Fingerprint, Copyable: true},
		Bindings: &Bindings{
			Label:             st.Label,
			Fingerprint:       st.Fingerprint,
			Algorithm:         fk.Primary.Algorithm.String(),
			CertificateSHA256: st.CertificateSHA256,
			End:               endWord(st.End),
		},
		BaseSequence:  f.Facts.TrustSequence,
		TrustSequence: f.Facts.NextSequence(),
	}
	doc.Bindings.Writes = changeWrites(doc.TrustSequence, st.Fingerprint)
	for _, w := range f.Wanted {
		doc.Wanted = append(doc.Wanted, files.FileRef{Path: w.Path, SHA256: files.Digest(w.Data)})
	}
	out := &boundPlan{key: fk}
	for i, b := range f.binds {
		sub, sig, params, err := planOneBinding(ctx, f, b, in, fk, t)
		if err != nil {
			return nil, err
		}
		for _, s := range doc.Bindings.Subkeys {
			if s.Fingerprint == sub.Fingerprint {
				return nil, refused(ReasonBindingRefused, "the requests %s and %s are for one subkey", jsonset.EscapeExact(s.Request), jsonset.EscapeExact(sub.Request))
			}
		}
		sig.N = int64(i) + 1
		doc.Bindings.Subkeys = append(doc.Bindings.Subkeys, sub)
		doc.Signatures = append(doc.Signatures, sig)
		for suffix, data := range b.request.Files {
			doc.Inputs = append(doc.Inputs, files.FileRef{Path: requestPath(b.request.Stem, suffix), SHA256: files.Digest(data)})
		}
		out.params = append(out.params, params)
	}
	slices.SortFunc(doc.Inputs, func(x, y files.FileRef) int { return strings.Compare(x.Path, y.Path) })
	raw, err := canonjson.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("the plan cannot be written: %w", err)
	}
	if out.out, err = ReadPlanOut(raw); err != nil {
		return nil, err
	}
	return out, nil
}

// bindingKey reads the certificate of the adopted key against the digest that the newest record lists, and refuses a key that binds nothing at t: one
// that is revoked, one that has ended, and one with a signature that is not older than the ceremony.
func bindingKey(f *Found, t time.Time) (*openpgp.ForeignKey, error) {
	st := f.Key
	held, err := openpgp.ParseHeldDigest(st.CertificateSHA256)
	if err != nil {
		return nil, ownErr(err, "the digest that the record holds for the certificate is not in its form; nothing was written")
	}
	fk, err := openpgp.ReadForeignCertificate(st.Certificate, held)
	if err != nil {
		return nil, ownErr(err, "the certificate of the adopted key cannot be read again; nothing was written")
	}
	basis := fk.SigningBasis()
	switch {
	case st.Revoked || fk.Primary.Revoked || basis.Revoked:
		return nil, refused(ReasonKeyRevoked, "the adopted key is revoked, and a revoked key binds no subkey")
	case st.HasEnd && !st.End.After(t):
		return nil, refused(ReasonKeyExpired, "the adopted key ended on %s, and a key that has ended binds no subkey", timeText(st.End))
	case !t.After(basis.Newest) || t.Before(fk.Primary.Created):
		return nil, refused(ReasonTimeBeforeKey, "the ceremony time %s is not after the newest signature of the key (%s): run it a second later, or check the clock of this machine", timeText(t), timeText(basis.Newest))
	}
	return fk, nil
}

// planOneBinding holds one request to the checks of the hand-off contract and plans its binding.
func planOneBinding(ctx context.Context, f *Found, b bindWanted, in ChangeInputs, fk *openpgp.ForeignKey, t time.Time) (PlanSubkey, BindSignature, openpgp.AdoptedBindParams, error) {
	fail := func(err error) (PlanSubkey, BindSignature, openpgp.AdoptedBindParams, error) {
		return PlanSubkey{}, BindSignature{}, openpgp.AdoptedBindParams{}, err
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
		return fail(&RefusedError{Reasons: []string{ReasonRequestRefused, string(verdict.Code)},
			Msg: fmt.Sprintf("the request %s is refused (%s): %s; nothing was written", name, verdict.Code, verdict.Detail)})
	case !verdict.Accepted() || verdict.Subkey == nil || verdict.Evidence == nil:
		return fail(fmt.Errorf("the request %s passed no whole set of checks, and nothing was written", name))
	}
	proof, err := handoff.ReadProof(b.request.Files[handoff.FileProof])
	if err != nil {
		return fail(ownErr(err, "the proof of a request that was accepted cannot be read again; nothing was written"))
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
	sig := BindSignature{
		Kind: files.KindSubkeyBinding, Subject: stem, Key: f.Key.Fingerprint, SigType: sigTypeSubkeyBinding,
		NotBefore: timeText(t), NotAfter: timeText(pl.Ends), TBSSHA256: hex.EncodeToString(pl.Digest[:]),
	}
	return sub, sig, params, nil
}

// checkBindRequest runs the nine checks of the hand-off contract on a request, with the policy of the bundle, the wanted delegation and the adopted key
// as the one primary, at the time of the ceremony.
func checkBindRequest(ctx context.Context, s *wanted.Settings, b bindWanted, in ChangeInputs, fk *openpgp.ForeignKey, t time.Time) (handoff.Verdict, error) {
	primary, err := openpgp.AdoptedPrimaryKey(fk)
	if err != nil {
		return handoff.Verdict{}, err
	}
	policy := handoff.Policy{MinFirmware: s.Policy.MinFirmware, ValidityMonths: s.Policy.ValidityMonths}
	for _, store := range s.Policy.Stores {
		policy.Stores = append(policy.Stores, handoff.Store(store))
	}
	for _, p := range s.Policy.PINPolicy {
		policy.PINPolicies = append(policy.PINPolicies, handoff.PINPolicy(p))
	}
	d := b.delegation
	checker, err := handoff.New(handoff.Config{
		Policy:     policy,
		Delegation: &handoff.Delegation{Name: d.Name, Type: handoff.Type(d.Type), Root: d.Root, Capability: d.Capability},
		Adopted:    primary,
		Evidence:   in.Evidence,
		Now:        func() time.Time { return t },
	})
	if err != nil {
		return handoff.Verdict{}, err
	}
	return checker.Check(ctx, b.request)
}

// requestPath is the path in the bundle of a file of a request.
func requestPath(stem, suffix string) string {
	return "requests/" + stem + "/" + stem + "." + suffix
}
