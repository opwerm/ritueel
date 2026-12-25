package handoff

import (
	"context"
	"fmt"

	"ritueel.id/ritueel/internal/openpgp"
)

// CheckCardKey runs checks 6 to 9 of the contract on the attestation of a subkey that a card has just made, before the key signs anything: the store is
// allowed by the policy, the attestation is valid, the attested key is the subkey's, and the rules of the policy and of the delegation hold. They are the
// checks that [Checker.Check] makes of a request of the store openpgp-card, with the same verifier and policy.
//
// The verdict is never accepted, because checks 1 to 5 need the request. The key passed only when the error is nil and check 9 passed.
func (c *Checker) CheckCardKey(ctx context.Context, sub *openpgp.Subkey, capability string, a CardAttestation) (Verdict, error) {
	v := newVerdict()
	if c == nil || c.s == nil || ctx == nil || sub == nil || sub.PublicKey() == nil {
		return v, fmt.Errorf("%w: no checker, no context or no subkey", ErrConfig)
	}
	evidence, err := CardEvidence(a, sub)
	if err != nil {
		return v, err
	}
	p := &Proof{Handoff: Version, Type: TypeOpenPGP, Store: StoreOpenPGPCard, Capabilities: []string{capability}, Evidence: evidence}
	req := &Request{Files: map[string][]byte{FileSubkey: sub.Packet()}}
	ev, err := c.s.checkStoreEvidenceKey(ctx, &v, req, p, sub.PublicKey(), c.s.clock)
	if err != nil || v.Refused() {
		return v, err
	}
	if fault := c.s.openpgpPolicyRules(sub, p, ev); fault != "" {
		v.fail(9, CodePolicy, fault)
		return v, nil
	}
	if !c.s.hasDelegation() {
		return v, fmt.Errorf("%w: a key of a card is checked under a delegation", ErrConfig)
	}
	v.pass(9)
	return v, nil
}
