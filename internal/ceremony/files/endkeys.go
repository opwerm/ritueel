package files

import (
	"slices"

	"ritueel.id/ritueel/internal/wanted"
)

// This file is the plan that ends day-to-day keys which the person named one by one (record 0021, rules 11 and 12): its
// member ended_keys, and what this plan and that of a lost card have in common.

// MaxEndedKeys is the most subkeys that one plan ends. A certificate holds no more.
const MaxEndedKeys = 64

// EndedKeysPlan is the member ended_keys of a plan. It holds names of the bundle and fingerprints, and no serial of a
// day-to-day card.
type EndedKeysPlan struct {
	// Label, Fingerprint and CertificateSHA256 are the main key that the subkeys belong to and that ends them.
	Label             string `json:"label"`
	Fingerprint       string `json:"fingerprint"`
	CertificateSHA256 string `json:"certificate_sha256"`
	// Published is the fingerprint of the published key of the trust set. It is Fingerprint when that key signs.
	Published string `json:"published"`
	// RootCard is the root card that signs, when the published key does. Without it the adopted key signs.
	RootCard *RootSigner `json:"root_card,omitempty"`
	// Subkeys are the subkeys in the order of the signatures.
	Subkeys []EndedKey `json:"subkeys"`
	// LeavesWithout are the capabilities for which the main key has no valid subkey after the ceremony, of those that
	// the subkeys had: the person ends the last one.
	LeavesWithout []string `json:"leaves_without,omitempty"`
	// Writes are the names of the files that a run writes beside the ceremony folder.
	Writes []string `json:"writes"`
}

// EndedKey is one subkey that is ended.
type EndedKey struct {
	Fingerprint string `json:"fingerprint"`
	// Reason is compromised or superseded.
	Reason string `json:"reason"`
	// Capabilities are what the subkey may do, in the order of [endedCapabilities]. It is absent when its binding says nothing.
	Capabilities []string `json:"capabilities,omitempty"`
	// Delegation is the name of the wanted delegation that the subkey was bound for, and Card the name that the card file had
	// then. Both are absent for a subkey that no ceremony of the bundle made.
	Delegation string `json:"delegation,omitempty"`
	Card       string `json:"card,omitempty"`
}

// endedCapabilities are the words for what a subkey may do, in their order.
var endedCapabilities = []string{"certify", "sign", "encrypt", "authenticate"}

// SubkeyRevocations is what a plan says that revokes subkeys, whether they are those of a lost card or were named one by
// one. The run, its close and the history read it, so that both kinds go one way.
type SubkeyRevocations struct {
	Label, Fingerprint, CertificateSHA256, Published string
	// RootCard is the root card that signs, nil when the adopted key signs, and DayCard the serial of the lost card, or "".
	RootCard *RootSigner
	DayCard  string
	Subkeys  []SubkeyRevoked
	Writes   []string
}

// SubkeyRevoked is one subkey of [SubkeyRevocations]. Delegation is "" when none is known.
type SubkeyRevoked struct {
	Fingerprint, Reason, Delegation string
}

// Revocations is what the member says, in the common form.
func (r *CardRevocationPlan) Revocations() *SubkeyRevocations {
	if r == nil {
		return nil
	}
	out := &SubkeyRevocations{Label: r.Label, Fingerprint: r.Fingerprint, CertificateSHA256: r.CertificateSHA256, Published: r.Published,
		RootCard: r.RootCard, DayCard: r.Card, Writes: r.Writes}
	for _, s := range r.Subkeys {
		out.Subkeys = append(out.Subkeys, SubkeyRevoked{Fingerprint: s.Fingerprint, Reason: r.Reason, Delegation: s.Delegation})
	}
	return out
}

// Revocations is what the member says, in the common form.
func (r *EndedKeysPlan) Revocations() *SubkeyRevocations {
	if r == nil {
		return nil
	}
	out := &SubkeyRevocations{Label: r.Label, Fingerprint: r.Fingerprint, CertificateSHA256: r.CertificateSHA256, Published: r.Published,
		RootCard: r.RootCard, Writes: r.Writes}
	for _, s := range r.Subkeys {
		out.Subkeys = append(out.Subkeys, SubkeyRevoked{Fingerprint: s.Fingerprint, Reason: s.Reason, Delegation: s.Delegation})
	}
	return out
}

// RevokesSubkeys is what the plan says about the subkeys that it revokes, nil for a plan of another kind.
func (p *Plan) RevokesSubkeys() *SubkeyRevocations {
	if r := p.CardRevocation.Revocations(); r != nil {
		return r
	}
	return p.EndedKeys.Revocations()
}

// subkeyRevocations holds what the plans of both kinds say in the same way: the main key, its certificate and its root
// card, and for each subkey, in order, one change and one signature. member is the name of the member of the kind.
func (c checker) subkeyRevocations(data []byte, p *Plan, member, kind string, most int) error {
	if err := c.refuseMembers(data, "is absent in the plan of "+kind,
		"births", "requests", "adoption", "bindings", "card_setup", "encryption_key", "card_load", "card_adoption",
		"card_secrets_answer", "main_key_birth", "company_birth", "leaves_out", "inputs"); err != nil {
		return err
	}
	bad := func(member, format string, args ...any) error { return formatError(c.what, member, format, args...) }
	if p.Root == nil || p.TrustSequence == nil {
		return c.missing("root and trust_sequence")
	}
	r := p.RevokesSubkeys()
	for _, err := range []error{
		c.label(member+".label", r.Label),
		c.fingerprint(member+".fingerprint", r.Fingerprint),
		c.fingerprint(member+".published", r.Published),
		c.digest(member+".certificate_sha256", r.CertificateSHA256, true),
		c.digest("last_record_sha256", p.LastRecordSHA256, true),
	} {
		if err != nil {
			return err
		}
	}
	switch {
	case (r.RootCard != nil) != (r.Fingerprint == r.Published):
		return bad(member+".root_card", "is there when the published key revokes, and only then")
	case len(r.Subkeys) == 0 || len(r.Subkeys) > most:
		return bad(member+".subkeys", "has 1 to %d entries", most)
	case len(p.Applies) != len(r.Subkeys) || len(p.Signatures) != len(r.Subkeys):
		return bad("applies", "and signatures have one entry for each subkey")
	case slices.Contains(r.Writes, "") || len(r.Writes) == 0:
		return c.missing(member + ".writes")
	}
	seen := map[string]bool{}
	for i, s := range r.Subkeys {
		change, _ := p.Applies[i].(map[string]any)
		if len(change) != 2 || change["change"] != ChangeRevokeSubkey || change["object"] != MainKeyObjectPrefix+r.Label {
			return bad("applies", "holds one change %s of %s%s for each subkey", ChangeRevokeSubkey, MainKeyObjectPrefix, r.Label)
		}
		sig, _ := p.Signatures[i].(map[string]any)
		tbs, _ := sig["tbs_sha256"].(string)
		if sig["n"] != int64(i)+1 || sig["kind"] != KindSubkeyRevocation || sig["subject"] != s.Fingerprint || sig["key"] != r.Fingerprint ||
			sig["sig_type"] != int64(SigTypeSubkeyRevocation) || !IsDigest(tbs) {
			return bad("signatures", "lists for each subkey, in order, its revocation by the key of %s", member)
		}
		if !isHex(s.Fingerprint, 40) || seen[s.Fingerprint] {
			return bad(member+".subkeys", "names each subkey once, by its fingerprint")
		}
		seen[s.Fingerprint] = true
	}
	return nil
}

// endedKeysPlan holds a plan with ended_keys.
func (c checker) endedKeysPlan(data []byte, p *Plan) error {
	if err := c.subkeyRevocations(data, p, "ended_keys", "the end of day-to-day keys", MaxEndedKeys); err != nil {
		return err
	}
	bad := func(member, format string, args ...any) error {
		return formatError(c.what, "ended_keys."+member, format, args...)
	}
	r := p.EndedKeys
	had := map[string]bool{}
	for _, s := range r.Subkeys {
		switch {
		case s.Reason != CardReasonCompromised && s.Reason != CardReasonSuperseded:
			return bad("subkeys", "has a reason that is not %s or %s", CardReasonCompromised, CardReasonSuperseded)
		case !inOrderOf(endedCapabilities, s.Capabilities):
			return bad("subkeys", "has capabilities that are not some of certify, sign, encrypt and authenticate, each once and in this order")
		case s.Delegation != "" && wanted.ValidName(s.Delegation) != nil:
			return bad("subkeys", "has a delegation that is not a name")
		case s.Card != "" && (wanted.ValidName(s.Card) != nil || s.Delegation == ""):
			return bad("subkeys", "has a card that is not a name, or that no delegation names")
		}
		for _, what := range s.Capabilities {
			had[what] = true
		}
	}
	if !inOrderOf(endedCapabilities[1:], r.LeavesWithout) || slices.ContainsFunc(r.LeavesWithout, func(what string) bool { return !had[what] }) {
		return bad("leaves_without", "is not some of sign, encrypt and authenticate that the subkeys had, each once and in this order")
	}
	return nil
}

// inOrderOf reports whether the words are some of all, each once and in the order of all.
func inOrderOf(all, words []string) bool {
	next := 0
	for _, w := range words {
		i := slices.Index(all[next:], w)
		if i < 0 {
			return false
		}
		next += i + 1
	}
	return true
}
