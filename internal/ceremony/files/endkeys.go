package files

import (
	"slices"

	"ritueel.id/ritueel/internal/wanted"
)

// This file is the plan that adds and ends day-to-day keys which the person named one by one (record 0021, rules 11 to
// 13): its member subkey_changes, and what this plan and that of a lost card have in common.

// MaxNamedKeys is the most subkeys that one plan adds, and the most that it ends. A certificate holds no more.
const MaxNamedKeys = 64

// SubkeyChangesPlan is the member subkey_changes of a plan. It holds names of the bundle and fingerprints, and no serial
// of a day-to-day card. It adds a key, or ends one, or both.
type SubkeyChangesPlan struct {
	// Label, Fingerprint and CertificateSHA256 are the main key that the subkeys belong to and that ends them.
	Label             string `json:"label"`
	Fingerprint       string `json:"fingerprint"`
	CertificateSHA256 string `json:"certificate_sha256"`
	// Published is the fingerprint of the published key of the trust set. It is Fingerprint when the keys are its own.
	Published string `json:"published"`
	// RootCard is the root card that signs, when the published key ends a key. Without it the adopted key signs, or
	// nothing is signed.
	RootCard *RootSigner `json:"root_card,omitempty"`
	// Added are the subkeys that a copy elsewhere had, in the order in which they go into the certificate. The main key
	// bound them before, so none has a signature here.
	Added []AddedKey `json:"added,omitempty"`
	// Ended are the subkeys that end, in the order of the signatures. One may be of Added.
	Ended []EndedKey `json:"ended,omitempty"`
	// LeavesWithout are the capabilities for which the main key has no valid subkey after the ceremony, of those that
	// the ended subkeys had: the person ends the last one.
	LeavesWithout []string `json:"leaves_without,omitempty"`
	// Writes are the names of the files that a run writes beside the ceremony folder.
	Writes []string `json:"writes"`
}

// AddedKey is one subkey that is added. The person said that they made it.
type AddedKey struct {
	Fingerprint string `json:"fingerprint"`
	// Capabilities are what the subkey may do, in the order of [endedCapabilities]. It is absent when its binding says nothing.
	Capabilities []string `json:"capabilities,omitempty"`
	// Ends is the time when the subkey ends by itself, absent when its binding says none. Revoked is true when the main
	// key ended the subkey already, in what the copy had.
	Ends    string `json:"ends,omitempty"`
	Revoked bool   `json:"revoked,omitempty"`
	// PacketsSHA256 is the digest of the bytes that go into the certificate: the subkey and the signatures of the main
	// key on it.
	PacketsSHA256 string `json:"packets_sha256"`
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

// SubkeyRevocations is what a plan says that changes the subkeys of one main key, whether they are those of a lost card
// or were named one by one. The run, its close and the history read it, so that both kinds go one way.
type SubkeyRevocations struct {
	Label, Fingerprint, CertificateSHA256, Published string
	// RootCard is the root card that signs, nil when no card does, and DayCard the serial of the lost card, or "".
	RootCard *RootSigner
	DayCard  string
	// Added are the subkeys that go in before the others are revoked.
	Added   []SubkeyAdded
	Subkeys []SubkeyRevoked
	Writes  []string
}

// SubkeyAdded is one subkey that is added, with the digest of its packets.
type SubkeyAdded struct {
	Fingerprint, PacketsSHA256 string
}

// SubkeyRevoked is one subkey of [SubkeyRevocations]. Delegation is "" when none is known.
type SubkeyRevoked struct {
	Fingerprint, Reason, Delegation string
}

// Changes are the entries of "applies" of the plan and of "applied" of its record: the added subkeys come first.
func (r *SubkeyRevocations) Changes() []AppliedChange {
	object := MainKeyObjectPrefix + r.Label
	return append(slices.Repeat([]AppliedChange{{Change: ChangeAddSubkey, Object: object}}, len(r.Added)),
		slices.Repeat([]AppliedChange{{Change: ChangeRevokeSubkey, Object: object}}, len(r.Subkeys))...)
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
func (r *SubkeyChangesPlan) Revocations() *SubkeyRevocations {
	if r == nil {
		return nil
	}
	out := &SubkeyRevocations{Label: r.Label, Fingerprint: r.Fingerprint, CertificateSHA256: r.CertificateSHA256, Published: r.Published,
		RootCard: r.RootCard, Writes: r.Writes}
	for _, s := range r.Added {
		out.Added = append(out.Added, SubkeyAdded{Fingerprint: s.Fingerprint, PacketsSHA256: s.PacketsSHA256})
	}
	for _, s := range r.Ended {
		out.Subkeys = append(out.Subkeys, SubkeyRevoked{Fingerprint: s.Fingerprint, Reason: s.Reason, Delegation: s.Delegation})
	}
	return out
}

// ChangesSubkeys is what the plan says about the subkeys that it adds and revokes, nil for a plan of another kind.
func (p *Plan) ChangesSubkeys() *SubkeyRevocations {
	if r := p.CardRevocation.Revocations(); r != nil {
		return r
	}
	return p.SubkeyChanges.Revocations()
}

// subkeyRevocations holds what the plans of both kinds say in the same way: the main key, its certificate and its root
// card, one change for each subkey, and for each that is revoked, in order, one signature. member is the name of the
// member of the kind, and list that of its list of revoked subkeys.
func (c checker) subkeyRevocations(data []byte, p *Plan, member, list, kind string, most int) error {
	if err := c.refuseMembers(data, "is absent in the plan of "+kind,
		"births", "requests", "adoption", "bindings", "card_setup", "encryption_key", "card_load", "card_adoption",
		"card_secrets_answer", "main_key_birth", "company_birth", "leaves_out", "inputs"); err != nil {
		return err
	}
	bad := func(member, format string, args ...any) error { return formatError(c.what, member, format, args...) }
	if p.Root == nil || p.TrustSequence == nil {
		return c.missing("root and trust_sequence")
	}
	r := p.ChangesSubkeys()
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
	wants := r.Changes()
	switch {
	case len(wants) == 0 || len(r.Subkeys) > most:
		return bad(member+"."+list, "has 1 to %d entries", most)
	case r.RootCard == nil && r.Fingerprint == r.Published && len(r.Subkeys) > 0:
		return bad(member+".root_card", "is missing, and the published key revokes on its root card")
	case r.RootCard != nil && len(r.Subkeys) == 0:
		return bad(member+".root_card", "is there, and no subkey is revoked")
	case len(p.Applies) != len(wants) || len(p.Signatures) != len(r.Subkeys):
		return bad("applies", "has one entry for each subkey, and signatures one for each that is revoked")
	case slices.Contains(r.Writes, "") || len(r.Writes) == 0:
		return c.missing(member + ".writes")
	}
	for i, want := range wants {
		change, _ := p.Applies[i].(map[string]any)
		if len(change) != 2 || change["change"] != want.Change || change["object"] != want.Object {
			return bad("applies", "holds one change %s of %s for the subkey", want.Change, want.Object)
		}
	}
	seen := map[string]bool{}
	for i, s := range r.Subkeys {
		sig, _ := p.Signatures[i].(map[string]any)
		tbs, _ := sig["tbs_sha256"].(string)
		if sig["n"] != int64(i)+1 || sig["kind"] != KindSubkeyRevocation || sig["subject"] != s.Fingerprint || sig["key"] != r.Fingerprint ||
			sig["sig_type"] != int64(SigTypeSubkeyRevocation) || !IsDigest(tbs) {
			return bad("signatures", "lists for each subkey, in order, its revocation by the key of %s", member)
		}
		if !isHex(s.Fingerprint, 40) || seen[s.Fingerprint] {
			return bad(member+"."+list, "names each subkey once, by its fingerprint")
		}
		seen[s.Fingerprint] = true
	}
	return nil
}

// subkeyChangesPlan holds a plan with subkey_changes.
func (c checker) subkeyChangesPlan(data []byte, p *Plan) error {
	if p.SubkeyChanges == nil {
		return c.missing("subkey_changes")
	}
	if err := c.subkeyRevocations(data, p, "subkey_changes", "ended", "the change of day-to-day keys", MaxNamedKeys); err != nil {
		return err
	}
	bad := func(member, format string, args ...any) error {
		return formatError(c.what, "subkey_changes."+member, format, args...)
	}
	r := p.SubkeyChanges
	revoked, err := c.addedKeys(r.Added)
	if err != nil {
		return err
	}
	had := map[string]bool{}
	for _, s := range r.Ended {
		switch {
		case s.Reason != CardReasonCompromised && s.Reason != CardReasonSuperseded:
			return bad("ended", "has a reason that is not %s or %s", CardReasonCompromised, CardReasonSuperseded)
		case !inOrderOf(endedCapabilities, s.Capabilities):
			return bad("ended", whyCapabilities)
		case s.Delegation != "" && wanted.ValidName(s.Delegation) != nil:
			return bad("ended", "has a delegation that is not a name")
		case s.Card != "" && (wanted.ValidName(s.Card) != nil || s.Delegation == ""):
			return bad("ended", "has a card that is not a name, or that no delegation names")
		case revoked[s.Fingerprint]:
			return bad("ended", "names a subkey that is added as one that ended already")
		}
		for _, what := range s.Capabilities {
			had[what] = true
		}
	}
	if !inOrderOf(endedCapabilities[1:], r.LeavesWithout) || slices.ContainsFunc(r.LeavesWithout, func(what string) bool { return !had[what] }) {
		return bad("leaves_without", "is not some of sign, encrypt and authenticate that the ended subkeys had, each once and in this order")
	}
	return nil
}

const whyCapabilities = "has capabilities that are not some of certify, sign, encrypt and authenticate, each once and in this order"

// addedKeys holds the entries of added, and says which of them ended already.
func (c checker) addedKeys(added []AddedKey) (map[string]bool, error) {
	bad := func(why string) (map[string]bool, error) {
		return nil, formatError(c.what, "subkey_changes.added", "%s", why)
	}
	if len(added) > MaxNamedKeys {
		return bad("has too many entries")
	}
	revoked := map[string]bool{}
	for _, s := range added {
		_, seen := revoked[s.Fingerprint]
		switch {
		case !isHex(s.Fingerprint, 40) || seen:
			return bad("names each subkey once, by its fingerprint")
		case !inOrderOf(endedCapabilities, s.Capabilities):
			return bad(whyCapabilities)
		case s.Ends != "" && CheckTime(s.Ends) != nil:
			return bad("has an end that is not a time")
		case !IsDigest(s.PacketsSHA256):
			return bad("has no digest of the packets")
		}
		revoked[s.Fingerprint] = s.Revoked
	}
	return revoked, nil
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
