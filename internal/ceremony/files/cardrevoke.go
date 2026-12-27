package files

import (
	"slices"

	"ritueel.id/ritueel/internal/strictjson"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the plan of the revocation of the subkeys of one lost day-to-day card: its member card_revocation, and the rules of its shape.

// The reasons of the revocation of a card.
const (
	CardReasonCompromised = "compromised"
	CardReasonSuperseded  = "superseded"
)

// SigTypeSubkeyRevocation is the type of the signature that revokes a subkey.
const SigTypeSubkeyRevocation = 0x28

// MainKeyObjectPrefix is the start of the object of a change that is about a main key: openpgp/<label>.
const MainKeyObjectPrefix = "openpgp/"

// CardRevocationPlan is the member card_revocation of a plan.
type CardRevocationPlan struct {
	// Card is the serial of the lost card, and Reason is compromised or superseded.
	Card   string `json:"card"`
	Reason string `json:"reason"`
	// Label, Fingerprint and CertificateSHA256 are the main key that bound the subkeys and revokes them.
	Label             string `json:"label"`
	Fingerprint       string `json:"fingerprint"`
	CertificateSHA256 string `json:"certificate_sha256"`
	// Published is the fingerprint of the published key of the trust set. It is Fingerprint when that key revokes.
	Published string `json:"published"`
	// RootCard is the root card that signs, when the published key revokes. Without it the adopted key revokes.
	RootCard *RootSigner `json:"root_card,omitempty"`
	// Subkeys are the subkeys in the order of the signatures.
	Subkeys []RevokedSubkey `json:"subkeys"`
	// Writes are the names of the files that a run writes beside the ceremony folder.
	Writes []string `json:"writes"`
}

// RevokedSubkey is one subkey that is revoked.
type RevokedSubkey struct {
	// Capability is sign or authenticate, and Delegation the name of the wanted delegation that the subkey was bound for.
	Capability  string `json:"capability"`
	Delegation  string `json:"delegation"`
	Fingerprint string `json:"fingerprint"`
}

// refuseCardRevocationOff refuses the member as one that the program does not know, while the switch is off.
func refuseCardRevocationOff(present bool) error {
	if !present || bornOn() {
		return nil
	}
	return strictjson.Unmarshal([]byte(`{"card_revocation":{}}`), &struct{}{}, strictjson.Options{MaxBytes: strictjson.DefaultMaxBytes})
}

// cardRevocationPlan holds a plan with card_revocation: its changes and signatures are those of its subkeys, in order.
func (c checker) cardRevocationPlan(data []byte, p *Plan) error {
	r := p.CardRevocation
	if err := c.refuseMembers(data, "is absent in the plan of a revocation of a card",
		"births", "requests", "adoption", "bindings", "card_setup", "encryption_key", "card_load", "card_adoption",
		"card_secrets_answer", "main_key_birth", "company_birth", "leaves_out", "inputs"); err != nil {
		return err
	}
	bad := func(member, format string, args ...any) error { return formatError(c.what, member, format, args...) }
	if p.Root == nil || p.TrustSequence == nil {
		return c.missing("root and trust_sequence")
	}
	for _, err := range []error{
		c.oneOf("card_revocation.reason", r.Reason, CardReasonCompromised, CardReasonSuperseded),
		c.label("card_revocation.label", r.Label),
		c.fingerprint("card_revocation.fingerprint", r.Fingerprint),
		c.fingerprint("card_revocation.published", r.Published),
		c.digest("card_revocation.certificate_sha256", r.CertificateSHA256, true),
		c.digest("last_record_sha256", p.LastRecordSHA256, true),
	} {
		if err != nil {
			return err
		}
	}
	switch {
	case wanted.SerialKey(r.Card) != r.Card || r.Card == "":
		return bad("card_revocation.card", "is not a serial of 1 to %d digits", wanted.MaxSerialDigits)
	case (r.RootCard != nil) != (r.Fingerprint == r.Published):
		return bad("card_revocation.root_card", "is there when the published key revokes, and only then")
	case len(r.Subkeys) == 0 || len(r.Subkeys) > wanted.MaxPersonalDelegations:
		return bad("card_revocation.subkeys", "has 1 to %d entries", wanted.MaxPersonalDelegations)
	case len(p.Applies) != len(r.Subkeys) || len(p.Signatures) != len(r.Subkeys):
		return bad("applies", "and signatures have one entry for each subkey")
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
			return bad("signatures", "lists for each subkey, in order, its revocation by the key of card_revocation")
		}
		if (s.Capability != "sign" && s.Capability != "authenticate") || wanted.ValidName(s.Delegation) != nil || !isHex(s.Fingerprint, 40) || seen[s.Fingerprint] {
			return bad("card_revocation.subkeys", "names each subkey once, with sign or authenticate and its delegation")
		}
		seen[s.Fingerprint] = true
	}
	if slices.Contains(r.Writes, "") || len(r.Writes) == 0 {
		return c.missing("card_revocation.writes")
	}
	return nil
}
