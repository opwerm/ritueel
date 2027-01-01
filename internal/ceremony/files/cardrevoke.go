package files

import "ritueel.id/ritueel/internal/wanted"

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
	// RootCard is the root card that signs, when the published key revokes, or the older one that a new pair replaces. Without it the adopted
	// key revokes.
	RootCard *RootSigner `json:"root_card,omitempty"`
	// Subkeys are the subkeys in the order of the signatures.
	Subkeys []RevokedSubkey `json:"subkeys"`
	// Writes are the names of the files that a run writes beside the ceremony folder.
	Writes []string `json:"writes"`
}

// byReplacedKey reports whether the key that revokes is on a root card and is not the published key: a new pair of main keys replaces it (record 0035).
// Version 0.2.0 knows no such plan, so it is one of version 2.
func (r *CardRevocationPlan) byReplacedKey() bool {
	return r != nil && r.RootCard != nil && r.Fingerprint != r.Published
}

// RevokedSubkey is one subkey that is revoked.
type RevokedSubkey struct {
	// Capability is sign or authenticate, and Delegation the name of the wanted delegation that the subkey was bound for.
	Capability  string `json:"capability"`
	Delegation  string `json:"delegation"`
	Fingerprint string `json:"fingerprint"`
}

// cardRevocationPlan holds a plan with card_revocation: its changes and signatures are those of its subkeys, in order.
func (c checker) cardRevocationPlan(data []byte, p *Plan) error {
	r := p.CardRevocation
	if err := c.subkeyRevocations(data, p, "card_revocation", "subkeys", "a revocation of a card", wanted.MaxPersonalDelegations); err != nil {
		return err
	}
	if err := c.oneOf("card_revocation.reason", r.Reason, CardReasonCompromised, CardReasonSuperseded); err != nil {
		return err
	}
	if wanted.SerialKey(r.Card) != r.Card || r.Card == "" {
		return formatError(c.what, "card_revocation.card", "is not a serial of 1 to %d digits", wanted.MaxSerialDigits)
	}
	for _, s := range r.Subkeys {
		if (s.Capability != "sign" && s.Capability != "authenticate") || wanted.ValidName(s.Delegation) != nil {
			return formatError(c.what, "card_revocation.subkeys", "names each subkey with sign or authenticate and its delegation")
		}
	}
	return nil
}
