package files

import (
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/wanted"
)

// The formats of the yearly renewal: the change renew of "applies" and "applied", and the member renewal of a plan
// (docs/reference/ceremony-record.md, "A renewal"). No command makes a renewal yet: nothing writes these. The history
// judges a renewal of a person's bundle, and apply and close refuse a plan of one.

// ChangeRenew is the change that signs a signed thing again over the same key, with a later end. A ceremony that renews
// has this change and no other, one for each object.
const ChangeRenew = "renew"

// The objects of a change renew: delegations/<name>, <root>/encryption, roots/<label>, vouches/<file> and root-list.
const (
	renewRootPrefix  = "roots/"
	renewVouchPrefix = "vouches/"
	// RenewRootList is the object of the renewal of the root list.
	RenewRootList = "root-list"
)

// RenewalPlan is the member renewal of a plan.
type RenewalPlan struct {
	// PreviousSet is the trust set that the renewal starts from, trust/<n>-<8>.
	PreviousSet string `json:"previous_set"`
	// Items are the signed things that get a later end. The items of one object stand together, and the objects are in the
	// order of "applies".
	Items []RenewalItem `json:"items"`
	// Writes are the names of the files that a run writes beside the ceremony folder.
	Writes []string `json:"writes"`
	// The four that follow are in the plan of a renewal of a company's root and in no other, all four or none, and
	// with the item root-list: the serial of the new certificate, the name of the card file and the serial number of the root card that
	// signs, and the row of the bundle's keys on it.
	CertificateSerial string `json:"certificate_serial,omitempty"`
	Card              string `json:"card,omitempty"`
	CardSerial        string `json:"card_serial,omitempty"`
	Row               int64  `json:"row,omitempty"`
	// CertificateOnly is true in the plan of a renewal of a certificate root, which has no GPG release key, and stands with
	// the four. It is a member of version 2 of the plan.
	CertificateOnly bool `json:"certificate_only,omitempty"`
	// Cloud is in the plan of a renewal of a root in the cloud key service, with certificate_serial and in the place of the
	// card, its serial number and the row. It is a member of version 2 of the plan.
	Cloud *CloudRenewal `json:"cloud,omitempty"`
	// VouchesFor and CrossSerial stand together, in the plan of a renewal that vouches again for an added key
	// (renewal_vouch.go). They are members of version 2 of the plan.
	VouchesFor  string `json:"vouches_for,omitempty"`
	CrossSerial string `json:"cross_serial,omitempty"`
}

// RenewalItem is one signed thing: what it belongs to, the key that it is about, and its end before and after.
type RenewalItem struct {
	Object     string `json:"object"`
	Key        string `json:"key"`
	EndsBefore string `json:"ends_before"`
	Ends       string `json:"ends"`
}

// renewObject reports whether s is the object of a change renew.
func renewObject(s string) bool {
	if name, ok := strings.CutPrefix(s, bindObjectPrefix); ok {
		return wanted.ValidName(name) == nil
	}
	if label, ok := strings.CutPrefix(s, renewRootPrefix); ok {
		return (checker{}).label("object", label) == nil
	}
	if file, ok := strings.CutPrefix(s, renewVouchPrefix); ok {
		return !strings.Contains(file, "/") && fsx.CheckName(file) == nil
	}
	if root, ok := strings.CutSuffix(s, EncryptionObjectSuffix); ok {
		return wanted.ValidName(root) == nil
	}
	return s == RenewRootList
}

// renewalPlan holds a plan with renewal, or with a change renew. applies are the changes of the plan that renew: all of
// them, or those after the one that signs an intermediate.
func (c checker) renewalPlan(data []byte, p *Plan, applies []any) error {
	r := p.Renewal
	if r == nil {
		return c.missing("renewal")
	}
	if err := c.refuseMembers(data, "is absent in the plan of a renewal",
		"births", "adoption", "bindings", "card_setup", "encryption_key", "card_load", "card_adoption",
		"card_secrets_answer", "main_key_birth", "company_birth", "card_revocation"); err != nil {
		return err
	}
	bad := func(member, format string, args ...any) error { return formatError(c.what, member, format, args...) }
	switch {
	case p.Root == nil || p.Root.Label == "":
		return c.missing("root.label")
	case p.TrustSequence == nil:
		return c.missing("trust_sequence")
	}
	if err := c.digest("last_record_sha256", p.LastRecordSHA256, true); err != nil {
		return err
	}
	if n, ok := setNumber(r.PreviousSet); !ok || n >= *p.TrustSequence {
		return bad("renewal.previous_set", "is not trust/<n>-<8> with a number below trust_sequence")
	}
	if len(r.Items) == 0 {
		return c.missing("renewal.items")
	}
	seen := map[[2]string]bool{}
	var objects []string
	for _, item := range r.Items {
		if !renewObject(item.Object) {
			return bad("renewal.items.object", "is not delegations/<name>, <root>/encryption, roots/<label>, vouches/<file> or root-list")
		}
		for _, err := range []error{
			c.fingerprint("renewal.items.key", item.Key),
			c.time("renewal.items.ends_before", item.EndsBefore, true),
			c.time("renewal.items.ends", item.Ends, true),
		} {
			if err != nil {
				return err
			}
		}
		// Times of the one form that CheckTime takes are in the order of their texts.
		if item.Ends <= item.EndsBefore {
			return bad("renewal.items.ends", "is not after ends_before")
		}
		if id := [2]string{item.Object, item.Key}; seen[id] {
			return bad("renewal.items", "has an object and a key twice")
		} else {
			seen[id] = true
		}
		if len(objects) == 0 || objects[len(objects)-1] != item.Object {
			if slices.Contains(objects, item.Object) {
				return bad("renewal.items", "does not keep the items of one object together")
			}
			objects = append(objects, item.Object)
		}
	}
	if !slices.EqualFunc(applies, objects, func(e any, object string) bool {
		m, ok := e.(map[string]any)
		return ok && len(m) == 2 && m["change"] == ChangeRenew && m["object"] == object
	}) {
		return bad("applies", "is not one change %s for each object of renewal.items, in their order", ChangeRenew)
	}
	// a person's renewal may renew a root list too, and has none of the four
	if r.CertificateSerial != "" || r.Card != "" || r.CardSerial != "" || r.Row != 0 || r.CertificateOnly || r.Cloud != nil {
		if r.Cloud != nil {
			if err := c.cloudRenewal(r); err != nil {
				return err
			}
		}
		switch {
		case !slices.Contains(objects, RenewRootList):
			return bad("renewal", "has a member of the renewal of a company's root, and no item root-list")
		case !certificateSerial(r.CertificateSerial):
			return bad("renewal.certificate_serial", "is not the serial of a certificate in lower-case hexadecimal digits")
		case (r.Cloud != nil) != (p.Root.Store == StoreAWSKMS):
			return bad("root.store", "is %s exactly when the renewal says where the keys are in the cloud key service", StoreAWSKMS)
		case r.Cloud == nil && wanted.ValidName(r.Card) != nil:
			return bad("renewal.card", "is not the name of a card file")
		case r.Cloud == nil && (r.CardSerial == "" || wanted.SerialKey(r.CardSerial) != r.CardSerial):
			return bad("renewal.card_serial", "is not the serial number of a card")
		case r.Cloud == nil && (r.Row < 2 || r.Row > 6):
			return bad("renewal.row", "is not a row of 2 to 6")
		case r.CertificateOnly && (p.Root.OpenPGP != "" || slices.ContainsFunc(r.Items, func(i RenewalItem) bool { return !IsDigest(i.Key) })):
			return bad("renewal."+certificateOnlyMember, "is true, and the plan names an OpenPGP primary")
		}
	}
	if err := c.renewalVouch(data, p); err != nil {
		return err
	}
	if len(r.Writes) == 0 {
		return c.missing("renewal.writes")
	}
	for i, w := range r.Writes {
		if w == "" || slices.Contains(r.Writes[:i], w) {
			return bad("renewal.writes", "has an empty entry, or one twice")
		}
	}
	return nil
}

// renewalRecord holds a record with a change renew: all its changes are renew, each object once, and it has no member of
// another kind of ceremony. applied are the changes that renew, as in [checker.renewalPlan].
func (c checker) renewalRecord(data []byte, r *Record, applied []any) error {
	bad := func(member, format string, args ...any) error { return formatError(c.what, member, format, args...) }
	changes, err := (&Record{Applied: applied}).Changes()
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, ch := range changes {
		if ch.Change != ChangeRenew || !renewObject(ch.Object) || seen[ch.Object] {
			return bad("applied", "of a renewal holds the change %s only, each once for delegations/<name>, <root>/encryption, roots/<label>, vouches/<file> or root-list", ChangeRenew)
		}
		seen[ch.Object] = true
	}
	switch {
	case r.Command != CommandApply:
		return bad("command", "of a renewal is apply")
	case r.Outcome == OutcomeCompleted && r.TrustSequence < 2:
		return bad("trust_sequence", "of a completed renewal is at least 2: it follows a trust set")
	case r.BirthsSHA256 != "" && r.BirthsSHA256 != Digest(nil):
		return bad("births_sha256", "of a renewal is the digest of an empty journal: a renewal makes no key")
	}
	return c.refuseMembers(data, "is absent in the record of a renewal",
		"revocations", "card_adoption", "card_secrets_answer", "overlap_until", "revokes")
}
