package files

import (
	"strconv"
	"strings"
)

// The record of the command revoke of a main key of a person: one that was born on a root card (record 0008, rule 31), or
// the one that the person brought along (rule 23 of it). It has no plan, no attempt, no journal and no wanted file: it
// signs nothing. It lists the files of the trust set that it writes, which is the set before it and the revocation made
// at the birth or at the adoption.

const (
	// CommandRevoke is the command of the record.
	CommandRevoke = "revoke"
	// ChangeRevokeMainKey is its one change. Its object is openpgp/ and the label of the key.
	ChangeRevokeMainKey = "revoke-main-key"
)

// RevokedKey is "revokes" of a record of the command revoke.
type RevokedKey struct {
	// Label and Fingerprint are of the key that is revoked. A key of a certificate root has no Fingerprint, and then the
	// record says certificate_only.
	Label       string `json:"label"`
	Fingerprint string `json:"fingerprint,omitempty"`
	// X509SPKISHA256 is the pin of the key's X.509 half, and RemovalSHA256 the digest of the removal authorisation that
	// the new root list carries, as removal_sha256 of its root.json holds it. Both are only in the record of a key of a
	// company's root.
	X509SPKISHA256 string `json:"x509_spki_sha256,omitempty"`
	RemovalSHA256  string `json:"removal_sha256,omitempty"`
	// Reason is compromised or superseded.
	Reason string `json:"reason"`
	// RevocationSHA256 is the digest of the revocation packet that was used, as revocations of the key's root.json
	// holds it for the reason. It is absent where Fingerprint is.
	RevocationSHA256 string `json:"revocation_sha256,omitempty"`
	// BaseSet is the trust set before, and TrustSet the one that the record lists, each as trust/<n>-<8>.
	BaseSet  string `json:"base_set"`
	TrustSet string `json:"trust_set"`
}

// commands are the words of the member command that this version reads.
func commands() []string { return []string{CommandApply, CommandClose, CommandRevoke} }

// revokeRecord holds a record of the command revoke to what such a record says, and to nothing else.
func (c checker) revokeRecord(r *Record) error {
	company := r.RevokesCompanyKey()
	for _, m := range []struct {
		name    string
		present bool
	}{
		{"arguments", r.Arguments != nil}, {"plan_sha256", r.PlanSHA256 != ""}, {"root_reason", r.RootReason != ""},
		{"slot_map_version", r.SlotMapVersion != 0}, {"wanted", r.Wanted != nil}, {"left_out", r.LeftOut != nil},
		{"signatures", r.Signatures != nil && !company}, {"advisory_review", r.AdvisoryReview != nil}, {"declined", r.Declined != nil},
		{"closes", r.Closes != nil}, {"card_adoption", r.CardAdoption != nil}, {"overlap_until", r.OverlapUntil != ""},
	} {
		if m.present {
			return formatError(c.what, m.name, "is absent in a record of revoke")
		}
	}
	k := r.Revokes
	switch {
	case r.Outcome != OutcomeCompleted:
		return formatError(c.what, "outcome", "a record of revoke has the outcome completed")
	case k == nil:
		return c.missing("revokes")
	case r.PrevRecordSHA256 == "":
		return c.missing("prev_record_sha256")
	case r.TrustSequence < 2:
		return formatError(c.what, "trust_sequence", "is the number of the new trust set, which follows another one")
	case company: // companyRevokeRecord holds the root and the two members of the X.509 half
	case k.X509SPKISHA256 != "":
		return formatError(c.what, "revokes.x509_spki_sha256", "is only in a record that revokes a key of a company's root")
	case k.RemovalSHA256 != "":
		return formatError(c.what, "revokes.removal_sha256", "is only in a record that revokes a key of a company's root")
	case r.Root == nil || r.Root.Label == "" || r.Root.OpenPGP == "":
		return c.missing("root")
	case r.Root.X509 != "" || (!publishedRoot(r.Root) && !onlyRoot(r.Root, k)):
		return formatError(c.what, "root", "is the published key, a key on a PIV card with no X.509 key, or the revoked key itself, in its key file")
	}
	if err := c.label("revokes.label", k.Label); err != nil {
		return err
	}
	gpg := !company || !r.CertificateOnly // companyRevokeRecord refuses the two members of the GPG half of a certificate root
	if gpg && !isHex(k.Fingerprint, 40) {
		return formatError(c.what, "revokes.fingerprint", "is not an OpenPGP fingerprint of 40 lower-case hexadecimal characters")
	}
	if err := c.oneOf("revokes.reason", k.Reason, ReasonCompromised, ReasonSuperseded); err != nil {
		return err
	}
	if err := c.digest("revokes.revocation_sha256", k.RevocationSHA256, gpg); err != nil {
		return err
	}
	base, ok1 := setNumber(k.BaseSet)
	next, ok2 := setNumber(k.TrustSet)
	if !ok1 || !ok2 || next != r.TrustSequence || base >= next {
		return formatError(c.what, "revokes", "base_set and trust_set are not trust/<n>-<8> with the number of the new set after that of the set before")
	}
	if company {
		return c.companyRevokeRecord(r)
	}
	changes, err := r.Changes()
	if err != nil {
		return err
	}
	if len(changes) != 1 || changes[0] != (AppliedChange{Change: ChangeRevokeMainKey, Object: "openpgp/" + k.Label}) {
		return formatError(c.what, "applied", "is one change %s of the key that revokes names", ChangeRevokeMainKey)
	}
	if len(r.Artifacts) == 0 {
		return formatError(c.what, "artifacts", "lists the files of the new trust set")
	}
	for _, a := range r.Artifacts {
		if !strings.HasPrefix(a.Path, k.TrustSet+"/") {
			return formatError(c.what, "artifacts", "lists a file that is not of the new trust set: a revocation writes no other file")
		}
	}
	return nil
}

// publishedRoot is the root of a bundle with several keys: the published key, on a root card.
func publishedRoot(root *PlanRoot) bool { return root.Store == StorePIV && !root.Copyable }

// onlyRoot is the root of a bundle that holds only the key that a person brought along: that key, which is the revoked one.
func onlyRoot(root *PlanRoot, k *RevokedKey) bool {
	return root.Store == StoreSoftware && root.Copyable && root.Label == k.Label && root.OpenPGP == k.Fingerprint
}

// setNumber is the trust number of the folder trust/<n>-<8 lower-case hexadecimal characters>.
func setNumber(dir string) (int64, bool) {
	name, ok := strings.CutPrefix(dir, "trust/")
	digits, digest, found := strings.Cut(name, "-")
	n, err := strconv.ParseInt(digits, 10, 64)
	return n, ok && found && err == nil && n >= 1 && strconv.FormatInt(n, 10) == digits && isHex(digest, 8)
}
