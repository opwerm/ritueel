package files

import (
	"reflect"
	"slices"
	"strings"
)

// The record of a revoked company key while two or more keys stay, as during the overlap after a root key was added. Each
// key that stays signs the next root list (record 0007, rule 12), so the record has no one root: it leaves root out, and
// each signature names its key by the label (signers.go). One key that stays has the form of companyrevoke.go only.

// ListSignature is one signature of the new root list: the label of the key that made it, and its digest.
type ListSignature struct{ Label, SHA256 string }

// severalStay reports whether the record of a revoked company key is of the form for two or more keys that stay.
func (r *Record) severalStay() bool { return r.Root == nil && len(r.Signatures) > 1 }

// CompanyRevokeSignatures are the member signatures of the record, for two or more keys that stay, in label order.
func CompanyRevokeSignatures(made []ListSignature) []any {
	var out []any
	for i, s := range made {
		entry := CompanyRevokeSignature(s.SHA256)
		entry["n"], entry["key"] = int64(i+1), s.Label
		out = append(out, entry)
	}
	return out
}

// RootListSignatures are the signatures of such a record, and nil for another record.
func (r *Record) RootListSignatures() []ListSignature {
	if !r.RevokesCompanyKey() || !r.severalStay() {
		return nil
	}
	var out []ListSignature
	for _, e := range r.Signatures {
		m, _ := e.(map[string]any)
		digest, _ := m["signature_sha256"].(string)
		label, _ := SignerLabel(e)
		out = append(out, ListSignature{Label: label, SHA256: digest})
	}
	return out
}

// companyRevokeBySeveral holds such a record to what it says, and to nothing else.
func (c checker) companyRevokeBySeveral(r *Record) error {
	k := r.Revokes
	if r.Version != ExtendedVersion {
		return formatError(c.what, "version", "is 2 in a record that revokes a key of a company's root")
	}
	if r.CertificateOnly {
		return formatError(c.what, certificateOnlyMember, "is absent when two or more keys sign: this version adds no root key to a certificate root")
	}
	if err := c.digest("revokes.x509_spki_sha256", k.X509SPKISHA256, true); err != nil {
		return err
	}
	if err := c.digest("revokes.removal_sha256", k.RemovalSHA256, true); err != nil {
		return err
	}
	if len(r.Applied) != 1 || !reflect.DeepEqual(r.Applied[0], any(map[string]any{"change": ChangeRevokeCompanyKey, "object": "roots/" + k.Label})) {
		return formatError(c.what, "applied", "is one change %s of the key that revokes names", ChangeRevokeCompanyKey)
	}
	made := r.RootListSignatures()
	ok := reflect.DeepEqual(r.Signatures, CompanyRevokeSignatures(made))
	for i, s := range made {
		ok = ok && IsDigest(s.SHA256) && s.Label != "" && s.Label != k.Label && (i == 0 || made[i-1].Label < s.Label)
	}
	if !ok {
		return formatError(c.what, "signatures", "are those of the root list by each key that stays, in label order, with its label and its digest")
	}
	// A key that vouched has a CRL, and one that stays keeps it (docs/reference/crl.md). The vouches are not kept.
	var crls []string
	for _, s := range made {
		_, _, crl := CompanyVouchFiles("", s.Label)
		if lists(r.Artifacts, k.TrustSet+"/"+crl) {
			crls = append(crls, crl)
		}
	}
	outside := func(a FileRef) bool { return !strings.HasPrefix(a.Path, k.TrustSet+"/") }
	if slices.ContainsFunc(r.Artifacts, outside) || !companySetListed(r, crls...) {
		return formatError(c.what, "artifacts", "are the four files of the new trust set and the CRL of each key that stays and has one, and no other file")
	}
	return nil
}
