package files

import (
	"reflect"
	"strings"
)

// The record of the command revoke of a key of a company's root on a root card (record 0007, rules 11 to 13). It has
// no plan, no attempt and no journal, as the record of a person's revoked key has none. The other key of the company
// makes the one signature, that of the next root list, and the record holds its digest.
//
// It is of version 2: the two members that name the X.509 half came after version 1 was fixed.

// ChangeRevokeCompanyKey is the one change of the record. Its object is roots/ and the label of the key.
const ChangeRevokeCompanyKey = "revoke-company-key"

// CompanyListSubject is the subject of the signature of the root list in that record.
const CompanyListSubject = "root-list"

// RevokesCompanyKey reports whether the record is that of a revoked key of a company's root.
func (r *Record) RevokesCompanyKey() bool {
	return r.Command == CommandRevoke && holdsChange(r.Applied, ChangeRevokeCompanyKey)
}

// needsVersion2 reports whether the record holds something that version 1 has no member for, so that its version does not
// follow from the word of its confirmation.
func (r *Record) needsVersion2() bool { return r.RevokesCompanyKey() }

// CompanyRevokeSignature is the entry of the root list in the member signatures of the record.
func CompanyRevokeSignature(digest string) map[string]any {
	return map[string]any{"n": int64(1), "kind": KindRootList, "subject": CompanyListSubject, "signature_sha256": digest}
}

// RootListSignature is the digest of the one signature of the record of a revoked company key, and "" for another
// record.
func (r *Record) RootListSignature() string {
	if !r.RevokesCompanyKey() || len(r.Signatures) != 1 {
		return ""
	}
	m, _ := r.Signatures[0].(map[string]any)
	digest, _ := m["signature_sha256"].(string)
	return digest
}

// companyRevokeRecord holds the record to what it says, and to nothing else. The members that no record of revoke has
// were refused before.
func (c checker) companyRevokeRecord(r *Record) error {
	k, root := r.Revokes, r.Root
	switch {
	case r.Version != WindowRecordVersion:
		return formatError(c.what, "version", "is 2 in a record that revokes a key of a company's root")
	case root == nil || root.Label == "" || root.X509 == "" || root.OpenPGP == "":
		return c.missing("root")
	case root.Store != StorePIV || root.Copyable:
		return formatError(c.what, "root", "is the key that signed the root list: a key of the company on a PIV card")
	case root.Label == k.Label || root.X509 == k.X509SPKISHA256 || root.OpenPGP == k.Fingerprint:
		return formatError(c.what, "root", "is the key that is revoked, and the other key signs the list that takes it out")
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
	if digest := r.RootListSignature(); !IsDigest(digest) || !reflect.DeepEqual(r.Signatures[0], any(CompanyRevokeSignature(digest))) {
		return formatError(c.what, "signatures", "is the one signature of the root list, with its digest")
	}
	if len(r.Artifacts) != 4 || !companySetListed(r) || !strings.HasPrefix(r.Artifacts[0].Path, k.TrustSet+"/") {
		return formatError(c.what, "artifacts", "are the four files of the new trust set, and no other file")
	}
	return nil
}
