package files

import (
	"reflect"
	"slices"
	"strings"
)

// The record of the command revoke of a key of a company's root on a root card (record 0007, rules 11 to 13). It has
// no plan, no attempt and no journal, as the record of a person's revoked key has none. Each key that stays signs the
// next root list, and before it its own next CRL when it has one or certified anything (record 0006, rules 24 and 55).
// The record holds the digest of each signature.
//
// It is of version 2: the two members that name the X.509 half came after version 1 was fixed.

// ChangeRevokeCompanyKey is the one change of the record. Its object is roots/ and the label of the key.
const ChangeRevokeCompanyKey = "revoke-company-key"

// CompanyListSubject is the subject of the signature of the root list in that record.
const CompanyListSubject = "root-list"

// whyNoGPGHalf is the fault of a member of the GPG half in the record of a revoked key of a certificate root.
const whyNoGPGHalf = "is absent in the record of a certificate root: it is of a GPG release key"

// CRLFile is the name of the CRL of a root key in a trust set (docs/reference/crl.md).
func CRLFile(label string) string { return "crl-" + label + ".pem" }

// RevokesCompanyKey reports whether the record is that of a revoked key of a company's root.
func (r *Record) RevokesCompanyKey() bool {
	return r.Command == CommandRevoke && holdsChange(r.Applied, ChangeRevokeCompanyKey)
}

// ListSignature is what one key that stays signed at a revocation: the label of the key, the digest of its signature of
// the new root list, and that of its CRL, which is empty when it signed none.
type ListSignature struct{ Label, SHA256, CRL string }

// CompanyRevokeSignatures are the member signatures of the record: for each key, in label order, its CRL when it signed
// one, and then the root list. An entry names its key only when two or more keys signed: one key is the root of the
// record.
func CompanyRevokeSignatures(made ...ListSignature) []any {
	var out []any
	add := func(kind, subject, label, digest string) {
		entry := map[string]any{"n": int64(len(out) + 1), "kind": kind, "subject": subject, "signature_sha256": digest}
		if len(made) > 1 {
			entry["key"] = label
		}
		out = append(out, entry)
	}
	for _, s := range made {
		if s.CRL != "" {
			add(KindCRL, s.Label, s.Label, s.CRL)
		}
		add(KindRootList, CompanyListSubject, s.Label, s.SHA256)
	}
	return out
}

// RootListSignatures are what the keys that stay signed, one entry for each key, and nil for a record that revokes no
// key of a company.
func (r *Record) RootListSignatures() []ListSignature {
	if !r.RevokesCompanyKey() {
		return nil
	}
	var out []ListSignature
	crl := ""
	for _, e := range r.Signatures {
		m, _ := e.(map[string]any)
		digest, _ := m["signature_sha256"].(string)
		if m["kind"] == KindCRL {
			crl = digest
			continue
		}
		label, _ := SignerLabel(e)
		if r.Root != nil {
			label = r.Root.Label
		}
		out = append(out, ListSignature{Label: label, SHA256: digest, CRL: crl})
		crl = ""
	}
	return out
}

// companyRevokeRecord holds the record to what it says, and to nothing else. The members that no record of revoke has
// were refused before.
func (c checker) companyRevokeRecord(r *Record) error {
	k, root := r.Revokes, r.Root
	several := r.severalStay()
	switch {
	case r.Version != ExtendedVersion:
		return formatError(c.what, "version", "is 2 in a record that revokes a key of a company's root")
	case several && r.CertificateOnly:
		return formatError(c.what, certificateOnlyMember, "is absent when two or more keys sign: this version adds no root key to a certificate root")
	case several:
	case root == nil || root.Label == "" || root.X509 == "" || root.OpenPGP == "" && !r.CertificateOnly:
		return c.missing("root")
	case r.CertificateOnly && root.OpenPGP != "":
		return formatError(c.what, "root.openpgp", whyNoGPGHalf)
	case r.CertificateOnly && k.Fingerprint != "":
		return formatError(c.what, "revokes.fingerprint", whyNoGPGHalf)
	case r.CertificateOnly && k.RevocationSHA256 != "":
		return formatError(c.what, "revokes.revocation_sha256", whyNoGPGHalf)
	case root.Store != StorePIV || root.Copyable:
		return formatError(c.what, "root", "is the key that signed the root list: a key of the company on a PIV card")
	case root.Label == k.Label || root.X509 == k.X509SPKISHA256 || !r.CertificateOnly && root.OpenPGP == k.Fingerprint:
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
	made := r.RootListSignatures()
	ok := len(made) > 0 && (len(made) > 1) == several && reflect.DeepEqual(r.Signatures, CompanyRevokeSignatures(made...))
	for i, s := range made {
		ok = ok && IsDigest(s.SHA256) && (s.CRL == "" || IsDigest(s.CRL)) && s.Label != "" && s.Label != k.Label && (i == 0 || made[i-1].Label < s.Label)
	}
	switch {
	case !ok && several:
		return formatError(c.what, "signatures", "are, for each key that stays, in label order and with its label, that of its CRL when it signs one and then that of the root list, with their digests")
	case !ok:
		return formatError(c.what, "signatures", "are that of the CRL of its root, when it signs one, and then that of the root list, with their digests")
	}
	return c.companyRevokeFiles(r, made)
}

// companyRevokeFiles holds the artifacts to the files of the new trust set: those of every set, the CRL of each key that
// signed one, and the vouches of the keys that stay for one another, always the two of a pair.
func (c checker) companyRevokeFiles(r *Record, made []ListSignature) error {
	set := r.Revokes.TrustSet + "/"
	var more []string
	for _, by := range made {
		if by.CRL != "" {
			more = append(more, CRLFile(by.Label))
		}
		for _, of := range made {
			vouch, cross, _ := CompanyVouchFiles(of.Label, by.Label)
			if of != by && (lists(r.Artifacts, set+vouch) || lists(r.Artifacts, set+cross)) {
				more = append(more, vouch, cross)
			}
		}
	}
	outside := func(a FileRef) bool { return !strings.HasPrefix(a.Path, set) }
	if slices.ContainsFunc(r.Artifacts, outside) || !companySetListed(r, more...) {
		count := "four"
		if r.CertificateOnly {
			count = "three"
		}
		return formatError(c.what, "artifacts", "are the %s files of the new trust set, the CRL of each key that signed one and the vouches of the keys that stay for one another, and no other file", count)
	}
	return nil
}
