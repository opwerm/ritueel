package ceremony

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"slices"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/jws"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/rootlist"
	"ritueel.id/ritueel/internal/trustset"
)

// This file judges the artifacts of a ceremony that ends a root key by code that did not make them (record 0005,
// rule 12). It reads the bytes that will be written and the previous trust set, and calls no builder.

// judgeCompanyRetire judges the files of made against in: the key of in.Label is gone from the list, the CA bundle and
// the keyring; at least one key stays; every key that stays is as it was, byte for byte; the list names no removal; and
// a host that holds only the previous list takes the new one, which every key of the previous list signed.
func judgeCompanyRetire(in CompanyRetireIn, made *CompanyMade) error {
	bad := func(member, format string, args ...any) error {
		return artifactErr("ended root key", member, format, args...)
	}
	set := map[string][]byte{}
	for _, f := range made.Files {
		name, ok := bytes.CutPrefix([]byte(f.Path), []byte(made.SetDir+"/"))
		if !ok {
			return bad("files", "hold one that is not in the trust set")
		}
		set[string(name)] = f.Data
	}
	if len(set) != len(made.Files) || len(made.Outside) != 0 {
		return bad("files", "hold one twice, or a file for the folder apart: the end of a key makes no revocation and no removal")
	}
	old, err := readCompanySet(in)
	if err != nil {
		return err
	}
	if len(old.list.Roots) < 2 {
		return bad(trustset.RootListFile, "would end the last root key")
	}
	listJSON := set[trustset.RootListFile]
	if made.SetDir != fmt.Sprintf("%s/%d-%s", trustDir, in.Sequence, digestHex(listJSON)[:8]) {
		return bad("set", "is not named by its number and the digest of root-list.json")
	}
	list, err := judgeListWithout(in, old, listJSON, set[trustset.RootListJWSFile])
	if err != nil {
		return err
	}
	if err := judgeBundleWithout(in, old, set[trustset.CABundleFile], list); err != nil {
		return err
	}
	if err := judgeKeyringWithout(in, old, set[trustset.KeyringFile], list); err != nil {
		return err
	}
	return judgeRestOfSet(in, old, set)
}

// judgeListWithout judges the next root list as a host that holds only the previous one reads it, and then its
// signatures: one by each key of the previous list, in label order, with the certificate that the key had.
func judgeListWithout(in CompanyRetireIn, old *companySet, listJSON, listJWS []byte) (*rootlist.List, error) {
	bad := func(member, format string, args ...any) error {
		return artifactErr("ended root key", member, format, args...)
	}
	v := rootlist.Verify(rootlist.Signed{JSON: listJSON, JWS: listJWS}, rootlist.HeldTrust(old.held), in.Time)
	if !v.Accepted || v.Again || v.Wayback || v.List == nil {
		return nil, bad(trustset.RootListFile, "is refused by a host that holds the previous list: check %d, %s", v.Check, string(v.Reason))
	}
	list := v.List
	if list.Sequence != in.Sequence || !list.SignedAt.Equal(in.Time) || !list.ExpiresAt.Equal(addMonthsClamped(in.Time, listExpiryMonths)) || list.LastRecordSHA256 != in.LastRecordSHA256 {
		return nil, bad(trustset.RootListFile, "is not the list of this ceremony")
	}
	if len(list.Removals) != 0 {
		return nil, bad(trustset.RootListFile, "names a removal: a key that ends in good order is not a revoked key")
	}
	if !slices.Equal(list.Roots, slices.Delete(slices.Clone(old.list.Roots), old.at, old.at+1)) {
		return nil, bad(trustset.RootListFile, "is not every root key of the previous list but %s", in.Label)
	}
	for _, data := range [][]byte{listJSON, listJWS} {
		if ok, err := canonjson.IsCanonical(data); err != nil || !ok {
			return nil, bad(trustset.RootListFile, "a file of the list is not in the canonical form of RFC 8785")
		}
	}
	g, err := jws.ParseGeneral(listJWS, rootlist.ListTyp)
	if err != nil || len(g.Signatures) != len(old.list.Roots) {
		return nil, bad(trustset.RootListJWSFile, "has not one signature of each root key, the one that ends included")
	}
	for i, s := range g.Signatures {
		if r := old.list.Roots[i]; s.Header.Kid != r.X509SPKISHA256 || s.Cert == nil || !bytes.Equal(s.Cert.Raw, old.certs[i]) {
			return nil, bad(trustset.RootListJWSFile, "the signature %d is not by the key %s with its certificate", i+1, r.Label)
		}
	}
	return list, nil
}

// judgeBundleWithout judges the next CA bundle: the previous certificates without that of the key that ends.
func judgeBundleWithout(in CompanyRetireIn, old *companySet, bundle []byte, list *rootlist.List) error {
	want := RootListWant{SignedAt: in.Time, Signer: list.Roots[0].Label}
	rest := bundle
	for i, r := range old.list.Roots {
		if i == old.at {
			continue
		}
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil || !bytes.Equal(block.Bytes, old.certs[i]) {
			return artifactErr("ended root key", trustset.CABundleFile, "the certificate of %s, a key that stays, is changed or is not there", r.Label)
		}
		want.Labels, want.Pins, want.Certificates = append(want.Labels, r.Label), append(want.Pins, r.X509SPKISHA256), append(want.Certificates, block.Bytes)
	}
	return CheckCABundle(bundle, list, want)
}

// judgeKeyringWithout judges the next keyring: the previous one without the primary of the key that ends.
func judgeKeyringWithout(in CompanyRetireIn, old *companySet, keyring []byte, list *rootlist.List) error {
	var want []byte
	for i, packets := range old.keys {
		if i != old.at {
			want = append(want, bytes.Join(packets, nil)...)
		}
	}
	if !bytes.Equal(keyring, want) {
		return artifactErr("ended root key", trustset.KeyringFile, "is not the previous keyring without the primary of %s", in.Label)
	}
	var entries []openpgp.KeyringEntry
	for _, r := range list.Roots {
		entries = append(entries, openpgp.KeyringEntry{Label: r.Label, Fingerprint: r.OpenPGPFingerprint})
	}
	if _, err := openpgp.ReadKeyring(keyring, entries); err != nil {
		return artifactCause("ended root key", trustset.KeyringFile, err, "is refused by the reader of the keyring file")
	}
	return nil
}

// judgeRestOfSet judges the CRLs and the vouch files: nothing of the key that ends, a CRL again for each key that stays
// and had one, each vouch that still counts as it was, and no other file.
func judgeRestOfSet(in CompanyRetireIn, old *companySet, set map[string][]byte) error {
	bad := func(member, format string, args ...any) error {
		return artifactErr("ended root key", member, format, args...)
	}
	want := append(trustset.FileNames(), trustset.KeyringFile)
	for i, r := range old.list.Roots {
		name := "crl-" + r.Label + ".pem"
		if old.files[name] == nil || i == old.at {
			continue
		}
		want = append(want, name)
		if err := judgeCRLAgain(in, old.certs[i], old.files[name], set[name], name); err != nil {
			return err
		}
	}
	for name, data := range old.files {
		label, by, ok := vouchOfName(name)
		if !ok || by == in.Label || label == in.Label || label == in.ReplacedBy {
			continue
		}
		want = append(want, name)
		if !bytes.Equal(set[name], data) {
			return bad(name, "is not the vouch file of the previous trust set")
		}
	}
	for name := range set {
		if !slices.Contains(want, name) {
			return bad("files", "hold %s, which the end of the key %s does not leave", name, in.Label)
		}
	}
	if len(set) != len(want) {
		return bad("files", "are not whole")
	}
	return nil
}

// vouchOfName reads the labels in the name of a vouch file: vouches/x509-C-by-A.pem or vouches/openpgp-C-by-A.pgp.
func vouchOfName(name string) (label, by string, ok bool) {
	for _, form := range []string{"vouches/x509-?-by-?.pem", "vouches/openpgp-?-by-?.pgp"} {
		if len(name) != len(form) {
			continue
		}
		at := bytes.IndexByte([]byte(form), '?')
		z := bytes.LastIndexByte([]byte(form), '?')
		if name[:at] == form[:at] && name[at+1:z] == form[at+1:z] && name[z+1:] == form[z+1:] {
			return name[at : at+1], name[z : z+1], true
		}
	}
	return "", "", false
}

// judgeCRLAgain judges a CRL that was signed again with crypto/x509 alone: the number of the new set, the ceremony time,
// 25 months, and every entry of the one before with its date and its reason.
func judgeCRLAgain(in CompanyRetireIn, root, before, file []byte, name string) error {
	bad := func(format string, args ...any) error { return artifactErr("ended root key", name, format, args...) }
	read := func(data []byte) (*x509.RevocationList, bool) {
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "X509 CRL" || len(rest) != 0 {
			return nil, false
		}
		crl, err := x509.ParseRevocationList(block.Bytes)
		return crl, err == nil && crl.Number != nil
	}
	was, ok1 := read(before)
	now, ok2 := read(file)
	by, err := x509.ParseCertificate(root)
	if !ok1 || !ok2 || err != nil {
		return bad("is not one CRL that is read")
	}
	switch {
	case now.CheckSignatureFrom(by) != nil:
		return bad("is not signed by the key whose name it has")
	case now.Number.Cmp(big.NewInt(in.Sequence)) != 0 || was.Number.Cmp(now.Number) >= 0:
		return bad("has not the number of the trust set, above the one before")
	case !now.ThisUpdate.Equal(in.Time) || !now.NextUpdate.Equal(addMonthsClamped(in.Time, 25)):
		return bad("is not valid from the ceremony time for 25 months")
	case !slices.EqualFunc(was.RevokedCertificateEntries, now.RevokedCertificateEntries, func(a, b x509.RevocationListEntry) bool {
		return a.SerialNumber.Cmp(b.SerialNumber) == 0 && a.RevocationTime.Equal(b.RevocationTime) && a.ReasonCode == b.ReasonCode
	}):
		return bad("does not hold the entries of the one before")
	}
	return nil
}
