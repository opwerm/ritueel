package ceremony

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"slices"
	"strings"

	pgp "github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/jws"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/rootlist"
	"ritueel.id/ritueel/internal/trustset"
)

// This file judges the artifacts of a renewal of a company's root by code that did not make them (record 0005,
// rule 12). It reads the bytes that will be written and the previous trust set, and calls no builder of internal/pki,
// internal/openpgp or internal/trustset.

// judgeCompanyRenewal judges the files of made against in: the files of the next trust set, in which the key of
// in.Label has a new root certificate and a new self-signature with later ends and the same subject, everything of
// the other keys is as it was byte for byte, and the root list holds the same keys under the next number. The set of a
// certificate root has no keyring. The CRLs and the vouches are judged too (company_vouch.go), and so is the answer to
// a request (intermediate_make.go).
func judgeCompanyRenewal(in CompanyRenewIn, made *CompanyMade) error {
	bad := func(member, format string, args ...any) error {
		return artifactErr("company root", member, format, args...)
	}
	files, set := map[string][]byte{}, map[string][]byte{}
	for _, f := range made.Files {
		files[f.Path], set[strings.TrimPrefix(f.Path, made.SetDir+"/")] = f.Data, f.Data
	}
	// the CRLs and the vouches are held by judgeRenewedExtras
	names := companySetNames(in.CertificateOnly)
	extras, others := extrasOf(set)
	count := len(names) + len(extras.names())
	missing := slices.ContainsFunc(names, func(name string) bool { _, ok := set[name]; return !ok })
	if others != len(names) || len(made.Files) != count || len(files) != count || missing || len(made.Outside) != 0 {
		return bad("files", "are not the files of one trust set: %s, and its CRLs and vouches", strings.Join(names, ", "))
	}
	listJSON := files[made.SetDir+"/"+trustset.RootListFile]
	listJWS := files[made.SetDir+"/"+trustset.RootListJWSFile]
	caBundle := files[made.SetDir+"/"+trustset.CABundleFile]
	keyring := files[made.SetDir+"/"+trustset.KeyringFile]
	sum := sha256.Sum256(listJSON)
	if made.SetDir != fmt.Sprintf("%s/%d-%x", trustDir, in.Sequence, sum[:4]) {
		return bad("set", "is not named by its number and the digest of root-list.json")
	}
	old, err := readCompanyOld(in)
	if err != nil {
		return err
	}
	if err := judgeRenewedExtras(in, old, set); err != nil {
		return err
	}
	list, err := judgeRenewedList(in, old, listJSON, listJWS)
	if err != nil {
		return err
	}
	certs, err := judgeRenewedBundle(in, old, caBundle, list)
	if err != nil {
		return err
	}
	if err := judgeIntermediate(in, made, listJSON, caBundle, certs[old.at]); err != nil {
		return err
	}
	if in.CertificateOnly {
		return nil
	}
	return judgeRenewedKeyring(in, old, keyring, certs[old.at])
}

// judgeRenewedList judges the next root list as a host that holds the previous one reads it.
func judgeRenewedList(in CompanyRenewIn, old *companyOld, listJSON, listJWS []byte) (*rootlist.List, error) {
	bad := func(member, format string, args ...any) error {
		return artifactErr("company root", member, format, args...)
	}
	v := rootlist.Verify(rootlist.Signed{JSON: listJSON, JWS: listJWS}, rootlist.HeldTrust(old.held), in.Time)
	if !v.Accepted || v.Again || v.Wayback || v.List == nil {
		return nil, bad(trustset.RootListFile, "is refused by a host that holds the previous list: check %d, %s", v.Check, string(v.Reason))
	}
	list := v.List
	switch {
	case list.Sequence != in.Sequence || !list.SignedAt.Equal(in.Time) || !list.ExpiresAt.Equal(addMonthsClamped(in.Time, listExpiryMonths)) || list.LastRecordSHA256 != in.LastRecordSHA256:
		return nil, bad(trustset.RootListFile, "is not the list of this ceremony")
	case !slices.Equal(list.Roots, old.list.Roots) || len(list.Removals) != 0:
		return nil, bad(trustset.RootListFile, "does not hold the root keys of the previous list, or removes one: a renewal adds and drops none")
	}
	for _, data := range [][]byte{listJSON, listJWS} {
		if ok, err := canonjson.IsCanonical(data); err != nil || !ok {
			return nil, bad(trustset.RootListFile, "a file of the list is not in the canonical form of RFC 8785")
		}
	}
	g, err := jws.ParseGeneral(listJWS, rootlist.ListTyp)
	if err != nil || len(g.Signatures) != 1 {
		return nil, bad(trustset.RootListJWSFile, "has not one signature that its reader reads")
	}
	if s := g.Signatures[0]; s.Header.Kid != old.list.Roots[old.at].X509SPKISHA256 || s.Cert == nil || !bytes.Equal(s.Cert.Raw, old.certs[old.at]) {
		return nil, bad(trustset.RootListJWSFile, "is not signed by the key %s, with the certificate that it had before", in.Label)
	}
	return list, nil
}

// judgeRenewedBundle judges the next CA bundle and returns its certificates: that of in.Label is issued again, and
// every other one is as it was.
func judgeRenewedBundle(in CompanyRenewIn, old *companyOld, caBundle []byte, list *rootlist.List) ([][]byte, error) {
	bad := func(format string, args ...any) error {
		return artifactErr("company root", trustset.CABundleFile, format, args...)
	}
	var certs [][]byte
	rest := caBundle
	for i, r := range list.Roots {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			return nil, bad("has no certificate of the key %s", r.Label)
		}
		certs = append(certs, block.Bytes)
		if i != old.at {
			if !bytes.Equal(block.Bytes, old.certs[i]) {
				return nil, bad("the certificate of %s, which does not renew, is changed", r.Label)
			}
			continue
		}
		before, err := x509.ParseCertificate(old.certs[i])
		if err != nil {
			return nil, bad("the previous certificate of %s does not parse", r.Label)
		}
		end := addMonthsClamped(in.Time, 36)
		if err := CheckRootCertificate(block.Bytes, RootCertWant{Name: in.Name, Label: r.Label, Pin: r.X509SPKISHA256,
			Serial: in.Serial.Text(16), NotBefore: in.Time, NotAfter: end, NoTestMark: !in.Test}); err != nil {
			return nil, err
		}
		now, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !bytes.Equal(now.RawSubject, before.RawSubject) || !bytes.Equal(now.RawSubjectPublicKeyInfo, before.RawSubjectPublicKeyInfo) {
			return nil, bad("the certificate of %s changes the subject or the key", r.Label)
		}
		if !now.NotAfter.After(before.NotAfter) || now.SerialNumber.Cmp(before.SerialNumber) == 0 {
			return nil, bad("the certificate of %s does not end later than the one before, or has its serial", r.Label)
		}
	}
	want := RootListWant{SignedAt: in.Time, Signer: in.Label, Certificates: certs}
	for _, r := range list.Roots {
		want.Labels, want.Pins = append(want.Labels, r.Label), append(want.Pins, r.X509SPKISHA256)
	}
	if err := CheckCABundle(caBundle, list, want); err != nil {
		return nil, err
	}
	return certs, nil
}

// judgeRenewedKeyring judges the next keyring: the previous one with one self-signature added to the certificate of
// in.Label, and no other byte changed.
func judgeRenewedKeyring(in CompanyRenewIn, old *companyOld, keyring, cert []byte) error {
	bad := func(format string, args ...any) error {
		return artifactErr("company root", trustset.KeyringFile, format, args...)
	}
	packets, ok := keyringPackets(keyring)
	if !ok {
		return bad("is not in the one form")
	}
	var before [][]byte
	place := 0
	for i, k := range old.keys {
		before = append(before, k...)
		if i <= old.at {
			place = len(before)
		}
	}
	if len(packets) != len(before)+1 || !slices.EqualFunc(packets[:place], before[:place], bytes.Equal) || !slices.EqualFunc(packets[place+1:], before[place:], bytes.Equal) {
		return bad("is not the previous keyring with one self-signature added to the key %s", in.Label)
	}
	var entries []openpgp.KeyringEntry
	for _, r := range old.list.Roots {
		entries = append(entries, openpgp.KeyringEntry{Label: r.Label, Fingerprint: r.OpenPGPFingerprint})
	}
	if _, err := openpgp.ReadKeyring(keyring, entries); err != nil {
		return artifactCause("company root", trustset.KeyringFile, err, "is refused by the reader of the keyring file")
	}
	// The new signature, with a second library alone.
	entities, err := pgp.ReadKeyRing(bytes.NewReader(keyring))
	if err != nil || len(entities) != len(entries) {
		return bad("is not read by a second library as one key for each label")
	}
	e := entities[old.at]
	_, uid, err := companyKeyNames(in.Name, in.Address, in.Label, in.Test)
	if err != nil || len(e.Identities) != 1 || e.Identities[uid] == nil || len(e.Subkeys) != 0 {
		return bad("the key %s has not the one user ID of the company, or has a subkey", in.Label)
	}
	read, err := packet.Read(bytes.NewReader(packets[place]))
	sig, ok := read.(*packet.Signature)
	if err != nil || !ok || e.PrimaryKey.VerifyUserIdSignature(uid, e.PrimaryKey, sig) != nil {
		return bad("the new self-signature of %s does not verify with a second library", in.Label)
	}
	// The ends of the certificate and of the primary are the same, and the previous certificate ended earlier.
	parsed, err := x509.ParseCertificate(cert)
	if err != nil {
		return bad("the new certificate does not parse")
	}
	created := e.PrimaryKey.CreationTime
	wasEnd, err := primaryEnd(old.keys[old.at], created)
	if err != nil {
		return err
	}
	if !sig.CreationTime.Equal(in.Time) || sig.KeyLifetimeSecs == nil || int64(*sig.KeyLifetimeSecs) != parsed.NotAfter.Unix()-created.Unix() || !parsed.NotAfter.After(wasEnd) {
		return bad("the new self-signature of %s is not made at the ceremony time, or does not end later, with the certificate", in.Label)
	}
	if !sig.FlagsValid || !sig.FlagCertify || sig.FlagSign || sig.FlagEncryptCommunications || sig.FlagEncryptStorage ||
		sig.FlagSplitKey || sig.FlagAuthenticate || sig.FlagGroupKey || sig.Hash != crypto.SHA384 || sig.SigType != packet.SigTypePositiveCert {
		return bad("the new self-signature of %s is not a positive certification with SHA-384 for certification only", in.Label)
	}
	return nil
}
