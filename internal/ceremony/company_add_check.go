package ceremony

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"slices"

	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/jws"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootlist"
	"ritueel.id/ritueel/internal/trustset"
)

// This file judges the artifacts of a ceremony that adds a root key by code that did not make them (record 0005,
// rule 12). It reads the bytes that will be written and the previous trust set. It calls the readers of internal/pki
// and internal/openpgp and no builder, and holds each vouch to a second library too.

// The lives of what the key that vouches makes (docs/reference/transitions.md, docs/reference/crl.md), in months.
const (
	vouchMonths = 13
	crlMonths   = 25
)

// judgeCompanyAdd judges the files of made against in: every old key is as it was, byte for byte, in the list, the CA
// bundle and the keyring; one key is added, with its papers; one old key vouches for it; and a host that holds only the
// previous list takes the new one, which every old key and the new key signed.
func judgeCompanyAdd(in CompanyAddIn, made *CompanyMade) error {
	bad := func(member, format string, args ...any) error {
		return artifactErr("added root key", member, format, args...)
	}
	files, outside := map[string][]byte{}, map[string][]byte{}
	for _, f := range made.Files {
		files[f.Path] = f.Data
	}
	for _, f := range made.Outside {
		outside[f.Path] = f.Data
	}
	wantFiles := 7
	if len(in.Recovery) != 0 {
		wantFiles++
	}
	if len(files) != len(made.Files) || len(files) != wantFiles || len(outside) != len(made.Outside) || len(outside) != 3 {
		return bad("files", "are not those of one added key: the trust set, the recovery file and three files apart")
	}
	listJSON := files[made.SetDir+"/"+trustset.RootListFile]
	if made.SetDir != fmt.Sprintf("%s/%d-%s", trustDir, in.Sequence, digestHex(listJSON)[:8]) {
		return bad("set", "is not named by its number and the digest of root-list.json")
	}
	old, err := in.previous(in.Voucher)
	if err != nil {
		return err
	}
	k, at, err := newKeyOf(in, old)
	if err != nil {
		return err
	}

	// The certificate of the new key is the block at its place in label order, and every other block is an old one.
	caBundle := files[made.SetDir+"/"+trustset.CABundleFile]
	want := RootListWant{SignedAt: in.Time, Signer: in.Label}
	rest := caBundle
	for i := range len(old.certs) + 1 {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			return bad(trustset.CABundleFile, "has not one certificate for each key")
		}
		want.Certificates = append(want.Certificates, block.Bytes)
		if i == at {
			k.cert = block.Bytes
			want.Labels, want.Pins = append(want.Labels, k.label), append(want.Pins, k.pin)
			continue
		}
		j := i
		if i > at {
			j--
		}
		if r := old.list.Roots[j]; bytes.Equal(block.Bytes, old.certs[j]) {
			want.Labels, want.Pins = append(want.Labels, r.Label), append(want.Pins, r.X509SPKISHA256)
		} else {
			return bad(trustset.CABundleFile, "the certificate of %s, a key that stays, is changed", r.Label)
		}
	}
	if err := CheckRootCertificate(k.cert, RootCertWant{Name: in.Name, Label: k.label, Pin: k.pin, Serial: in.Serial.Text(16),
		NotBefore: in.Time, NotAfter: addMonthsClamped(in.Time, 36), NoTestMark: !in.Test}); err != nil {
		return err
	}

	list, err := judgeAddedList(in, old, k, at, listJSON, files[made.SetDir+"/"+trustset.RootListJWSFile], want)
	if err != nil {
		return err
	}
	if err := CheckCABundle(caBundle, list, want); err != nil {
		return err
	}
	newCert, err := judgeAddedKeyring(in, old, k, at, files[made.SetDir+"/"+trustset.KeyringFile], list)
	if err != nil {
		return err
	}
	name := k.pin + ".removal.jws"
	if err := CheckRemovalAuthorisation(k.label, k.pin, k.cert, string(outside[name]), outside[name]); err != nil {
		return err
	}
	for _, word := range companyReasons {
		if err := judgeCompanyRevocation(in.makeIn(), k, word, outside[k.print+"."+word+".asc"]); err != nil {
			return err
		}
	}
	if len(in.Recovery) != 0 {
		spki, err := rootcard.ReadRecoveryPublicKey(files[recoveryPath(k.label)])
		if err != nil || !bytes.Equal(spki, in.Attested[CompanyKey{k.label, port.PurposeBackupRecovery}]) {
			return bad(recoveryPath(k.label), "is not the public file of the attested recovery key")
		}
	}
	vouch, cross, crl := companyVouchNames(in.Label, in.Voucher)
	if err := judgeVouch(in, old, k, newCert, files[made.SetDir+"/"+vouch]); err != nil {
		return err
	}
	if err := judgeCross(in, old, k, files[made.SetDir+"/"+cross]); err != nil {
		return err
	}
	return judgeFirstCRL(in, old, files[made.SetDir+"/"+crl])
}

// newKeyOf is what the attested keys say of the new key, and its place in the list in label order.
func newKeyOf(in CompanyAddIn, old *companyOld) (k *judgedKey, at int, err error) {
	bad := func(format string, args ...any) error {
		return artifactErr("added root key", "attested", format, args...)
	}
	k = &judgedKey{label: in.Label, pin: digestHex(in.Attested[CompanyKey{in.Label, port.PurposeX509Root}]),
		userID: in.Name + " Release Root " + in.Label + mark(in.Test) + " <" + in.Address + ">"}
	parsed, err := x509.ParsePKIXPublicKey(in.Attested[CompanyKey{in.Label, port.PurposeOpenPGPPrimary}])
	pub, ok := parsed.(*ecdsa.PublicKey)
	if err != nil || !ok {
		return nil, 0, bad("the OpenPGP key of %s does not parse", in.Label)
	}
	if k.print, err = openpgp.Fingerprint(pub, in.Time); err != nil {
		return nil, 0, bad("the OpenPGP key of %s has no fingerprint", in.Label)
	}
	for _, r := range old.list.Roots {
		if r.Label == in.Label || r.X509SPKISHA256 == k.pin || r.OpenPGPFingerprint == k.print {
			return nil, 0, bad("the previous list has the label or a key of %s already", in.Label)
		}
		if r.Label < in.Label {
			at++
		}
	}
	return k, at, nil
}

// judgeAddedList judges the next root list as a host that holds only the previous one reads it, and then its
// signatures: one by each key of the list in label order, each with the certificate that the key has.
func judgeAddedList(in CompanyAddIn, old *companyOld, k *judgedKey, at int, listJSON, listJWS []byte, want RootListWant) (*rootlist.List, error) {
	bad := func(member, format string, args ...any) error {
		return artifactErr("added root key", member, format, args...)
	}
	v := rootlist.Verify(rootlist.Signed{JSON: listJSON, JWS: listJWS}, rootlist.HeldTrust(old.held), in.Time)
	if !v.Accepted || v.Again || v.Wayback || v.List == nil {
		return nil, bad(trustset.RootListFile, "is refused by a host that holds the previous list: check %d, %s", v.Check, string(v.Reason))
	}
	list := v.List
	if list.Sequence != in.Sequence || !list.SignedAt.Equal(in.Time) || !list.ExpiresAt.Equal(addMonthsClamped(in.Time, listExpiryMonths)) || list.LastRecordSHA256 != in.LastRecordSHA256 {
		return nil, bad(trustset.RootListFile, "is not the list of this ceremony")
	}
	roots := slices.Insert(slices.Clone(old.list.Roots), at, rootlist.Root{Label: k.label, X509SPKISHA256: k.pin, OpenPGPFingerprint: k.print})
	if !slices.Equal(list.Roots, roots) || len(list.Removals) != 0 {
		return nil, bad(trustset.RootListFile, "is not every root key of the previous list and the new key %s", k.label)
	}
	for _, data := range [][]byte{listJSON, listJWS} {
		if ok, err := canonjson.IsCanonical(data); err != nil || !ok {
			return nil, bad(trustset.RootListFile, "a file of the list is not in the canonical form of RFC 8785")
		}
	}
	g, err := jws.ParseGeneral(listJWS, rootlist.ListTyp)
	if err != nil || len(g.Signatures) != len(roots) {
		return nil, bad(trustset.RootListJWSFile, "has not one signature of each root key")
	}
	for i, s := range g.Signatures {
		if s.Header.Kid != want.Pins[i] || s.Cert == nil || !bytes.Equal(s.Cert.Raw, want.Certificates[i]) {
			return nil, bad(trustset.RootListJWSFile, "the signature %d is not by the key %s with its certificate", i+1, want.Labels[i])
		}
	}
	return list, nil
}

// judgeAddedKeyring judges the next keyring: the previous one with the certificate of the new primary at its place, and
// no other byte changed. It returns the certificate of the new primary.
func judgeAddedKeyring(in CompanyAddIn, old *companyOld, k *judgedKey, at int, keyring []byte, list *rootlist.List) ([]byte, error) {
	bad := func(format string, args ...any) error {
		return artifactErr("added root key", trustset.KeyringFile, format, args...)
	}
	var before, after []byte
	for i, packets := range old.keys {
		if i < at {
			before = append(before, bytes.Join(packets, nil)...)
		} else {
			after = append(after, bytes.Join(packets, nil)...)
		}
	}
	rest, ok := bytes.CutPrefix(keyring, before)
	cert, ok2 := bytes.CutSuffix(rest, after)
	if !ok || !ok2 {
		return nil, bad("the certificate of a key that stays is changed")
	}
	if tags, ok := shortPackets(cert); !ok || !bytes.Equal(tags, []byte{6, 13, 2}) {
		return nil, bad("the certificate of %s is not a key, a user ID and a self-signature, in the one form", k.label)
	}
	var entries []openpgp.KeyringEntry
	for _, r := range list.Roots {
		entries = append(entries, openpgp.KeyringEntry{Label: r.Label, Fingerprint: r.OpenPGPFingerprint})
	}
	primaries, err := openpgp.ReadKeyring(keyring, entries)
	if err != nil {
		return nil, artifactCause("added root key", trustset.KeyringFile, err, "is refused by the reader of the keyring file")
	}
	k.primary = primaries[at]
	return cert, judgeBySecondLibrary(in.makeIn(), cert, []*judgedKey{k})
}

// judgeVouch judges the certification of the new primary, with the reader of the file and with a second library.
func judgeVouch(in CompanyAddIn, old *companyOld, k *judgedKey, cert, file []byte) error {
	name, _, _ := companyVouchNames(in.Label, in.Voucher)
	bad := func(format string, args ...any) error { return artifactErr("added root key", name, format, args...) }
	issuer, err := heldCertificate(bytes.Join(old.keys[old.at], nil))
	if err != nil {
		return artifactCause("added root key", name, err, "the primary of %s is refused by its reader", in.Voucher)
	}
	target, err := heldCertificate(cert)
	if err != nil {
		return artifactCause("added root key", name, err, "the primary of %s is refused by its reader", in.Label)
	}
	certs, err := openpgp.ReadCertificationFile(file, issuer, target)
	if err != nil {
		return artifactCause("added root key", name, err, "is refused by its reader")
	}
	end := addMonthsClamped(in.Time, vouchMonths)
	if len(certs) != 1 || certs[0].UserID() != k.userID || !certs[0].Created().Equal(in.Time) || !certs[0].Expires().Equal(end) {
		return bad("is not one certification of the user ID of %s, made at the ceremony time for %d months", in.Label, vouchMonths)
	}
	// The file is the certificate of the new key as it is in the keyring, and the certification after it.
	pkt, ok := bytes.CutPrefix(file, cert)
	if !ok {
		return bad("does not start with the primary of %s as it is in the keyring", in.Label)
	}
	read, err := packet.Read(bytes.NewReader(pkt))
	sig, ok := read.(*packet.Signature)
	if err != nil || !ok {
		return bad("holds no signature that a second library reads")
	}
	first, err := packet.Read(bytes.NewReader(old.keys[old.at][0]))
	by, ok := first.(*packet.PublicKey)
	if err != nil || !ok || by.VerifyUserIdSignature(k.userID, k.library, sig) != nil {
		return bad("does not verify with a second library")
	}
	if sig.SigType != packet.SigTypeGenericCert || sig.Hash != crypto.SHA384 || !sig.CreationTime.Equal(in.Time) ||
		sig.SigLifetimeSecs == nil || int64(*sig.SigLifetimeSecs) != end.Unix()-in.Time.Unix() {
		return bad("is not a generic certification with SHA-384 that ends after %d months", vouchMonths)
	}
	return nil
}

// judgeCross judges the cross-certificate, with its reader and with crypto/x509 alone.
func judgeCross(in CompanyAddIn, old *companyOld, k *judgedKey, file []byte) error {
	_, name, _ := companyVouchNames(in.Label, in.Voucher)
	bad := func(format string, args ...any) error { return artifactErr("added root key", name, format, args...) }
	c, err := pki.ReadCross(file, old.certs[old.at], k.cert)
	if err != nil {
		return artifactCause("added root key", name, err, "is refused by its reader")
	}
	cross, err := x509.ParseCertificate(c.DER)
	if err != nil {
		return bad("does not parse")
	}
	by, err := x509.ParseCertificate(old.certs[old.at])
	if err != nil {
		return bad("the certificate of %s does not parse", in.Voucher)
	}
	root, err := x509.ParseCertificate(k.cert)
	if err != nil {
		return bad("the certificate of %s does not parse", in.Label)
	}
	switch {
	case cross.CheckSignatureFrom(by) != nil:
		return bad("is not signed by the key %s", in.Voucher)
	case !bytes.Equal(cross.RawSubject, root.RawSubject) || !bytes.Equal(cross.RawSubjectPublicKeyInfo, root.RawSubjectPublicKeyInfo) || pinOfSPKI(cross.RawSubjectPublicKeyInfo) != k.pin:
		return bad("does not name the root %s and its key", in.Label)
	case cross.SerialNumber.Cmp(in.CrossSerial) != 0 || !cross.NotBefore.Equal(in.Time) || !cross.NotAfter.Equal(addMonthsClamped(in.Time, vouchMonths)):
		return bad("has not the serial of the plan, or is not valid from the ceremony time for %d months", vouchMonths)
	case !cross.BasicConstraintsValid || !cross.IsCA || cross.MaxPathLen != -1 || cross.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign ||
		len(cross.Extensions) != 4 || cross.SignatureAlgorithm != x509.ECDSAWithSHA384:
		return bad("has not the profile of a cross-certificate")
	}
	return nil
}

// judgeFirstCRL judges the first CRL of the key that vouches, with its reader and with crypto/x509 alone.
func judgeFirstCRL(in CompanyAddIn, old *companyOld, file []byte) error {
	_, _, name := companyVouchNames(in.Label, in.Voucher)
	bad := func(format string, args ...any) error { return artifactErr("added root key", name, format, args...) }
	c, err := pki.ReadCRL(file, old.certs[old.at])
	if err != nil {
		return artifactCause("added root key", name, err, "is refused by its reader")
	}
	crl, err := x509.ParseRevocationList(c.DER)
	if err != nil {
		return bad("does not parse")
	}
	by, err := x509.ParseCertificate(old.certs[old.at])
	if err != nil || crl.CheckSignatureFrom(by) != nil {
		return bad("is not signed by the key %s", in.Voucher)
	}
	if crl.Number == nil || !crl.Number.IsInt64() || crl.Number.Int64() != in.Sequence || !crl.ThisUpdate.Equal(in.Time) ||
		!crl.NextUpdate.Equal(addMonthsClamped(in.Time, crlMonths)) || len(crl.RevokedCertificateEntries) != 0 {
		return bad("is not an empty list with the number of the trust set, from the ceremony time for %d months", crlMonths)
	}
	return nil
}
