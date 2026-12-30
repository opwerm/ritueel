package ceremony

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"

	pgp "github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootlist"
	"ritueel.id/ritueel/internal/trustset"
)

// This file judges the artifacts of the birth of a company's root by code that did not make them (record 0005,
// rule 12). It reads the bytes that will be written, and compares them with the input of the birth: the names, the
// ceremony time, the serials and the attested keys. It calls no builder of internal/pki or internal/trustset.

// judgedKey is what the judge knows of one label while it reads.
type judgedKey struct {
	label, pin, print, userID string
	cert                      []byte
	primary                   *openpgp.PrimaryKey
	library                   *packet.PublicKey
}

// judgeCompany judges the files of made against in. The files are exactly those of a birth, no more and no less.
func judgeCompany(in CompanyMakeIn, made *CompanyMade) error {
	bad := func(member, format string, args ...any) error {
		return artifactErr("company root", member, format, args...)
	}
	files, outside := map[string][]byte{}, map[string][]byte{}
	for _, f := range made.Files {
		files[f.Path] = f.Data
	}
	for _, f := range made.Outside {
		outside[f.Path] = f.Data
	}
	wantFiles, wantOutside, apart := 4+len(in.Recovery), 6, "six"
	if in.CertificateOnly {
		wantFiles, wantOutside, apart = 3+len(in.Recovery), 2, "two"
	}
	if in.OneLabel {
		if wantOutside /= 2; in.CertificateOnly {
			apart = "one"
		} else {
			apart = "three"
		}
	}
	if len(files) != len(made.Files) || len(files) != wantFiles || len(outside) != len(made.Outside) || len(outside) != wantOutside {
		return bad("files", "are not those of a birth: the trust set, the recovery files and %s files apart", apart)
	}
	listJSON := files[made.SetDir+"/"+trustset.RootListFile]
	listJWS := files[made.SetDir+"/"+trustset.RootListJWSFile]
	caBundle := files[made.SetDir+"/"+trustset.CABundleFile]
	keyring, hasKeyring := files[made.SetDir+"/"+trustset.KeyringFile]
	if hasKeyring && in.CertificateOnly {
		return bad(trustset.KeyringFile, "is there, and a certificate root has no GPG release key")
	}
	if made.SetDir != fmt.Sprintf("%s/%d-%s", trustDir, in.Sequence, digestHex(listJSON)[:8]) {
		return bad("set", "is not named by its number and the digest of root-list.json")
	}

	var keys []*judgedKey
	for _, l := range in.labels() {
		end := addMonthsClamped(in.Time, 36)
		k := &judgedKey{label: l, pin: digestHex(in.Attested[CompanyKey{l, port.PurposeX509Root}])}
		if !in.CertificateOnly {
			k.userID = in.Name + " Release Root " + l + mark(in.Test) + " <" + in.Address + ">"
			parsed, err := x509.ParsePKIXPublicKey(in.Attested[CompanyKey{l, port.PurposeOpenPGPPrimary}])
			pub, ok := parsed.(*ecdsa.PublicKey)
			if err != nil || !ok {
				return bad("attested", "the OpenPGP key of %s does not parse", l)
			}
			if k.print, err = openpgp.Fingerprint(pub, in.Time); err != nil {
				return bad("attested", "the OpenPGP key of %s has no fingerprint", l)
			}
		}
		// The block of the CA bundle for this label, by its place.
		block, rest := pem.Decode(caBundle)
		for range len(keys) {
			block, rest = pem.Decode(rest)
		}
		if block == nil {
			return bad(trustset.CABundleFile, "has no certificate of the key %s", l)
		}
		k.cert = block.Bytes
		if err := CheckRootCertificate(k.cert, RootCertWant{Name: in.Name, Label: l, Pin: k.pin, Serial: in.Serials[l].Text(16),
			NotBefore: in.Time, NotAfter: end, NoTestMark: !in.Test}); err != nil {
			return err
		}
		keys = append(keys, k)
	}

	if !in.CertificateOnly {
		if err := judgeCompanyKeyring(in, keyring, keys); err != nil {
			return err
		}
	}
	if err := judgeCompanyList(in, listJSON, listJWS, caBundle, keys); err != nil {
		return err
	}
	for _, k := range keys {
		name := k.pin + ".removal.jws"
		text := outside[name]
		if err := CheckRemovalAuthorisation(k.label, k.pin, k.cert, string(text), text); err != nil {
			return err
		}
		for _, word := range companyReasons {
			if in.CertificateOnly {
				break
			}
			if err := judgeCompanyRevocation(in, k, word, outside[k.print+"."+word+".asc"]); err != nil {
				return err
			}
		}
		if len(in.Recovery) != 0 {
			spki, err := rootcard.ReadRecoveryPublicKey(files[recoveryPath(k.label)])
			if err != nil || !bytes.Equal(spki, in.Attested[CompanyKey{k.label, port.PurposeBackupRecovery}]) {
				return bad(recoveryPath(k.label), "is not the public file of the attested recovery key")
			}
		}
	}
	return nil
}

func mark(test bool) string {
	if test {
		return testMark
	}
	return ""
}

// shortPackets gives the tags of the packets of a file that has the one form that ritueel writes: the new header
// with the shortest length. The reader of the keyring file takes other forms too.
func shortPackets(file []byte) (tags []byte, ok bool) {
	for len(file) > 0 {
		if len(file) < 2 || file[0]&0xC0 != 0xC0 {
			return nil, false
		}
		tag, start, n := file[0]&0x3F, 2, int(file[1])
		switch {
		case n >= 224:
			return nil, false
		case n >= 192:
			if len(file) < 3 {
				return nil, false
			}
			start, n = 3, (n-192)<<8+int(file[2])+192
		}
		if len(file) < start+n {
			return nil, false
		}
		tags, file = append(tags, tag), file[start+n:]
	}
	return tags, true
}

// judgeCompanyKeyring judges keyring.gpg with the reader of the keyring file and with a second library: one
// certificate for each label, of the attested key, with the company's user ID, one self-signature and no subkey.
func judgeCompanyKeyring(in CompanyMakeIn, keyring []byte, keys []*judgedKey) error {
	bad := func(format string, args ...any) error {
		return artifactErr("company root", trustset.KeyringFile, format, args...)
	}
	tags, ok := shortPackets(keyring)
	if !ok || !bytes.Equal(tags, bytes.Repeat([]byte{6, 13, 2}, len(keys))) {
		return bad("is not a key, a user ID and a self-signature for each label, in the one form")
	}
	var entries []openpgp.KeyringEntry
	for _, k := range keys {
		entries = append(entries, openpgp.KeyringEntry{Label: k.label, Fingerprint: k.print})
	}
	primaries, err := openpgp.ReadKeyring(keyring, entries)
	if err != nil {
		return artifactCause("company root", trustset.KeyringFile, err, "is refused by the reader of the keyring file")
	}
	for i, k := range keys {
		k.primary = primaries[i]
	}
	return judgeBySecondLibrary(in, keyring, keys)
}

// judgeBySecondLibrary reads keyring.gpg with go-crypto alone and judges each self-signature, so that no fault of the
// reader of the keyring file is enough to pass.
func judgeBySecondLibrary(in CompanyMakeIn, keyring []byte, keys []*judgedKey) error {
	bad := func(format string, args ...any) error {
		return artifactErr("company root", trustset.KeyringFile, format, args...)
	}
	entities, err := pgp.ReadKeyRing(bytes.NewReader(keyring))
	if err != nil || len(entities) != len(keys) {
		return bad("is not read by a second library as one key for each label")
	}
	end := addMonthsClamped(in.Time, 36)
	for i, k := range keys {
		e := entities[i]
		id := e.Identities[k.userID]
		if len(e.Identities) != 1 || id == nil || len(e.Subkeys) != 0 {
			return bad("the key %s has not the one user ID of the company, or has a subkey", k.label)
		}
		sig := id.SelfSignature
		if sig == nil || !sig.CreationTime.Equal(in.Time) || !e.PrimaryKey.CreationTime.Equal(in.Time) ||
			sig.KeyLifetimeSecs == nil || int64(*sig.KeyLifetimeSecs) != end.Unix()-in.Time.Unix() {
			return bad("the key %s is not made at the ceremony time, or does not expire 36 calendar months later", k.label)
		}
		// docs/reference/bundle.md, "The OpenPGP primary": certify only, a positive certification, SHA-384.
		if !sig.FlagsValid || !sig.FlagCertify || sig.FlagSign || sig.FlagEncryptCommunications || sig.FlagEncryptStorage ||
			sig.FlagSplitKey || sig.FlagAuthenticate || sig.FlagGroupKey {
			return bad("the key %s is not for certification only", k.label)
		}
		if sig.Hash != crypto.SHA384 || sig.SigType != packet.SigTypePositiveCert {
			return bad("the self-signature of %s is not a positive certification with SHA-384", k.label)
		}
		k.library = e.PrimaryKey
	}
	return nil
}

// judgeCompanyList judges the first root list and the CA bundle as a host that holds the two pins reads them.
func judgeCompanyList(in CompanyMakeIn, listJSON, listJWS, caBundle []byte, keys []*judgedKey) error {
	bad := func(member, format string, args ...any) error {
		return artifactErr("company root", member, format, args...)
	}
	labels := in.labels()
	want := RootListWant{Labels: labels, SignedAt: in.Time, Signer: labels[len(labels)-1]}
	for _, k := range keys {
		want.Pins, want.Certificates = append(want.Pins, k.pin), append(want.Certificates, k.cert)
	}
	trust, err := rootlist.PinTrust(want.Pins)
	if err != nil {
		return bad("pins", "are refused by the reader")
	}
	v := rootlist.Verify(rootlist.Signed{JSON: listJSON, JWS: listJWS}, trust, in.Time)
	if !v.Accepted || v.Again || v.Wayback || v.List == nil {
		return bad(trustset.RootListFile, "is refused by the reader of the root list: check %d, %s", v.Check, string(v.Reason))
	}
	list := v.List
	if list.Sequence != in.Sequence || !list.SignedAt.Equal(in.Time) || !list.ExpiresAt.Equal(addMonthsClamped(in.Time, listExpiryMonths)) ||
		list.LastRecordSHA256 != in.LastRecordSHA256 || len(list.Removals) != 0 || len(list.Roots) != len(keys) {
		return bad(trustset.RootListFile, "is not the first list of this ceremony")
	}
	for i, k := range keys {
		if r := list.Roots[i]; r.Label != k.label || r.X509SPKISHA256 != k.pin || r.OpenPGPFingerprint != k.print {
			return bad(trustset.RootListFile, "the entry of %s does not pin its two keys", k.label)
		}
	}
	// The host's reader takes white space around the JSON; the file that ritueel writes has none.
	if ok, err := canonjson.IsCanonical(listJWS); err != nil || !ok {
		return bad(trustset.RootListJWSFile, "is not in the canonical form of RFC 8785")
	}
	// The one signature is by the last label, with its certificate.
	if err := checkListSignature(listJWS, want); err != nil {
		return err
	}
	return CheckCABundle(caBundle, list, want)
}

// judgeCompanyRevocation judges one revocation file: the armoured form, the reader of ritueel and a second library
// against the primary of the keyring, the reason and the ceremony time.
func judgeCompanyRevocation(in CompanyMakeIn, k *judgedKey, word string, file []byte) error {
	name := k.print + "." + word + ".asc"
	bad := func(format string, args ...any) error { return artifactErr("company root", name, format, args...) }
	pkt, err := openpgp.ReadSignatureFile(file)
	if err != nil {
		return bad("is not a signature file")
	}
	// The block of a test root carries Comment: TEST ONLY, and that of a real root carries no header.
	header := map[string]string{}
	if in.Test {
		header["Comment"] = "TEST ONLY"
	}
	var again bytes.Buffer
	w, err := armor.Encode(&again, openpgp.RevocationArmourType, header)
	if err == nil {
		_, err = w.Write(pkt)
	}
	if err == nil {
		err = w.Close()
	}
	again.WriteByte('\n')
	// The reader of a signature file takes other forms too: the binary packet, or no final line end.
	if err != nil || !bytes.Equal(again.Bytes(), file) {
		return bad("is not one packet in the one armoured form")
	}
	r, err := openpgp.ReadRevocation(pkt, k.primary)
	if err != nil || r.Reason.Text != word || !r.Created.Equal(in.Time) {
		return bad("is not the revocation of the key %s for the reason %s at the ceremony time", k.label, word)
	}
	p, err := packet.Read(bytes.NewReader(pkt))
	sig, ok := p.(*packet.Signature)
	if err != nil || !ok || k.library.VerifyRevocationSignature(sig) != nil {
		return bad("does not verify with a second library")
	}
	return nil
}
