package ceremony

import (
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"slices"

	pgp "github.com/ProtonMail/go-crypto/openpgp"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/rootlist"
	"ritueel.id/ritueel/internal/trustset"
)

// This file is what a renewal signs and carries beside the certificate, the primary and the root list. During an overlap
// the key that renews vouches again for the key that was added (record 0007, rule 7), and a key that has a CRL signs its
// next one at each ceremony (docs/reference/crl.md). Every other CRL and vouch of the set before is carried on as it is, a
// vouch until it ends.

// companyRenewalSignatures are the signatures of a renewal by the card of the label, in the order that they are made: with
// the certificate of an intermediate when stem is not empty, with the two vouches for the key vouchFor when it is not empty,
// and with the CRL of the key when crl is true. All that the OpenPGP primary signs comes first, so the card is opened once for
// each of its two keys, and the root list is the last.
func companyRenewalSignatures(label string, sequence int64, certificateOnly bool, stem, vouchFor string, crl bool) []CompanySignature {
	set := fmt.Sprintf("%s/%d-*/", trustDir, sequence)
	vouch, cross, crlFile := companyVouchNames(vouchFor, label)
	var out []CompanySignature
	for _, s := range planCompanyRenewalSignatures(label, sequence, certificateOnly) {
		if s.Kind == kindRootList {
			if stem != "" {
				out = append(out, CompanySignature{Label: label, Purpose: port.PurposeX509Root, Kind: kindIntermediate, File: files.AnswerPaths(stem)[0]})
			}
			if vouchFor != "" {
				out = append(out, CompanySignature{Label: label, Purpose: port.PurposeX509Root, Kind: kindCrossCertificate, File: set + cross})
			}
			if crl {
				out = append(out, CompanySignature{Label: label, Purpose: port.PurposeX509Root, Kind: kindCRL, File: set + crlFile})
			}
		}
		out = append(out, s)
		if s.Kind == kindPrimarySelf && vouchFor != "" {
			out = append(out, CompanySignature{Label: label, Purpose: port.PurposeOpenPGPPrimary, Kind: kindOpenPGPVouch, File: set + vouch})
		}
	}
	for i := range out {
		out[i].N = i + 1
	}
	return out
}

// signsCRL reports whether the key that renews signs a CRL: it has one, so a trust set never loses a CRL, or it gets its first
// with the certificate of an intermediate, with its vouches, or because one that it made must be revoked.
func (in CompanyRenewIn) signsCRL() bool {
	return in.Intermediate != nil || in.VouchFor != "" || in.PreviousCRLs[in.Label] != nil || len(in.Entries) > 0
}

// signatures are the signatures of this renewal.
func (in CompanyRenewIn) signatures() []CompanySignature {
	return companyRenewalSignatures(in.Label, in.Sequence, in.CertificateOnly, in.stem(), in.VouchFor, in.signsCRL())
}

// signedExtras are the names of the vouches and the CRL that this renewal signs.
func (in CompanyRenewIn) signedExtras() (names []string) {
	if in.VouchFor != "" {
		names = companyVouches(in.VouchFor, in.Label, in.CertificateOnly)
	}
	if in.signsCRL() {
		names = append(names, crlFileName(in.Label))
	}
	return names
}

// carriedExtras are the CRLs and the vouches of the previous trust set that stand in the next one too. Among them may be
// some that this renewal signs again.
func (in CompanyRenewIn) carriedExtras(old *companyOld) (companyExtras, error) {
	return companyExtras{crls: in.PreviousCRLs, vouches: in.PreviousVouches}.carried(old, in.Time)
}

// vouch is the vouch of this renewal, and without VouchFor only its CRL. The key vouches in the ceremony that extends it, so
// it may have ended before.
func (in CompanyRenewIn) vouch(old *companyOld) (companyVouch, error) {
	end, err := companyKeyEnd(in.Time)
	if err != nil {
		return companyVouch{}, err
	}
	v := companyVouch{Name: in.Name, Address: in.Address, Test: in.Test, Time: in.Time, Sequence: in.Sequence, By: in.Label, For: in.VouchFor,
		Signer: old.certs[old.at], Extends: end, CrossSerial: in.CrossSerial, CRL: in.PreviousCRLs[in.Label], Entries: in.Entries}
	if in.VouchFor == "" {
		return v, nil
	}
	at := slices.IndexFunc(old.list.Roots, func(r rootlist.Root) bool { return r.Label == in.VouchFor })
	if at < 0 || at == old.at {
		return v, ownf("the renewal vouches for another key of the previous root list, and %q is none", in.VouchFor)
	}
	v.Root = old.certs[at]
	if !in.CertificateOnly {
		v.Issuer, v.Target = bytes.Join(old.keys[old.at], nil), bytes.Join(old.keys[at], nil)
	}
	return v, nil
}

// signedBytes are the bytes that the signatures of the vouch and of the CRL hash, by the kind of the signature.
func (in CompanyRenewIn) signedBytes(old *companyOld) (map[string][]byte, error) {
	out := map[string][]byte{}
	v, err := in.vouch(old)
	if err != nil {
		return nil, err
	}
	if in.VouchFor != "" && !in.CertificateOnly {
		_, plan, err := v.certification()
		if err != nil {
			return nil, err
		}
		signed, err := plan.SignedBytes()
		if err != nil || len(signed) != 1 {
			return nil, ownErr(err, "the vouch for the primary of %s was not planned", in.VouchFor)
		}
		out[kindOpenPGPVouch] = signed[0]
	}
	if in.VouchFor != "" {
		if _, out[kindCrossCertificate], err = v.cross(); err != nil {
			return nil, err
		}
	}
	if in.signsCRL() {
		if _, out[kindCRL], err = v.nextCRL(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// checkExtras refuses, before a key is asked, a vouch or a CRL that cannot be made or carried on.
func (m *companyRenewer) checkExtras() (err error) {
	in := m.renew
	if m.extras, err = in.carriedExtras(m.old); err != nil {
		return err
	}
	if _, err := in.signedBytes(m.old); err != nil {
		return err
	}
	if in.VouchFor == "" {
		if in.CrossSerial != nil {
			return ownf("the renewal has a serial of a cross-certificate and vouches for no key")
		}
		return m.checkIntermediate()
	}
	for _, der := range m.old.certs {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return ownErr(err, "a previous certificate does not parse")
		}
		if cert.SerialNumber.Cmp(in.CrossSerial) == 0 || in.Serial.Cmp(in.CrossSerial) == 0 {
			return ownf("the serial of the cross-certificate is one that another certificate has")
		}
	}
	return m.checkIntermediate()
}

// signCertificationAgain makes the certification of the primary of the added key, when the plan has it.
func (m *companyRenewer) signCertificationAgain(ctx context.Context) error {
	if m.renew.VouchFor == "" {
		return nil
	}
	v, err := m.renew.vouch(m.old)
	if err != nil {
		return err
	}
	name, _, _ := companyVouchNames(v.For, v.By)
	m.extras.vouches[name], err = m.signCertification(ctx, v)
	return err
}

// signExtras makes the certificate of the intermediate, the cross-certificate and the CRL, when the plan has them.
func (m *companyRenewer) signExtras(ctx context.Context) error {
	if err := m.signIntermediate(ctx); err != nil {
		return err
	}
	v, err := m.renew.vouch(m.old)
	if err != nil {
		return err
	}
	if v.For != "" {
		_, name, _ := companyVouchNames(v.For, v.By)
		if m.extras.vouches[name], err = m.signCrossCertificate(ctx, v); err != nil {
			return err
		}
	}
	if m.renew.signsCRL() {
		m.extras.crls[v.By], err = m.signNextCRL(ctx, v)
	}
	return err
}

// judgeRenewedExtras judges the CRLs and the vouches of the next trust set: those that this renewal does not sign are as
// they were, and its own are those of this ceremony, held as [judgeCompanyAdd] holds the first ones.
func judgeRenewedExtras(in CompanyRenewIn, old *companyOld, set map[string][]byte) error {
	carried, err := in.carriedExtras(old)
	if err != nil {
		return err
	}
	if err := judgeCarried("company root", carried, set, in.signedExtras()...); err != nil {
		return err
	}
	if in.signsCRL() {
		if _, err := judgeSignedCRL(set[crlFileName(in.Label)], old.certs[old.at], in.Label, in.Sequence, in.Time, in.Entries); err != nil {
			return err
		}
	}
	if in.VouchFor == "" {
		return nil
	}
	// The judges of an added key read the time, the names and the serial.
	add := CompanyAddIn{Name: in.Name, Address: in.Address, Test: in.Test, Time: in.Time, Label: in.VouchFor, Voucher: in.Label, CrossSerial: in.CrossSerial}
	at := slices.IndexFunc(old.list.Roots, func(r rootlist.Root) bool { return r.Label == in.VouchFor })
	vouch, cross, _ := companyVouchNames(in.VouchFor, in.Label)
	if in.CertificateOnly {
		return judgeCross(add, old, &judgedKey{label: in.VouchFor, pin: old.list.Roots[at].X509SPKISHA256, cert: old.certs[at]}, set[cross])
	}
	k, target, err := judgedTarget(add, old, at)
	if err != nil {
		return err
	}
	if err := judgeVouch(add, old, k, target, set[vouch]); err != nil {
		return err
	}
	return judgeCross(add, old, k, set[cross])
}

// judgedTarget is the added key at the place at of the previous list, as the judges of a vouch take it, and its
// certificate as the file of the vouch holds it: with the newest self-signature alone.
func judgedTarget(in CompanyAddIn, old *companyOld, at int) (*judgedKey, []byte, error) {
	bad := func(format string, args ...any) error {
		return artifactErr("company root", trustset.KeyringFile, format, args...)
	}
	packets := old.keys[at]
	cert := slices.Concat(packets[0], packets[1], packets[len(packets)-1])
	entities, err := pgp.ReadKeyRing(bytes.NewReader(cert))
	if err != nil || len(entities) != 1 {
		return nil, nil, bad("the key %s is not read by a second library", in.Label)
	}
	return &judgedKey{label: in.Label, pin: old.list.Roots[at].X509SPKISHA256, print: old.list.Roots[at].OpenPGPFingerprint,
		userID: in.Name + " Release Root " + in.Label + mark(in.Test) + " <" + in.Address + ">", cert: old.certs[at], library: entities[0].PrimaryKey}, cert, nil
}
