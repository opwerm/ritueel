package ceremony

import (
	"bytes"
	"context"
	"maps"
	"math/big"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/rootlist"
	"ritueel.id/ritueel/internal/trustset"
)

// This file makes what one root key of a company signs to vouch for another (record 0007, rule 7): the certification of
// the other primary, the cross-certificate of the other X.509 key, and its own next CRL. The ceremony that adds a key
// makes them, and each yearly renewal during the overlap makes them again.

// companyVouch is one vouch: the key By vouches for the key For.
type companyVouch struct {
	Name, Address string
	Test          bool
	Time          time.Time
	Sequence      int64
	By, For       string
	// Issuer and Target are the certificates of the two primaries as the keyring holds them, and Signer and Root the DER
	// certificates of the two X.509 keys.
	Issuer, Target, Signer, Root []byte
	// Extends is the end that this ceremony gives to the primary and the certificate of By before it vouches, or zero.
	Extends     time.Time
	CrossSerial *big.Int
	// CRL is the file of the CRL that By has, or empty, and Entries are what its next one must revoke: those of
	// [NextCRLEntries].
	CRL     []byte
	Entries []pki.CRLEntry
}

// heldCertificate reads a certificate of the keyring for the vouch. Its digest is of the bytes that this run holds: the
// previous set was held to its records by the caller, and a new certificate was made here.
func heldCertificate(cert []byte) (*openpgp.ForeignKey, error) {
	digest, err := openpgp.ParseHeldDigest(digestHex(cert))
	if err != nil {
		return nil, err
	}
	return openpgp.ReadForeignCertificate(cert, digest)
}

// certification plans the certification of the primary of For.
func (v companyVouch) certification() (*openpgp.ForeignKey, *openpgp.CertificationPlan, error) {
	issuer, err := heldCertificate(v.Issuer)
	if err != nil {
		return nil, nil, ownErr(err, "the primary of %s cannot vouch", v.By)
	}
	target, err := heldCertificate(v.Target)
	if err != nil {
		return nil, nil, ownErr(err, "the primary of %s cannot be vouched for", v.For)
	}
	_, uid, err := companyKeyNames(v.Name, v.Address, v.For, v.Test)
	if err != nil {
		return nil, nil, err
	}
	plan, err := openpgp.PlanRenewedCertification(issuer, target, openpgp.CertificationParams{CeremonyTime: v.Time, UserIDs: []string{uid}}, v.Extends)
	if err != nil {
		return nil, nil, ownErr(err, "the vouch for the primary of %s was not planned", v.For)
	}
	return issuer, plan, nil
}

func (v companyVouch) cross() (pki.CrossParams, []byte, error) {
	p := pki.CrossParams{Signer: v.Signer, SignerIssuedAgain: !v.Extends.IsZero(), Root: v.Root, CeremonyTime: v.Time, Serial: v.CrossSerial}
	tbs, err := pki.CrossTBS(p)
	if err != nil {
		return p, nil, ownErr(err, "the cross-certificate was not planned")
	}
	return p, tbs, nil
}

// nextCRL plans the next CRL of By. An entry of the CRL before that Entries lacks is refused here.
func (v companyVouch) nextCRL() (pki.CRLParams, []byte, error) {
	p := pki.CRLParams{Root: v.Signer, RootIssuedAgain: !v.Extends.IsZero(), Sequence: v.Sequence, CeremonyTime: v.Time, Entries: v.Entries}
	if len(v.CRL) != 0 {
		was, err := pki.ReadCRL(v.CRL, v.Signer)
		if err != nil {
			return p, nil, ownErr(err, "the CRL of %s in the previous trust set cannot be read", v.By)
		}
		p.Previous = was.DER
	}
	tbs, err := pki.CRLTBS(p)
	if err != nil {
		return p, nil, ownErr(err, "the CRL of %s cannot be made", v.By)
	}
	return p, tbs, nil
}

// signCertification makes the file of the certification.
func (m *companyMaker) signCertification(ctx context.Context, v companyVouch) ([]byte, error) {
	issuer, plan, err := v.certification()
	if err != nil {
		return nil, err
	}
	s, g, err := m.next(ctx, kindOpenPGPVouch, v.By)
	if err != nil {
		return nil, err
	}
	by, err := openpgp.NewAdoptedIssuer(issuer, g)
	if err != nil {
		return nil, ownErr(err, "the primary of %s cannot vouch", v.By)
	}
	certs, err := openpgp.Certify(nil, by, plan)
	if err != nil {
		return nil, ownErr(err, "the vouch for the primary of %s was not made", v.For)
	}
	file, err := openpgp.CertificationFile(certs...)
	if err != nil {
		return nil, ownErr(err, "the file of the vouch for the primary of %s was not made", v.For)
	}
	return file, m.count(s, digestHex(certs[0].Signature()))
}

// signCrossCertificate makes the file of the cross-certificate.
func (m *companyMaker) signCrossCertificate(ctx context.Context, v companyVouch) ([]byte, error) {
	params, tbs, err := v.cross()
	if err != nil {
		return nil, err
	}
	s, g, err := m.next(ctx, kindCrossCertificate, v.By)
	if err != nil {
		return nil, err
	}
	sig, err := pki.SignCross(nil, g, params, tbs)
	if err != nil {
		return nil, ownErr(err, "the cross-certificate was not signed")
	}
	der, err := pki.AssembleCross(tbs, sig, params.Signer, params.Root)
	if err != nil {
		return nil, ownErr(err, "the cross-certificate was not made")
	}
	return pki.EncodeCross(der), m.count(s, digestHex(sig))
}

// signNextCRL makes the file of the next CRL of By. A key on a card may be born without one until it certifies something
// (record 0006, rule 55), and a cross-certificate is such a thing.
func (m *companyMaker) signNextCRL(ctx context.Context, v companyVouch) ([]byte, error) {
	params, tbs, err := v.nextCRL()
	if err != nil {
		return nil, err
	}
	s, g, err := m.next(ctx, kindCRL, v.By)
	if err != nil {
		return nil, err
	}
	sig, err := pki.SignCRL(nil, g, params, tbs)
	if err != nil {
		return nil, ownErr(err, "the CRL of %s was not signed", v.By)
	}
	der, err := pki.AssembleCRL(tbs, sig, params.Root)
	if err != nil {
		return nil, ownErr(err, "the CRL of %s was not made", v.By)
	}
	return pki.EncodeCRL(der), m.count(s, digestHex(sig))
}

// crlFileName is the name of the CRL of a root key in a trust set.
func crlFileName(label string) string { return files.CRLFile(label) }

// companyExtras are the CRLs and the vouches of a trust set, which not every set has: the CRLs by the label of their key,
// and the files of the vouches by their name in the set.
type companyExtras struct {
	crls, vouches map[string][]byte
}

// names are the names of the files in the set, in order.
func (x companyExtras) names() []string {
	names := slices.Collect(maps.Keys(x.vouches))
	for label := range x.crls {
		names = append(names, files.CRLFile(label))
	}
	slices.Sort(names)
	return names
}

// files are the files by their name in the set.
func (x companyExtras) files() map[string][]byte {
	out := maps.Clone(x.vouches)
	if out == nil {
		out = map[string][]byte{}
	}
	for label, data := range x.crls {
		out[files.CRLFile(label)] = data
	}
	return out
}

// carried are the CRLs and the vouches that a set at the time t keeps from this one, the set old: every CRL of a key that
// is on the list, as it is, and each vouch of a key on the list for another one on it that has not ended. A file that is
// not one of these, or that its reader refuses, stops the ceremony before a key is asked.
func (x companyExtras) carried(old *companyOld, t time.Time) (companyExtras, error) {
	out := companyExtras{crls: map[string][]byte{}, vouches: map[string][]byte{}}
	place := func(label string) int {
		return slices.IndexFunc(old.list.Roots, func(r rootlist.Root) bool { return r.Label == label })
	}
	for _, label := range slices.Sorted(maps.Keys(x.crls)) {
		at := place(label)
		if at < 0 {
			return out, ownf("the previous trust set has a CRL of the label %s, and its root list has no such key", label)
		}
		if _, err := pki.ReadCRL(x.crls[label], old.certs[at]); err != nil {
			return out, ownErr(err, "the CRL of %s in the previous trust set cannot be read", label)
		}
		out.crls[label] = x.crls[label]
	}
	for _, name := range slices.Sorted(maps.Keys(x.vouches)) {
		label, by, ok := files.VouchLabels(name)
		if !ok || place(label) < 0 || place(by) < 0 {
			return out, ownf("the previous trust set has a vouch that is not one of a key of its root list for another")
		}
		vouch, cross, _ := companyVouchNames(label, by)
		made, err := pki.ReadCross(x.vouches[cross], old.certs[place(by)], old.certs[place(label)])
		if err != nil || (len(x.vouches[vouch]) == 0) != old.certificateOnly() {
			return out, ownErr(err, "the vouches of %s for %s in the previous trust set cannot be read", by, label)
		}
		// Both vouches of a pair are made at one time and end at one time.
		if made.NotAfter.After(t) {
			out.vouches[name] = x.vouches[name]
		}
	}
	return out, nil
}

// judgeCarried holds the CRLs and the vouches of a new trust set to those that it carries on: each file of carried stands in
// set as it is, but the names signs, which the ceremony signs and another judge holds, and no other CRL or vouch is there.
func judgeCarried(what string, carried companyExtras, set map[string][]byte, signs ...string) error {
	want := carried.files()
	for _, name := range signs {
		if len(set[name]) == 0 {
			return artifactErr(what, name, "is not in the trust set")
		}
		delete(want, name)
	}
	made, _ := extrasOf(set)
	for _, name := range made.names() {
		if _, ok := want[name]; !ok && !slices.Contains(signs, name) {
			return artifactErr(what, name, "is neither made in this ceremony nor carried on from the set before")
		}
	}
	for _, name := range slices.Sorted(maps.Keys(want)) {
		if !bytes.Equal(set[name], want[name]) {
			return artifactErr(what, name, "is not as it was in the set before")
		}
	}
	return nil
}

// writeCompanySet writes a trust set of a company whole or not at all: the files that stand in the folder dir, and the vouches
// in the one folder below it.
func writeCompanySet(w *fsx.Writer, dir string, made []CompanyFile) error {
	var set, vouches []fsx.NewFile
	var folder string
	for _, f := range made {
		name, ok := strings.CutPrefix(f.Path, dir+"/")
		if !ok {
			continue
		}
		if sub, file, below := strings.Cut(name, "/"); below {
			folder = sub
			vouches = append(vouches, fsx.NewFile{Name: file, Data: f.Data, Perm: trustset.FileMode})
			continue
		}
		set = append(set, fsx.NewFile{Name: name, Data: f.Data, Perm: trustset.FileMode})
	}
	if folder == "" {
		return w.WriteSet(dir, set)
	}
	return w.WriteSetWithFolder(dir, set, folder, vouches)
}

// extrasOf splits the files of a trust set by name: the CRLs and the vouches, and how many others there are.
func extrasOf(set map[string][]byte) (x companyExtras, others int) {
	x = companyExtras{crls: map[string][]byte{}, vouches: map[string][]byte{}}
	for name, data := range set {
		switch {
		case files.IsCRLName(name):
			x.crls[strings.TrimSuffix(strings.TrimPrefix(name, "crl-"), ".pem")] = data
		case files.IsVouchName(name):
			x.vouches[name] = data
		default:
			others++
		}
	}
	return x, others
}
