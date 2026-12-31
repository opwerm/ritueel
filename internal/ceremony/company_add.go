package ceremony

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/rootlist"
	"ritueel.id/ritueel/internal/trustset"
)

// This file makes the artifacts of the ceremony that adds a root key to a company's root (record 0007, rules 5 to 7
// and 9): the papers of the new key, as at a birth; the two vouches of one old key for it, with the CRL of that old
// key; and the next root list, which every old key and the new key sign. The certificates and the primaries of the old
// keys are copied byte for byte. It opens no card, asks no person and writes no file. company_add_check.go judges the
// bytes before they are given out.

// The kinds of the signatures of the key that vouches, beside [kindOpenPGPVouch].
const (
	kindCrossCertificate = files.KindCrossCertificate
	kindCRL              = files.KindCRL
)

// companyVouchNames are the names in the trust set of what the key by makes for the key label: the certification of
// the primary, the cross-certificate and the CRL (docs/reference/transitions.md, docs/reference/crl.md).
func companyVouchNames(label, by string) (vouch, cross, crl string) {
	return files.CompanyVouchFiles(label, by)
}

// companyVouches are the names of the vouches alone. For a certificate root it is the cross-certificate only.
func companyVouches(label, by string, certificateOnly bool) []string {
	return files.CompanyVouches(label, by, certificateOnly)
}

// PlanCompanyAddSignatures lists every signature of the ceremony that adds the key label to the keys old, in the order
// that they are made: first what the new key signs for itself, then what the key by signs to vouch for it, and last the
// root list, which every key signs in label order (record 0006, rule 18). So nothing that a host reads holds the new
// key before every other artifact of it is made. Each signature takes one touch. No old key extends itself here: a
// change of the root keys runs alone (record 0007, rule 9). crls are the old keys that sign a CRL beside the key by: each signs it
// (record 0006, rule 24), right before its signature of the list, so that its card is needed once. A certificate root has no
// OpenPGP primary, so nothing of one is signed and none is vouched for.
func PlanCompanyAddSignatures(certificateOnly bool, old []string, label, by string, sequence int64, crls ...string) []CompanySignature {
	var out []CompanySignature
	add := func(l, purpose, kind, reason, file string) {
		if certificateOnly && purpose == port.PurposeOpenPGPPrimary {
			return
		}
		out = append(out, CompanySignature{N: len(out) + 1, Label: l, Purpose: purpose, Kind: kind, Reason: reason, File: file})
	}
	set := fmt.Sprintf("%s/%d-*/", trustDir, sequence)
	add(label, port.PurposeOpenPGPPrimary, kindPrimarySelf, "", set+trustset.KeyringFile)
	for _, r := range companyReasons {
		add(label, port.PurposeOpenPGPPrimary, kindPrimaryRevocation, r, "<fingerprint of "+label+">."+r+".asc")
	}
	add(label, port.PurposeX509Root, kindRootCertificate, "", set+trustset.CABundleFile)
	add(label, port.PurposeX509Root, kindRootRemoval, "", "<pin of "+label+">.removal.jws")

	vouch, cross, crl := companyVouchNames(label, by)
	add(by, port.PurposeOpenPGPPrimary, kindOpenPGPVouch, "", set+vouch)
	add(by, port.PurposeX509Root, kindCrossCertificate, "", set+cross)
	add(by, port.PurposeX509Root, kindCRL, "", set+crl)

	for _, l := range slices.Sorted(slices.Values(append(slices.Clone(old), label))) {
		if l != by && slices.Contains(crls, l) {
			add(l, port.PurposeX509Root, kindCRL, "", set+files.CRLFile(l))
		}
		add(l, port.PurposeX509Root, kindRootList, "", set+trustset.RootListJWSFile)
	}
	return out
}

// CompanyAddIn is what [AddCompanyKey] needs.
type CompanyAddIn struct {
	// Name and Address are the name and the release address of ritueel.yaml, and Test its test mark. They must be the
	// ones that the certificates and the user IDs of the previous set carry.
	Name, Address string
	Test          bool
	// CertificateOnly is the marker of the plan of the birth: a root without an OpenPGP primary. Address is empty then.
	CertificateOnly bool
	// Time is the ceremony time, in whole seconds: the creation time of the new primary too.
	Time time.Time
	// Sequence is the trust sequence of the new set, and LastRecordSHA256 the end of the history.
	Sequence         int64
	LastRecordSHA256 string
	// Previous are the files of the newest trust set, by their name in it: those of every set, and the CRLs and the
	// vouches that it has. A key that has a CRL signs its next one, and a vouch is carried on until it ends.
	Previous map[string][]byte
	// Entries are the entries that the next CRL of each old key must have, by its label: those of [NextCRLEntries].
	Entries map[string][]pki.CRLEntry
	// Earlier and DeadNumbers are the history of the root lists, as trustset.Input takes them.
	Earlier     []history.RootList
	DeadNumbers []int64
	// Label is the new key, a label that no key ever had, and Voucher the old key that vouches for it.
	Label, Voucher string
	// Serial and CrossSerial are the serials of the new root certificate and of the cross-certificate, from the plan.
	Serial, CrossSerial *big.Int
	// Attested are the public keys of the new label that the attestations of its card name, as DER SubjectPublicKeyInfo.
	Attested map[CompanyKey][]byte
	// Recovery is the public file of the backup recovery key of the new card, or empty. Attested then holds its key.
	Recovery []byte
	// Signer, Before and After are as in [CompanyMakeIn]. Signer is asked for the keys of every old label and of Label.
	Signer func(ctx context.Context, key CompanyKey) (crypto.Signer, error)
	Before func(CompanySignature) error
	After  func(s CompanySignature, signatureSHA256 string) error
}

// previous reads the set before, seen from the key of the label.
func (in CompanyAddIn) previous(label string) (*companyOld, error) {
	want, count := companySetNames(in.CertificateOnly), "four"
	if in.CertificateOnly {
		count = "three"
	}
	_, others := extrasOf(in.Previous)
	for _, name := range want {
		if len(in.Previous[name]) == 0 || others != len(want) {
			return nil, ownf("the previous trust set is not the %s files of every set and its CRLs and vouches", count)
		}
	}
	return readCompanyOld(CompanyRenewIn{Name: in.Name, Address: in.Address, Test: in.Test, CertificateOnly: in.CertificateOnly, Label: label,
		PreviousList: in.Previous[trustset.RootListFile], PreviousCABundle: in.Previous[trustset.CABundleFile],
		PreviousKeyring: in.Previous[trustset.KeyringFile]})
}

// crlLabels are the labels of the old keys that sign a CRL in this ceremony, in order: the key that vouches, and each one
// that has a CRL or must revoke a certificate in its first one. Every old key signs the root list, and a key signs its CRL at
// each ceremony in which it signs (record 0006, rule 24).
func (in CompanyAddIn) crlLabels(old *companyOld) (labels []string) {
	for _, r := range old.list.Roots {
		if r.Label == in.Voucher || in.Previous[crlFileName(r.Label)] != nil || len(in.Entries[r.Label]) > 0 {
			labels = append(labels, r.Label)
		}
	}
	return labels
}

// makeIn is the input as the parts of the birth take it: the one new key.
func (in CompanyAddIn) makeIn() CompanyMakeIn {
	out := CompanyMakeIn{Name: in.Name, Address: in.Address, Test: in.Test, CertificateOnly: in.CertificateOnly, Time: in.Time, Sequence: in.Sequence, LastRecordSHA256: in.LastRecordSHA256,
		Serials: map[string]*big.Int{in.Label: in.Serial}, Attested: in.Attested, Signer: in.Signer, Before: in.Before, After: in.After}
	if len(in.Recovery) != 0 {
		out.Recovery = map[string][]byte{in.Label: in.Recovery}
	}
	return out
}

// companyAdder is one run of [AddCompanyKey].
type companyAdder struct {
	companyMaker
	add CompanyAddIn
	old *companyOld
	// extras are the CRLs and the vouches of the set before that are carried on, and with them what this ceremony makes.
	extras companyExtras
}

// AddCompanyKey makes the signatures of [PlanCompanyAddSignatures], each once and in order, and the next trust set,
// which holds the old keys as they were and the new key. The result is judged, and returned only when the judge accepts
// it. Any error gives no result, and nothing is tried again: the new key is then in no list that a host takes.
func AddCompanyKey(ctx context.Context, in CompanyAddIn) (made *CompanyMade, err error) {
	m := &companyAdder{add: in, companyMaker: companyMaker{in: in.makeIn(),
		signers: map[CompanyKey]*gateSigner{}, public: map[CompanyKey]*ecdsa.PublicKey{},
		certs: map[string][]byte{}, primaries: map[string][]byte{}, prints: map[string]string{},
	}}
	err = guardMake("card or key", func() error {
		if in.Signer == nil {
			return ownf("the input is not whole, or the ceremony time is not in whole seconds")
		}
		if err := m.check(); err != nil {
			return err
		}
		if err := m.checkNew(); err != nil {
			return err
		}
		set, err := m.sign(ctx)
		if err != nil {
			return err
		}
		made, err = m.result(set)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("the added root key was not made: %w", err)
	}
	return made, nil
}

// CheckCompanyAdd refuses everything that [AddCompanyKey] can refuse before the new key exists: what is wrong with the
// history, the old keys, the label or the serials. The plan of the ceremony is held to it, so that no key is made for a
// ceremony that cannot end. Signer, Attested and Recovery are not looked at.
func CheckCompanyAdd(in CompanyAddIn) error {
	m := &companyAdder{add: in, companyMaker: companyMaker{public: map[CompanyKey]*ecdsa.PublicKey{},
		certs: map[string][]byte{}, primaries: map[string][]byte{}, prints: map[string]string{}}}
	return m.check()
}

// check is [CheckCompanyAdd]. It keeps what the signing needs of the old keys.
func (m *companyAdder) check() (err error) {
	in := m.add
	if in.Time.IsZero() || in.Time.Nanosecond() != 0 {
		return ownf("the input is not whole, or the ceremony time is not in whole seconds")
	}
	if !files.IsDigest(in.LastRecordSHA256) {
		return ownf("the digest of the last record is not one")
	}
	if m.old, err = in.previous(in.Voucher); err != nil {
		return err
	}
	if in.Sequence <= m.old.list.Sequence {
		return ownf("the trust sequence is not above that of the previous list")
	}
	previous, _ := extrasOf(in.Previous)
	if m.extras, err = previous.carried(m.old, in.Time); err != nil {
		return err
	}
	// A root whose list has ended signs nothing: a host would not take the next list from it.
	if in.Time.Before(m.old.list.SignedAt) || !in.Time.Before(m.old.list.ExpiresAt) {
		return ownf("the ceremony time is before the previous root list, or that list has ended")
	}
	if err := pki.CheckSerial(in.CrossSerial); err != nil {
		return ownErr(err, "the serial of the cross-certificate is refused")
	}
	if err := pki.CheckSerial(in.Serial); err != nil {
		return ownErr(err, "the serial of the certificate %s is refused", in.Label)
	}
	taken := []*big.Int{}
	var labels []string
	for i, r := range m.old.list.Roots {
		cert, err := x509.ParseCertificate(m.old.certs[i])
		if err != nil {
			return ownErr(err, "the previous certificate of %s does not parse", r.Label)
		}
		pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
		if !ok {
			return ownf("the certificate of %s does not hold an ECDSA key", r.Label)
		}
		end := cert.NotAfter
		if !in.CertificateOnly {
			if end, err = primaryEnd(m.old.keys[i], m.old.primaries[i].Created()); err != nil {
				return err
			}
			m.public[CompanyKey{r.Label, port.PurposeOpenPGPPrimary}] = m.old.primaries[i].PublicKey()
			m.primaries[r.Label], m.prints[r.Label] = bytes.Join(m.old.keys[i], nil), r.OpenPGPFingerprint
		}
		if !in.Time.Before(cert.NotAfter) || !in.Time.Before(end) {
			return ownf("the certificate or the primary of %s has ended, and it signs this ceremony", r.Label)
		}
		m.public[CompanyKey{r.Label, port.PurposeX509Root}], m.certs[r.Label] = pub, m.old.certs[i]
		labels, taken = append(labels, r.Label), append(taken, cert.SerialNumber)
	}
	// A label names one key for ever (record 0007, rule 4).
	had := slices.Contains(labels, in.Label)
	for _, l := range in.Earlier {
		had = had || slices.ContainsFunc(l.Keys, func(k history.RootKey) bool { return k.Label == in.Label })
	}
	if had {
		return ownf("a root key has already had the label %s: a new key gets a new label", in.Label)
	}
	if in.Serial.Cmp(in.CrossSerial) == 0 {
		return ownf("the two new certificates have one serial")
	}
	for _, n := range taken {
		if n.Cmp(in.Serial) == 0 || n.Cmp(in.CrossSerial) == 0 {
			return ownf("the serial of a new certificate is one that a certificate has already")
		}
	}
	crls := in.crlLabels(m.old)
	m.plan = PlanCompanyAddSignatures(in.CertificateOnly, labels, in.Label, in.Voucher, in.Sequence, crls...)
	for _, l := range crls {
		if _, _, err := m.ownCRL(l).nextCRL(); err != nil {
			return err
		}
	}
	// The next list with the old keys alone: what is wrong with the history is found before a touch.
	_, err = m.draft(labels)
	return err
}

// checkNew holds the new key to the old ones: it is none of them, and none that an earlier root list held (record 0006,
// rule 54). It runs before the first signature.
func (m *companyAdder) checkNew() error {
	in := m.add
	seen := map[string]bool{}
	for key, pub := range m.public {
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			return ownErr(err, "a public key of %s is not written", key.Label)
		}
		seen[string(der)] = true
	}
	purposes := companyPurposes(in.CertificateOnly, len(in.Recovery) != 0)
	if len(in.Attested) != len(purposes) {
		return ownf("the attested keys are not those of the new label")
	}
	if err := m.checkKeys([]string{in.Label}, purposes, seen); err != nil {
		return err
	}
	pin := digestHex(in.Attested[CompanyKey{in.Label, port.PurposeX509Root}])
	fingerprint := ""
	if !in.CertificateOnly {
		var err error
		if fingerprint, err = openpgp.Fingerprint(m.public[CompanyKey{in.Label, port.PurposeOpenPGPPrimary}], in.Time); err != nil {
			return ownErr(err, "the fingerprint of the new primary cannot be computed")
		}
	}
	for _, l := range in.Earlier {
		if slices.ContainsFunc(l.Keys, func(k history.RootKey) bool { return k.Pin == pin || fingerprint != "" && k.Fingerprint == fingerprint }) {
			return ownf("%s: the new key is one that an earlier root list of this bundle held, and a key that left never returns", ReasonRootReturns)
		}
	}
	return nil
}

// draft is the next list of the labels, from the certificates and the primaries that stand by now.
func (m *companyAdder) draft(labels []string) (*trustset.Draft, error) {
	in := m.add
	roots := make([]trustset.Root, 0, len(labels))
	certs, primaries := map[string][]byte{}, map[string][]byte{}
	for _, l := range labels {
		pin := digestHex(in.Attested[CompanyKey{l, port.PurposeX509Root}])
		if i := slices.IndexFunc(m.old.list.Roots, func(r rootlist.Root) bool { return r.Label == l }); i >= 0 {
			pin = m.old.list.Roots[i].X509SPKISHA256
		}
		roots = append(roots, trustset.Root{Label: l, X509SPKISHA256: pin, OpenPGPFingerprint: m.prints[l]})
		certs[l], primaries[l] = m.certs[l], m.primaries[l]
	}
	if in.CertificateOnly {
		primaries = nil
	}
	d, err := trustset.NewDraft(trustset.Input{Sequence: in.Sequence, LastRecordSHA256: in.LastRecordSHA256, SignedAt: in.Time, Roots: roots,
		Certificates: certs, OpenPGPCertificates: primaries, Previous: in.Previous[trustset.RootListFile], Earlier: in.Earlier, DeadNumbers: in.DeadNumbers})
	if err != nil {
		return nil, ownErr(err, "the next root list cannot be made from this history")
	}
	return d, nil
}

// sign makes the signatures of the plan and the next trust set.
func (m *companyAdder) sign(ctx context.Context) (*trustset.Set, error) {
	l := m.add.Label
	if !m.add.CertificateOnly {
		if err := m.signPrimary(ctx, l); err != nil {
			return nil, err
		}
	}
	for _, step := range []func() error{
		func() error { return m.signCertificate(ctx, l) },
		func() error { return m.signRemoval(ctx, l) },
		func() error { return m.signVouches(ctx) },
	} {
		if err := step(); err != nil {
			return nil, err
		}
	}
	return m.signList(ctx)
}

// signVouches makes the certification of the new primary, the cross-certificate of the new X.509 root key and the CRL, all
// by the key that vouches (company_vouch.go).
func (m *companyAdder) signVouches(ctx context.Context) (err error) {
	in := m.add
	v := m.ownCRL(in.Voucher)
	v.Name, v.Address, v.Test, v.For, v.CrossSerial = in.Name, in.Address, in.Test, in.Label, in.CrossSerial
	v.Issuer, v.Target, v.Root = m.primaries[in.Voucher], m.primaries[in.Label], m.certs[in.Label]
	vouch, cross, _ := companyVouchNames(in.Label, in.Voucher)
	if !in.CertificateOnly {
		if m.extras.vouches[vouch], err = m.signCertification(ctx, v); err != nil {
			return err
		}
	}
	if m.extras.vouches[cross], err = m.signCrossCertificate(ctx, v); err != nil {
		return err
	}
	m.extras.crls[in.Voucher], err = m.signNextCRL(ctx, v)
	return err
}

// ownCRL is the part of a vouch that the CRL of the old key of the label needs.
func (m *companyAdder) ownCRL(label string) companyVouch {
	return companyVouch{Time: m.add.Time, Sequence: m.add.Sequence, By: label, Signer: m.certs[label],
		CRL: m.add.Previous[crlFileName(label)], Entries: m.add.Entries[label]}
}

// listSigner is the signer of one key of the list. It takes its place in the plan at the moment that the list asks for
// the signature, so no card is asked for before its turn.
type listSigner struct {
	label string
	cert  *x509.Certificate
	ask   func() (trustset.Signer, error)
}

func (s listSigner) Label() string                  { return s.label }
func (s listSigner) Certificate() *x509.Certificate { return s.cert }

func (s listSigner) SignES384(input []byte) ([]byte, error) {
	signer, err := s.ask()
	if err != nil {
		return nil, err
	}
	return signer.SignES384(input)
}

// signList makes the signatures of the next root list: by every old key, with the certificate that it had before, and
// by the new key, with its new one.
func (m *companyAdder) signList(ctx context.Context) (*trustset.Set, error) {
	var labels []string
	for _, s := range m.plan[m.made:] {
		if s.Kind == kindRootList {
			labels = append(labels, s.Label)
		}
	}
	d, err := m.draft(labels)
	if err != nil {
		return nil, err
	}
	if d.Kind() != trustset.KindAdd || !slices.Equal(d.Required(), labels) {
		return nil, ownf("the next root list does not add one key that every key signs for")
	}
	// An error of the caller is returned as it is, as at the other signatures: Sign keeps only its text.
	var stopped error
	var now CompanySignature
	var signers []trustset.Signer
	for _, l := range labels {
		cert, err := x509.ParseCertificate(m.certs[l])
		if err != nil {
			return nil, ownErr(err, "the certificate of %s does not parse", l)
		}
		signers = append(signers, listSigner{label: l, cert: cert, ask: func() (trustset.Signer, error) {
			if m.made < len(m.plan) && m.plan[m.made].Kind == kindCRL {
				if m.extras.crls[l], stopped = m.signNextCRL(ctx, m.ownCRL(l)); stopped != nil {
					return nil, stopped
				}
			}
			s, g, err := m.next(ctx, kindRootList, l)
			if err != nil {
				stopped = err
				return nil, err
			}
			now = s
			return m.trustsetSigner(l, g)
		}})
	}
	set, err := d.Sign(signers, func(signed trustset.Signed) error {
		stopped = m.count(now, signed.SignatureSHA256)
		return stopped
	})
	if stopped != nil {
		return nil, stopped
	}
	if err != nil {
		return nil, ownErr(err, "the next trust set was not made")
	}
	return set, nil
}

// result puts the files together and gives them out only when the judge accepts them.
func (m *companyAdder) result(set *trustset.Set) (*CompanyMade, error) {
	if m.made != len(m.plan) {
		return nil, ownf("not every signature of the plan was made")
	}
	in := m.add
	made := &CompanyMade{SetDir: trustDir + "/" + set.Name(), Outside: m.outside}
	for _, f := range set.Files() {
		made.Files = append(made.Files, CompanyFile{Path: made.SetDir + "/" + f.Name, Data: f.Data})
	}
	for name, data := range m.extras.files() {
		made.Files = append(made.Files, CompanyFile{Path: made.SetDir + "/" + name, Data: data})
	}
	if len(in.Recovery) != 0 {
		made.Files = append(made.Files, CompanyFile{Path: recoveryPath(in.Label), Data: slices.Clone(in.Recovery)})
	}
	byPath := func(a, b CompanyFile) int { return strings.Compare(a.Path, b.Path) }
	slices.SortFunc(made.Files, byPath)
	slices.SortFunc(made.Outside, byPath)
	if err := judgeCompanyAdd(in, made); err != nil {
		return nil, err
	}
	return made, nil
}
