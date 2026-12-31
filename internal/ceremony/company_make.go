package ceremony

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/trustset"
)

// This file makes the artifacts of the birth of a company's root on two root cards from keys that the cards hold
// already (record 0003, rule 31). It opens no card, asks no person and writes no file: the caller gives a signer for
// each key, and gets bytes with their paths. company_check.go judges the bytes before they are given out.

// CompanyKey names one key of the birth: a label and a purpose of the cards (package port).
type CompanyKey struct{ Label, Purpose string }

// CompanySignature is one signature of the plan of the birth.
type CompanySignature struct {
	// N is the place in the plan, from 1.
	N int
	// Label and Purpose name the key that signs, on the card of the label.
	Label, Purpose string
	// Kind is the kind of the signature, and Reason the reason of a revocation.
	Kind, Reason string
	// File is the file that holds the signature. "<number>-*" stands for the name of the trust set, which the list
	// decides, and "<fingerprint of A>" and "<pin of A>" for what names the key.
	File string
}

// companyReasons are the revocation signatures that are made at birth (record 0007, rule 21).
var companyReasons = []string{"compromised", "superseded"}

// PlanCompanySignatures lists every signature of the birth in the order that they are made: everything that the card
// of the first label signs, then everything that the card of the second signs. On each card the OpenPGP primary
// signs before the X.509 root, so that each key is used in one stretch. The first root list has one signature
// (docs/reference/root-list.md, "Who signs"). The key of the second label makes it, because the list needs the
// certificates of both cards: so no card is used again. Each signature takes one touch. The sequence is the number
// of the trust set; it changes the folder alone.
func PlanCompanySignatures(labels [2]string, sequence int64) []CompanySignature {
	return planCompanySignatures(labels[:], sequence, false)
}

// planCompanySignatures are the signatures of [PlanCompanySignatures]. A certificate root has no OpenPGP primary, so nothing
// of one is signed. A root in the cloud key service has one label, whose key signs the list.
func planCompanySignatures(labels []string, sequence int64, certificateOnly bool) []CompanySignature {
	var out []CompanySignature
	add := func(label, purpose, kind, reason, file string) {
		out = append(out, CompanySignature{N: len(out) + 1, Label: label, Purpose: purpose, Kind: kind, Reason: reason, File: file})
	}
	set := fmt.Sprintf("%s/%d-*/", trustDir, sequence)
	for i, l := range labels {
		if !certificateOnly {
			add(l, port.PurposeOpenPGPPrimary, kindPrimarySelf, "", set+trustset.KeyringFile)
			for _, r := range companyReasons {
				add(l, port.PurposeOpenPGPPrimary, kindPrimaryRevocation, r, "<fingerprint of "+l+">."+r+".asc")
			}
		}
		add(l, port.PurposeX509Root, kindRootCertificate, "", set+trustset.CABundleFile)
		add(l, port.PurposeX509Root, kindRootRemoval, "", "<pin of "+l+">.removal.jws")
		if i == len(labels)-1 {
			add(l, port.PurposeX509Root, kindRootList, "", set+trustset.RootListJWSFile)
		}
	}
	return out
}

// companyKeyNames are the texts that are signed into the two keys of a label: the common name of the root certificate and the user ID of the
// OpenPGP primary. The plan shows them and the signing takes them from here.
func companyKeyNames(name, address, label string, test bool) (certificateName, userID string, err error) {
	if certificateName, err = pki.RootCommonName(name, label, test); err != nil {
		return "", "", fmt.Errorf("the name of the root certificate: %w", err)
	}
	if userID, err = openpgp.UserID(name, label, address, test); err != nil {
		return "", "", fmt.Errorf("the user ID of the OpenPGP primary: %w", err)
	}
	return certificateName, userID, nil
}

// companyTexts are the texts of [companyKeyNames] for a root of either kind: a certificate root has no release address, so
// it has no user ID.
func companyTexts(certificateOnly bool, name, address, label string, test bool) (certificateName, userID string, err error) {
	if !certificateOnly {
		return companyKeyNames(name, address, label, test)
	}
	if address != "" {
		return "", "", errors.New("a certificate root has a release address, and no key of it could hold one")
	}
	if certificateName, err = pki.RootCommonName(name, label, test); err != nil {
		return "", "", fmt.Errorf("the name of the root certificate: %w", err)
	}
	return certificateName, "", nil
}

// companyPurposes are the purposes of the keys of one label, in the order of their slots.
func companyPurposes(certificateOnly, recovery bool) []string {
	purposes := []string{port.PurposeX509Root}
	if !certificateOnly {
		purposes = append(purposes, port.PurposeOpenPGPPrimary)
	}
	if recovery {
		purposes = append(purposes, port.PurposeBackupRecovery)
	}
	return purposes
}

// companySetNames are the names of the files of a trust set of a company's root. That of a certificate root has no keyring.
func companySetNames(certificateOnly bool) []string {
	if certificateOnly {
		return trustset.FileNames()
	}
	return append(trustset.FileNames(), trustset.KeyringFile)
}

// companyKeyEnd is the end of the certificate and of the primary of a key born at t.
func companyKeyEnd(t time.Time) (time.Time, error) {
	return pki.AddMonths(t, pki.RootValidityMonths)
}

// CompanyMakeIn is what [MakeCompany] needs.
type CompanyMakeIn struct {
	// Name and Address are the name and the release address of ritueel.yaml. Test marks test roots.
	Name, Address string
	Test          bool
	// CertificateOnly is that of the plan: the root has no GPG release key, and then Address is empty.
	CertificateOnly bool
	// Time is the ceremony time, in whole seconds: the creation time of the primaries too.
	Time time.Time
	// Sequence is the trust sequence of the first trust set: the number after those that stand under trust/, 1 or
	// more. The list is the first one that a host trusts.
	Sequence int64
	// LastRecordSHA256 is the SHA-256 of the last ceremony record of the history, in lower-case hexadecimal. It is
	// empty when no record comes before the birth, and it is needed when Sequence is above 1.
	LastRecordSHA256 string
	// Labels are the labels of the two root cards, in order.
	Labels [2]string
	// OneLabel is true for a root in the cloud key service, which has one label: the second of Labels is then empty. An
	// empty label without it is refused.
	OneLabel bool
	// Serials are the certificate serials of the plan, by label.
	Serials map[string]*big.Int
	// Attested are the public keys that the attestations of the cards name, as DER SubjectPublicKeyInfo.
	Attested map[CompanyKey][]byte
	// Recovery are the public files of the backup recovery keys, by label, as their proof at birth gave them. Empty
	// when the bundle has no such key; else one for each label, and Attested holds its key.
	Recovery map[string][]byte
	// Signer gives the signer of a key. It is asked when the plan needs a key that is not the one it gave last, so the
	// caller may end the use of the key before. At a birth that is once for each key.
	Signer func(ctx context.Context, key CompanyKey) (crypto.Signer, error)
	// Before is called before each signature, and After with the digest of each that was made, as the journal of
	// signatures holds it. An error of either stops. Both may be nil. A signature that was made but failed its
	// read-back gets Before and no After: the caller treats a Before without an After as possibly signed.
	Before func(CompanySignature) error
	After  func(s CompanySignature, signatureSHA256 string) error
}

// labels are the labels of the birth, in order.
func (in *CompanyMakeIn) labels() []string {
	if in.OneLabel {
		return in.Labels[:1]
	}
	return in.Labels[:]
}

// CompanyFile is a file of the birth. Path is in the bundle, or a name only for a file that goes outside it.
type CompanyFile struct {
	Path string
	Data []byte
}

// CompanyMade is what [MakeCompany] returns.
type CompanyMade struct {
	// SetDir is the folder of the first trust set.
	SetDir string
	// Files are the files of the bundle, in path order.
	Files []CompanyFile
	// Outside are the revocation signatures and the removal authorisations, in path order. They go to a folder apart
	// and never into the bundle (record 0007, rule 23).
	Outside []CompanyFile
	// Answer are the two files of the answer of an intermediate, in path order. Only [RenewCompany] gives them.
	Answer []CompanyFile
}

// companyMaker is one run of [MakeCompany].
type companyMaker struct {
	in      CompanyMakeIn
	plan    []CompanySignature
	made    int
	signers map[CompanyKey]*gateSigner
	public  map[CompanyKey]*ecdsa.PublicKey

	certs, primaries map[string][]byte
	prints           map[string]string
	outside          []CompanyFile
}

// MakeCompany makes the root certificate, the OpenPGP primary with its two revocation signatures and the removal
// authorisation of each of the two keys, and the first trust set of both. It makes the signatures of
// [PlanCompanySignatures], each once and in order, and no other. The result is judged, and returned only when the
// judge accepts it. Any error gives no result, and nothing is tried again.
func MakeCompany(ctx context.Context, in CompanyMakeIn) (made *CompanyMade, err error) {
	m := &companyMaker{
		in: in, plan: planCompanySignatures(in.labels(), in.Sequence, in.CertificateOnly),
		signers: map[CompanyKey]*gateSigner{}, public: map[CompanyKey]*ecdsa.PublicKey{},
		certs: map[string][]byte{}, primaries: map[string][]byte{}, prints: map[string]string{},
	}
	err = guardMake("card or key", func() error {
		if err := m.check(); err != nil {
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
		return nil, fmt.Errorf("the artifacts of the company's root were not made: %w", err)
	}
	return made, nil
}

// check refuses everything that can be seen before a key is asked.
func (m *companyMaker) check() error {
	in := m.in
	a, b, labels := in.Labels[0], in.Labels[1], in.labels()
	if in.Signer == nil || a >= b && !in.OneLabel {
		return ownf("the input is not whole, or the two labels are not in order")
	}
	if in.OneLabel && (a == "" || b != "" || len(in.Recovery) != 0) {
		return ownf("a root of one label has a second label or a recovery file")
	}
	if in.Time.IsZero() || in.Time.Nanosecond() != 0 {
		return ownf("the ceremony time is not in whole seconds")
	}
	if in.Sequence < 1 {
		return ownf("the trust sequence is below 1")
	}
	if (in.Sequence > 1 || in.LastRecordSHA256 != "") && !files.IsDigest(in.LastRecordSHA256) {
		return ownf("the digest of the last record is not one, or is missing after sequence 1")
	}
	purposes := companyPurposes(in.CertificateOnly, len(in.Recovery) != 0)
	if len(in.Attested) != len(labels)*len(purposes) || (len(in.Recovery) != 0 && len(in.Recovery) != 2) || len(in.Serials) != len(labels) {
		return ownf("the keys, the serials or the recovery files are not those of the two labels")
	}
	if err := m.checkKeys(labels, purposes, map[string]bool{}); err != nil {
		return err
	}
	if !in.OneLabel && in.Serials[a].Cmp(in.Serials[b]) == 0 {
		return ownf("the two certificates have one serial")
	}
	return nil
}

// checkKeys holds the names, the serials, the attested keys and the recovery files of the labels to their form, and
// takes the public keys from them. seen are the keys, as DER, that none of them may be.
func (m *companyMaker) checkKeys(labels, purposes []string, seen map[string]bool) error {
	in := m.in
	for _, l := range labels {
		if _, _, err := companyTexts(in.CertificateOnly, in.Name, in.Address, l, in.Test); err != nil {
			return ownErr(err, "the name, the label or the release address is refused")
		}
		if err := pki.CheckSerial(in.Serials[l]); err != nil {
			return ownErr(err, "the serial of the certificate %s is refused", l)
		}
		for _, purpose := range purposes {
			key := CompanyKey{l, purpose}
			parsed, err := x509.ParsePKIXPublicKey(in.Attested[key])
			pub, ok := parsed.(*ecdsa.PublicKey)
			if err != nil || !ok {
				return ownErr(err, "there is no attested key %s of the label %s", purpose, l)
			}
			// Every key of the birth is on P-384: the root, the primary and the recovery key.
			if pub.Curve != elliptic.P384() {
				return ownf("the attested key %s of the label %s is not on the curve P-384", purpose, l)
			}
			if seen[string(in.Attested[key])] {
				return ownf("one key is given twice")
			}
			seen[string(in.Attested[key])] = true
			m.public[key] = pub
		}
		if len(in.Recovery) != 0 {
			spki, err := rootcard.ReadRecoveryPublicKey(in.Recovery[l])
			if err != nil || !bytes.Equal(spki, in.Attested[CompanyKey{l, port.PurposeBackupRecovery}]) {
				return ownErr(err, "the recovery file of the key %s is not the public file of its attested recovery key", l)
			}
		}
	}
	return nil
}

// signer is the gated signer of a key, asked for when the plan needs it. It is kept until another key is needed: the
// caller may end the use of a key then, so a key that comes back is asked for again. A signer of another key than the
// attested one is refused before it signs.
func (m *companyMaker) signer(ctx context.Context, key CompanyKey) (*gateSigner, error) {
	if g := m.signers[key]; g != nil {
		return g, nil
	}
	clear(m.signers)
	s, err := m.in.Signer(ctx, key)
	if err != nil {
		return nil, ownErr(err, "the %s key of the label %s was not opened", key.Purpose, key.Label)
	}
	if isNilValue(s) {
		return nil, ownf("there is no signer of the %s key of the label %s", key.Purpose, key.Label)
	}
	pub, ok := s.Public().(*ecdsa.PublicKey)
	if !ok || !m.public[key].Equal(pub) {
		return nil, ownf("the signer of the %s key of the label %s holds another key than the attested one", key.Purpose, key.Label)
	}
	m.signers[key] = &gateSigner{Signer: s}
	return m.signers[key], nil
}

// next holds the signature that is about to be made to the plan and arms its signer for one signature.
func (m *companyMaker) next(ctx context.Context, kind, label string) (CompanySignature, *gateSigner, error) {
	if err := ctx.Err(); err != nil {
		return CompanySignature{}, nil, err
	}
	if m.made >= len(m.plan) || m.plan[m.made].Kind != kind || m.plan[m.made].Label != label {
		return CompanySignature{}, nil, ownf("the signature %d is not the one that the plan lists at that place", m.made+1)
	}
	s := m.plan[m.made]
	g, err := m.signer(ctx, CompanyKey{s.Label, s.Purpose})
	if err != nil {
		return s, nil, err
	}
	if m.in.Before != nil {
		if err := m.in.Before(s); err != nil {
			return s, nil, err
		}
	}
	g.armed = true
	return s, g, nil
}

// count notes a signature that was made.
func (m *companyMaker) count(s CompanySignature, sha string) error {
	m.made++
	if m.in.After != nil {
		return m.in.After(s, sha)
	}
	return nil
}

// sign makes the signatures of the plan and the trust set.
func (m *companyMaker) sign(ctx context.Context) (*trustset.Set, error) {
	labels := m.in.labels()
	for i, l := range labels {
		if !m.in.CertificateOnly {
			if err := m.signPrimary(ctx, l); err != nil {
				return nil, err
			}
		}
		if err := m.signCertificate(ctx, l); err != nil {
			return nil, err
		}
		if err := m.signRemoval(ctx, l); err != nil {
			return nil, err
		}
		if i == len(labels)-1 {
			return m.signList(ctx, l)
		}
	}
	return nil, ownf("no key signs the root list")
}

func (m *companyMaker) signPrimary(ctx context.Context, l string) error {
	t := m.in.Time
	s, g, err := m.next(ctx, kindPrimarySelf, l)
	if err != nil {
		return err
	}
	_, uid, err := companyKeyNames(m.in.Name, m.in.Address, l, m.in.Test)
	if err != nil {
		return err
	}
	end, err := companyKeyEnd(t)
	if err != nil {
		return err
	}
	cert, err := openpgp.NewPrimary(nil, openpgp.PrimaryParams{Key: g, CreationTime: t, CeremonyTime: t, ExpiresAt: end, UserID: uid})
	if err != nil {
		return ownErr(err, "the OpenPGP primary of %s was not made", l)
	}
	m.primaries[l] = cert
	if m.prints[l], err = openpgp.Fingerprint(m.public[CompanyKey{l, s.Purpose}], t); err != nil {
		return err
	}
	// The self-signature is the last packet of the certificate; its digest is that of the whole packet.
	_, sig, ok := bytes.Cut(cert, []byte(uid))
	if !ok {
		return ownf("the OpenPGP primary of %s does not hold its user ID", l)
	}
	if err := m.count(s, digestHex(sig)); err != nil {
		return err
	}
	for _, word := range companyReasons {
		s, g, err := m.next(ctx, kindPrimaryRevocation, l)
		if err != nil {
			return err
		}
		reason, ok := reasonOf(word)
		if !ok || s.Reason != word {
			return ownf("the reason %s is not the one of the plan", word)
		}
		pkt, err := openpgp.RevocationSignature(nil, openpgp.PrimaryParams{Key: g, CreationTime: t, CeremonyTime: t}, reason)
		if err != nil {
			return ownErr(err, "a revocation signature of %s was not made", l)
		}
		file, err := armouredRevocation(pkt, m.in.Test)
		if err != nil {
			return ownErr(err, "a revocation file of %s was not written", l)
		}
		m.outside = append(m.outside, CompanyFile{Path: m.prints[l] + "." + word + ".asc", Data: file})
		if err := m.count(s, digestHex(pkt)); err != nil {
			return err
		}
	}
	return nil
}

// armouredRevocation is the file of a revocation signature (docs/reference/revocation-material.md, "The armoured
// form"). A test root says so in the one header that the block may carry.
func armouredRevocation(pkt []byte, test bool) ([]byte, error) {
	var header map[string]string
	if test {
		header = map[string]string{"Comment": "TEST ONLY"}
	}
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, openpgp.RevocationArmourType, header)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(pkt); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	buf.WriteByte('\n')
	return buf.Bytes(), nil
}

func (m *companyMaker) signCertificate(ctx context.Context, l string) error {
	s, g, err := m.next(ctx, kindRootCertificate, l)
	if err != nil {
		return err
	}
	pub := m.public[CompanyKey{l, s.Purpose}]
	params := pki.RootParams{Name: m.in.Name, Label: l, Test: m.in.Test, CeremonyTime: m.in.Time, Key: pub, Serial: m.in.Serials[l]}
	tbs, err := pki.RootTBS(params)
	if err != nil {
		return ownErr(err, "the root certificate of %s was not planned", l)
	}
	sig, err := pki.SignRoot(nil, g, params, tbs)
	if err != nil {
		return ownErr(err, "the root certificate of %s was not signed", l)
	}
	if m.certs[l], err = pki.Assemble(tbs, sig, pub); err != nil {
		return ownErr(err, "the root certificate of %s was not made", l)
	}
	return m.count(s, digestHex(sig))
}

// trustsetSigner is the signer of the X.509 key of a label for the list and the authorisation.
func (m *companyMaker) trustsetSigner(l string, g *gateSigner) (trustset.Signer, error) {
	cert, err := x509.ParseCertificate(m.certs[l])
	if err != nil {
		return nil, ownErr(err, "the certificate of %s does not parse", l)
	}
	return trustset.NewKeySigner(l, cert, g)
}

func (m *companyMaker) signRemoval(ctx context.Context, l string) error {
	s, g, err := m.next(ctx, kindRootRemoval, l)
	if err != nil {
		return err
	}
	signer, err := m.trustsetSigner(l, g)
	if err != nil {
		return err
	}
	text, err := trustset.NewRemoval(signer)
	if err != nil {
		return ownErr(err, "the removal authorisation of %s was not made", l)
	}
	sig, err := base64.RawURLEncoding.DecodeString(text[strings.LastIndexByte(text, '.')+1:])
	if err != nil {
		return ownErr(err, "the removal authorisation of %s does not read", l)
	}
	m.outside = append(m.outside, CompanyFile{Path: digestHex(m.in.Attested[CompanyKey{l, s.Purpose}]) + ".removal.jws", Data: []byte(text)})
	return m.count(s, digestHex(sig))
}

func (m *companyMaker) signList(ctx context.Context, l string) (*trustset.Set, error) {
	labels := m.in.labels()
	roots := make([]trustset.Root, 0, len(labels))
	for _, label := range labels {
		roots = append(roots, trustset.Root{Label: label, X509SPKISHA256: digestHex(m.in.Attested[CompanyKey{label, port.PurposeX509Root}]),
			OpenPGPFingerprint: m.prints[label]})
	}
	in := trustset.Input{Sequence: m.in.Sequence, First: true, LastRecordSHA256: m.in.LastRecordSHA256,
		SignedAt: m.in.Time, Roots: roots, Certificates: m.certs, OpenPGPCertificates: m.primaries}
	if m.in.CertificateOnly {
		in.OpenPGPCertificates = nil
	}
	d, err := trustset.NewDraft(in)
	if err != nil {
		return nil, ownErr(err, "the first root list was not made")
	}
	s, g, err := m.next(ctx, kindRootList, l)
	if err != nil {
		return nil, err
	}
	signer, err := m.trustsetSigner(l, g)
	if err != nil {
		return nil, err
	}
	// An error of After is returned as it is, as at the other signatures: Sign keeps only its text.
	var stopped error
	set, err := d.Sign([]trustset.Signer{signer}, func(signed trustset.Signed) error {
		stopped = m.count(s, signed.SignatureSHA256)
		return stopped
	})
	if stopped != nil {
		return nil, stopped
	}
	if err != nil {
		return nil, ownErr(err, "the first trust set was not made")
	}
	return set, nil
}

// result puts the files together and gives them out only when the judge accepts them.
func (m *companyMaker) result(set *trustset.Set) (*CompanyMade, error) {
	if m.made != len(m.plan) {
		return nil, ownf("not every signature of the plan was made")
	}
	made := &CompanyMade{SetDir: trustDir + "/" + set.Name(), Outside: m.outside}
	for _, f := range set.Files() {
		made.Files = append(made.Files, CompanyFile{Path: made.SetDir + "/" + f.Name, Data: f.Data})
	}
	for l, data := range m.in.Recovery {
		made.Files = append(made.Files, CompanyFile{Path: recoveryPath(l), Data: slices.Clone(data)})
	}
	byPath := func(a, b CompanyFile) int { return strings.Compare(a.Path, b.Path) }
	slices.SortFunc(made.Files, byPath)
	slices.SortFunc(made.Outside, byPath)
	if err := judgeCompany(m.in, made); err != nil {
		return nil, err
	}
	return made, nil
}

// recoveryPath is the public file of the backup recovery key of a label.
func recoveryPath(label string) string { return rootsDir + "/" + label + "/recovery.pub.pem" }
