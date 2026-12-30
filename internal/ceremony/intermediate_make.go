package ceremony

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"maps"
	"math/big"
	"slices"
	"time"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/handoff/answer"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/rootlist"
)

// This file makes what a certificate root signs beside its own renewal: the certificate of an intermediate, the CRL of the
// root (docs/reference/crl.md) and the files of the answer. [RenewCompany] calls it. A key that signs extends itself in the
// same ceremony (record 0007, rule 15), so a ceremony that signs an intermediate is a renewal with two signatures more.

const (
	// kindIntermediate and kindCRL are the kinds of the two signatures (docs/reference/ceremony-record.md, "The plan").
	kindIntermediate = "intermediate-certificate"
	kindCRL          = "crl"
)

// crlFileName is the name of the CRL of a root key in a trust set.
func crlFileName(label string) string { return files.CRLFile(label) }

// CompanyIntermediateIn is the intermediate that the key of a renewal signs in the same ceremony.
type CompanyIntermediateIn struct {
	// Stem is the name of the request, and Request the file <stem>.csr.pem. The caller judged the request and showed it.
	Stem    string
	Request []byte
	// Serial is the serial of the certificate, from the plan.
	Serial *big.Int
	// Plain is nil for a request with a proof, whose limits stand in it. For a plain request it holds what the person set
	// (intermediate_plain.go), and the answer is the certificate alone.
	Plain *PlainIntermediateIn
}

// companyRenewalSignatures are the signatures of a renewal by the card of the label, in the order that they are made: with
// the certificate of an intermediate when stem is not empty, and with the CRL of the key when crl is true. They stand before the
// signature of the root list, which is the last. A certificate root has no signature of an OpenPGP primary.
func companyRenewalSignatures(label string, sequence int64, certificateOnly bool, stem string, crl bool) []CompanySignature {
	all := planCompanyRenewalSignatures(label, sequence, certificateOnly)
	last := len(all) - 1
	out := all[:last:last]
	if stem != "" {
		out = append(out, CompanySignature{Label: label, Purpose: port.PurposeX509Root, Kind: kindIntermediate, File: files.AnswerPaths(stem)[0]})
	}
	if crl {
		out = append(out, CompanySignature{Label: label, Purpose: port.PurposeX509Root, Kind: kindCRL, File: fmt.Sprintf("%s/%d-*/%s", trustDir, sequence, crlFileName(label))})
	}
	out = append(out, all[last])
	for i := range out {
		out[i].N = i + 1
	}
	return out
}

// signatures are the signatures of this renewal. The key signs its CRL when it signs an intermediate, and from its first CRL
// on at each ceremony (docs/reference/crl.md): a trust set never loses a CRL.
func (in CompanyRenewIn) signatures() []CompanySignature {
	stem := ""
	if in.Intermediate != nil {
		stem = in.Intermediate.Stem
	}
	return companyRenewalSignatures(in.Label, in.Sequence, in.CertificateOnly, stem, stem != "" || in.PreviousCRLs[in.Label] != nil)
}

// crlLabels are the labels of the keys whose CRL stands in the next trust set, in order.
func (in CompanyRenewIn) crlLabels() []string {
	labels := slices.Collect(maps.Keys(in.PreviousCRLs))
	if in.Intermediate != nil && !slices.Contains(labels, in.Label) {
		labels = append(labels, in.Label)
	}
	slices.Sort(labels)
	return labels
}

// setFiles are the names of the files of the next trust set: the four of every set, three for a certificate root, then the CRLs.
func (in CompanyRenewIn) setFiles() []string {
	names := companySetNames(in.CertificateOnly)
	for _, l := range in.crlLabels() {
		names = append(names, crlFileName(l))
	}
	return names
}

// checkCRLs reads the CRLs of the previous trust set. One that revokes a certificate is refused: nothing here makes one, and
// the end of the certificate, which the next CRL needs, is not in it.
func (in CompanyRenewIn) checkCRLs(old *companyOld) error {
	for _, l := range slices.Sorted(maps.Keys(in.PreviousCRLs)) {
		i := slices.IndexFunc(old.list.Roots, func(r rootlist.Root) bool { return r.Label == l })
		if i < 0 {
			return ownf("the previous trust set has a CRL of the label %s, and its root list has no such key", jsonset.EscapeExact(l))
		}
		list, err := pki.ReadCRL(in.PreviousCRLs[l], old.certs[i])
		if err != nil {
			return ownErr(err, "the CRL of %s in the previous trust set cannot be read", l)
		}
		if len(list.Entries) != 0 {
			return fmt.Errorf("%w: the CRL of %s revokes a certificate, and a ceremony after a revocation is built by a later version of ritueel", ErrNotBuilt, l)
		}
	}
	return nil
}

// crlParams are the parameters of the next CRL of the key that signs. It has no entry.
func (in CompanyRenewIn) crlParams(old *companyOld) (pki.CRLParams, error) {
	p := pki.CRLParams{Root: old.certs[old.at], RootIssuedAgain: true, Sequence: in.Sequence, CeremonyTime: in.Time}
	if file := in.PreviousCRLs[in.Label]; file != nil {
		list, err := pki.ReadCRL(file, p.Root)
		if err != nil {
			return p, ownErr(err, "the CRL of %s in the previous trust set cannot be read", in.Label)
		}
		p.Previous = list.DER
	}
	return p, nil
}

// companyRootRefs are the names and the keys of the roots of the previous trust set, in the order of its list.
func companyRootRefs(old *companyOld) ([]pki.RootRef, error) {
	var refs []pki.RootRef
	for _, der := range old.certs {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, ownErr(err, "a previous certificate does not parse")
		}
		refs = append(refs, pki.RootRef{Subject: cert.RawSubject, Key: cert.PublicKey})
	}
	return refs, nil
}

// intermediateParams are the parameters of the certificate of the intermediate. A renewal changes neither the name nor the key
// of a root, so the certificate before gives both.
func (in CompanyRenewIn) intermediateParams(old *companyOld) (pki.IntermediateParams, error) {
	var none pki.IntermediateParams
	csr, err := in.Intermediate.requestDER()
	if err != nil {
		return none, ownErr(err, "the request of the intermediate cannot be read")
	}
	refs, err := companyRootRefs(old)
	if err != nil {
		return none, err
	}
	issuer := refs[old.at]
	return pki.IntermediateParams{CSR: csr, IssuerSubject: issuer.Subject, IssuerKey: issuer.Key, Roots: refs, CeremonyTime: in.Time, Serial: in.Intermediate.Serial}, nil
}

// checkExtras refuses, before a key is asked, a CRL or an intermediate that cannot be made.
func (m *companyRenewer) checkExtras() error {
	in := m.renew
	if err := in.checkCRLs(m.old); err != nil {
		return err
	}
	if slices.ContainsFunc(m.plan, func(s CompanySignature) bool { return s.Kind == kindCRL }) {
		p, err := in.crlParams(m.old)
		if err != nil {
			return err
		}
		if _, err := pki.CRLTBS(p); err != nil {
			return ownErr(err, "the CRL of %s cannot be made", in.Label)
		}
	}
	if in.Intermediate == nil {
		return nil
	}
	if !handoff.ValidStem(in.Intermediate.Stem) {
		return ownf("the name of the request of the intermediate is not one")
	}
	making, err := in.issuing(m.old)
	if err != nil {
		return err
	}
	if _, err := making.tbs(); err != nil {
		return ownErr(err, "the certificate of the intermediate cannot be made")
	}
	if in.Serial.Cmp(in.Intermediate.Serial) == 0 {
		return ownf("the two certificates of the ceremony have one serial")
	}
	return nil
}

// signExtras makes the certificate of the intermediate and the CRL of the key, when the plan has them.
func (m *companyRenewer) signExtras(ctx context.Context) error {
	in := m.renew
	if in.Intermediate != nil {
		s, g, err := m.next(ctx, kindIntermediate, in.Label)
		if err != nil {
			return err
		}
		making, err := in.issuing(m.old)
		if err != nil {
			return err
		}
		tbs, err := making.tbs()
		if err != nil {
			return ownErr(err, "the certificate of the intermediate was not planned")
		}
		sig, err := making.sign(g, tbs)
		if err != nil {
			return ownErr(err, "the certificate of the intermediate was not signed")
		}
		if m.intermediate, err = making.assemble(tbs, sig); err != nil {
			return ownErr(err, "the certificate of the intermediate was not made")
		}
		if err := m.count(s, digestHex(sig)); err != nil {
			return err
		}
	}
	m.crls = maps.Clone(in.PreviousCRLs)
	if m.made >= len(m.plan) || m.plan[m.made].Kind != kindCRL {
		return nil
	}
	s, g, err := m.next(ctx, kindCRL, in.Label)
	if err != nil {
		return err
	}
	p, err := in.crlParams(m.old)
	if err != nil {
		return err
	}
	tbs, err := pki.CRLTBS(p)
	if err != nil {
		return ownErr(err, "the CRL of %s was not planned", in.Label)
	}
	sig, err := pki.SignCRL(nil, g, p, tbs)
	if err != nil {
		return ownErr(err, "the CRL of %s was not signed", in.Label)
	}
	der, err := pki.AssembleCRL(tbs, sig, p.Root)
	if err != nil {
		return ownErr(err, "the CRL of %s was not made", in.Label)
	}
	if m.crls == nil {
		m.crls = map[string][]byte{}
	}
	m.crls[in.Label] = pki.EncodeCRL(der)
	return m.count(s, digestHex(sig))
}

// intermediateResult is the result file of an answer that issued an intermediate (docs/reference/hand-off-contract.md, "The
// answer").
type intermediateResult struct {
	Handoff       int64                  `json:"handoff"`
	Type          string                 `json:"type"`
	RequestSHA256 string                 `json:"request_sha256"`
	Outcome       string                 `json:"outcome"`
	Artifacts     []intermediateArtifact `json:"artifacts"`
	ValidFrom     string                 `json:"valid_from"`
	ValidUntil    string                 `json:"valid_until"`
	Issuer        string                 `json:"issuer"`
	TrustSequence int64                  `json:"trust_sequence"`
}

type intermediateArtifact struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

// answerFiles are the files of the answer of an intermediate: the certificate, then the result. A plain request gets no result
// (record 0024, rule 12).
func (m *companyRenewer) answerFiles() ([]CompanyFile, error) {
	in := m.renew.Intermediate
	paths := in.answerPaths()
	file := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.intermediate})
	if in.Plain != nil {
		return []CompanyFile{{Path: paths[0], Data: file}}, nil
	}
	csr, err := in.requestDER()
	if err != nil {
		return nil, ownErr(err, "the request of the intermediate cannot be read")
	}
	cert, err := x509.ParseCertificate(m.intermediate)
	if err != nil {
		return nil, ownErr(err, "the certificate of the intermediate does not parse")
	}
	result, err := canonjson.Marshal(&intermediateResult{
		Handoff: handoff.Version, Type: string(handoff.TypeX509), RequestSHA256: digestHex(csr), Outcome: files.RequestIssued,
		Artifacts: []intermediateArtifact{{Name: in.Stem + "." + answer.FileCert, SHA256: digestHex(file)}},
		ValidFrom: timeText(cert.NotBefore), ValidUntil: timeText(cert.NotAfter),
		Issuer: m.old.list.Roots[m.old.at].X509SPKISHA256, TrustSequence: m.renew.Sequence,
	})
	if err != nil {
		return nil, ownErr(err, "the result of the answer cannot be written")
	}
	return []CompanyFile{{Path: paths[0], Data: file}, {Path: paths[1], Data: result}}, nil
}

// judgeCompanyCRLs judges the CRLs of the next trust set with the standard library: that of a key that signs none is as it was,
// byte for byte, and the new one is signed by the root, is current from the ceremony on, has the next number and no entry.
func judgeCompanyCRLs(in CompanyRenewIn, old *companyOld, set map[string][]byte, certs [][]byte) error {
	signs := slices.ContainsFunc(in.signatures(), func(s CompanySignature) bool { return s.Kind == kindCRL })
	for _, l := range in.crlLabels() {
		name := crlFileName(l)
		bad := func(format string, args ...any) error { return artifactErr("company root", name, format, args...) }
		file, ok := set[name]
		switch {
		case !ok:
			return bad("is not in the trust set")
		case l != in.Label || !signs:
			if !bytes.Equal(file, in.PreviousCRLs[l]) {
				return bad("is not the CRL of the previous trust set, and its key does not sign in this ceremony")
			}
			continue
		}
		block, rest := pem.Decode(file)
		if block == nil || block.Type != "X509 CRL" || len(rest) != 0 {
			return bad("is not one X509 CRL block")
		}
		list, err := x509.ParseRevocationList(block.Bytes)
		if err != nil {
			return bad("is not read by the standard library")
		}
		root, err := x509.ParseCertificate(certs[old.at])
		if err != nil || list.CheckSignatureFrom(root) != nil || !bytes.Equal(list.RawIssuer, root.RawSubject) || !bytes.Equal(list.AuthorityKeyId, root.SubjectKeyId) {
			return bad("is not signed by the root key %s", l)
		}
		if !list.ThisUpdate.Equal(in.Time) || !list.NextUpdate.Equal(addMonthsClamped(in.Time, 25)) || list.Number == nil || list.Number.Cmp(big.NewInt(in.Sequence)) != 0 || len(list.RevokedCertificateEntries) != 0 {
			return bad("is not the CRL of this ceremony: its number, its dates or its entries are others")
		}
	}
	return nil
}

// judgeIntermediate judges the answer as the service that asked judges it before it installs anything, with the trust set of this
// ceremony, and holds the certificate to the serial, the key and the issuer of the plan.
func judgeIntermediate(in CompanyRenewIn, made *CompanyMade, listJSON, caBundle, root []byte) error {
	bad := func(format string, args ...any) error { return artifactErr("answer", "", format, args...) }
	ask := in.Intermediate
	if ask == nil {
		if len(made.Answer) != 0 {
			return bad("stands where nothing was asked")
		}
		return nil
	}
	if !slices.EqualFunc(made.Answer, ask.answerPaths(), func(f CompanyFile, path string) bool { return f.Path == path }) {
		return bad("is not the files that answer the request")
	}
	if ask.Plain != nil {
		return judgePlainIntermediate(in, made, root)
	}
	held, err := rootlist.ParseHeld(listJSON)
	if err != nil {
		return artifactCause("answer", "", err, "cannot be judged: the root list does not read")
	}
	cfg := answer.Config{Held: held, CABundle: caBundle, Now: func() time.Time { return in.Time }}
	cfg.Validity.MinMonths, cfg.Validity.MaxMonths = pki.IntermediateValidityMonths, pki.IntermediateValidityMonths
	checker, err := answer.New(cfg)
	if err != nil {
		return artifactCause("answer", "", err, "cannot be judged with the trust set of this ceremony")
	}
	asked, err := answer.AskedX509(ask.Request)
	if err != nil {
		return artifactCause("answer", "", err, "cannot be judged: the request does not read")
	}
	v, err := checker.Check(asked, &answer.Answer{Stem: ask.Stem, Files: map[string][]byte{answer.FileCert: made.Answer[0].Data, answer.FileResult: made.Answer[1].Data}})
	if err != nil {
		return artifactCause("answer", "", err, "could not be judged")
	}
	if !v.Accepted() {
		return bad("is refused by the checks of the service that asked: %s, %s", string(v.Code), v.Detail)
	}
	block, _ := pem.Decode(made.Answer[0].Data)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return bad("holds a certificate that does not parse")
	}
	issuer, err := x509.ParseCertificate(root)
	if err != nil {
		return bad("cannot be judged: the certificate of the root does not parse")
	}
	csr, err := pki.ParseRequestFile(ask.Request)
	if err != nil {
		return bad("cannot be judged: the request does not read")
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	switch {
	case cert.SerialNumber.Cmp(ask.Serial) != 0 || !cert.NotBefore.Equal(in.Time):
		return bad("holds a certificate that is not the one of the plan")
	case !ok || !csr.PublicKey().Equal(pub):
		return bad("holds a certificate of another key than the request")
	case cert.CheckSignatureFrom(issuer) != nil:
		return bad("holds a certificate that the root key %s did not sign", in.Label)
	}
	return nil
}
