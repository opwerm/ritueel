package ceremony

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"slices"
	"time"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/handoff/answer"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/rootlist"
)

// This file makes what a root signs beside its own renewal for a request: the certificate of an intermediate and the files of
// the answer. [RenewCompany] calls it. A key that signs extends itself in the same ceremony (record 0007, rule 15), so a
// ceremony that signs an intermediate is a renewal with two signatures more, that certificate and the CRL of the root
// (company_renew_vouch.go).

// kindIntermediate and kindCRL (company_add.go) are the kinds of the two signatures (docs/reference/ceremony-record.md, "The
// plan").
const kindIntermediate = "intermediate-certificate"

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

// stem is the name of the request of the intermediate, or "" for a renewal alone.
func (in CompanyRenewIn) stem() string {
	if in.Intermediate == nil {
		return ""
	}
	return in.Intermediate.Stem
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

// checkIntermediate refuses, before a key is asked, an intermediate that cannot be made.
func (m *companyRenewer) checkIntermediate() error {
	in := m.renew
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
	if in.Serial.Cmp(in.Intermediate.Serial) == 0 || in.VouchFor != "" && in.CrossSerial.Cmp(in.Intermediate.Serial) == 0 {
		return ownf("two certificates of the ceremony have one serial")
	}
	return nil
}

// signIntermediate makes the certificate of the intermediate, when the plan has it.
func (m *companyRenewer) signIntermediate(ctx context.Context) error {
	in := m.renew
	if in.Intermediate == nil {
		return nil
	}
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
