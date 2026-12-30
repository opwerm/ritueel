package ceremony

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the plain request of a ceremony that signs an intermediate: a request that has no proof beside it (record 0024).
// Its limits come from the wanted delegation and never from the request, a person compares its key before the yes, and its
// answer is the certificate alone. What the two kinds of request share is in the other intermediate_*.go files.

// cannotCheckKey is what ritueel says of the key of every plain request (record 0024, rule 9).
const cannotCheckKey = "ritueel cannot check where this key lives."

// PlainIntermediateIn is what an intermediate from a plain request has beside its request.
type PlainIntermediateIn struct {
	// Limits are the limits that the person set in the wanted delegation.
	Limits pki.PlainLimits
	// FirstSigned is the time of the first certificate that this root signed for the key: the ceremony time itself for the
	// first one.
	FirstSigned time.Time
}

// plainIntermediate is what a signable plain request has beside a request with a proof.
type plainIntermediate struct {
	PlainIntermediateIn
	// keyID is the key as the service shows it (pki.ShownKeyIdentifier).
	keyID string
	// purposes is the member certificates_for of the delegation.
	purposes string
	asked    []files.AskedExtension
}

// load reads the request of the delegation. A request without a proof is plain only when the wanted file takes one. When a proof
// stands there, or a file that may be one, the request goes the way of the contract, whatever the proof is worth.
func (a *askedIntermediate) load(fsys fsx.FS) error {
	stem := a.delegation.Name
	name, dir := jsonset.EscapeExact(stem), "requests/"+stem
	var beside error
	if a.delegation.PlainRequest {
		file, err := handoff.LoadPlainRequest(fsys, dir, stem)
		if err == nil {
			a.plain, a.plainFile = true, file
			return nil
		}
		if !errors.Is(err, handoff.ErrHasProof) {
			return bindRequestError(stem, err)
		}
		beside = err
	}
	request, err := handoff.LoadRequest(fsys, dir, stem)
	switch {
	case err == nil:
		a.request = request
		return nil
	case !errors.Is(err, handoff.ErrNoProof):
		return bindRequestError(stem, err)
	case beside != nil:
		return refused(ReasonRequestRefused, "the request requests/%s is not read as a plain one: beside it stands a file of a request with a proof (%s), and there is no proof %s.%s: "+
			"put the proof back, or take that file out of the bundle", name, errText(beside), name, handoff.FileProof)
	}
	return refused(ReasonRequestRefused, "the request requests/%s has no proof %s.%s beside it, and a request without a proof is signed only when want/delegations/%s.yaml says plain_request: true",
		name, name, handoff.FileProof, name)
}

// limitsOf are the limits of a delegation that takes a plain request.
func limitsOf(d *wanted.Delegation) pki.PlainLimits {
	return pki.PlainLimits{
		DNS: slices.Clone(d.PermittedDNSNames), URI: slices.Clone(d.PermittedURIHosts), IP: slices.Clone(d.PermittedIPRanges),
		Servers: d.CertificatesFor == wanted.ForServers || d.CertificatesFor == wanted.ForBoth,
		Clients: d.CertificatesFor == wanted.ForClients || d.CertificatesFor == wanted.ForBoth,
	}
}

// judgePlain holds a plain request to the rules of record 0024 at the time t, and to what the history says of its key. The name
// and the key of a root are refused when the bytes to sign are made.
func (a *askedIntermediate) judgePlain(s *wanted.Settings, t time.Time) (*signableIntermediate, error) {
	d, stem := a.delegation, a.delegation.Name
	name := jsonset.EscapeExact("requests/" + stem)
	no := func(err error) error {
		return refused(ReasonRequestRefused, "the plain request %s is refused: %s", name, errText(err))
	}
	file := bytes.Clone(a.plainFile)
	csr, err := pki.ParsePlainRequestFile(file)
	if err != nil {
		return nil, no(err)
	}
	limits := limitsOf(d)
	if err := csr.CheckLimits(limits); err != nil {
		return nil, no(err)
	}
	key, err := pki.SPKISHA256(csr.PublicKey())
	if err != nil {
		return nil, no(err)
	}
	if err := a.signedBefore(key); err != nil {
		return nil, err
	}
	keyID, err := pki.ShownKeyIdentifier(csr.PublicKey())
	if err != nil {
		return nil, no(err)
	}
	subject, err := subjectText(csr.Subject())
	if err != nil {
		return nil, err
	}
	plain := &plainIntermediate{PlainIntermediateIn: PlainIntermediateIn{Limits: limits, FirstSigned: t}, keyID: keyID, purposes: d.CertificatesFor}
	for _, x := range csr.Asks() {
		plain.asked = append(plain.asked, files.AskedExtension{ID: x.ID.String(), Critical: x.Critical, Says: x.Texts})
	}
	out := &signableIntermediate{stem: stem, request: file, key: key, subject: subject, plain: plain,
		uriHosts: slices.Clone(limits.URI), dnsNames: slices.Clone(limits.DNS), ipRanges: prefixTexts(limits.IP), excludesEveryIP: len(limits.IP) == 0}
	out.recorded = files.RecordRequest{
		Stem: stem, Type: files.RequestTypeX509Intermediate, RequestSHA256: files.Digest(file), Key: key,
		Plain: true, NotRun: files.PlainChecksNotRun(), Policy: appliedPolicy(s, d), Outcome: files.RequestIssued,
	}
	out.inputs = out.recorded.Inputs()
	return out, nil
}

// signedBefore refuses a key that an earlier ceremony signed: a key is signed once, whichever kind of request brought it.
func (a *askedIntermediate) signedBefore(key string) error {
	if i := slices.IndexFunc(a.signed, func(q files.RecordRequest) bool { return q.Key == key }); i >= 0 {
		return refused(ReasonRequestRefused, "the request %s is for a key that this root signed already, for %s: a key is signed once under one name; make the request with a new key",
			jsonset.EscapeExact("requests/"+a.delegation.Name), jsonset.EscapeExact("requests/"+a.signed[i].Stem))
	}
	return nil
}

// oidExtendedKeyUsage is the extension that says what the certificates below may be used for (RFC 5280, section 4.2.1.12), and the
// two after it are the purposes that ritueel knows.
var (
	oidExtendedKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidForServers       = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}
	oidForClients       = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 2}
)

// purposesFit refuses a request with a proof that asks for more than certificates_for of its delegation. The checks of the
// contract do not know the member: it is the person's limit in the wanted file, and it holds for whatever comes under it.
func purposesFit(d *wanted.Delegation, exts []pkix.Extension) error {
	if d.CertificatesFor == "" {
		return nil
	}
	limits := limitsOf(d)
	var asked []asn1.ObjectIdentifier
	for _, e := range exts {
		if e.Id.Equal(oidExtendedKeyUsage) {
			if rest, err := asn1.Unmarshal(e.Value, &asked); err != nil || len(rest) != 0 {
				return errors.New("its purposes cannot be read")
			}
		}
	}
	wider := func(o asn1.ObjectIdentifier) bool {
		allowed := limits.Servers && o.Equal(oidForServers) || limits.Clients && o.Equal(oidForClients)
		return !allowed
	}
	if len(asked) == 0 || slices.ContainsFunc(asked, wider) {
		return fmt.Errorf("it asks for other purposes than certificates_for of its delegation, which says %s", d.CertificatesFor)
	}
	return nil
}

// issuing is how the certificate of an intermediate is made from its request: the bytes to sign, the signature and the finished
// certificate, for a request with a proof and for a plain one.
type issuing struct {
	tbs      func() ([]byte, error)
	sign     func(g crypto.Signer, tbs []byte) ([]byte, error)
	assemble func(tbs, sig []byte) ([]byte, error)
}

// issuing is how the certificate of the intermediate is made by the key that signs.
func (in CompanyRenewIn) issuing(old *companyOld) (*issuing, error) {
	p, err := in.intermediateParams(old)
	if err != nil {
		return nil, err
	}
	if plain := in.Intermediate.Plain; plain != nil {
		pp := pki.PlainParams{IntermediateParams: p, Limits: plain.Limits, FirstSigned: plain.FirstSigned}
		return &issuing{
			tbs:      func() ([]byte, error) { return pki.PlainTBS(pp) },
			sign:     func(g crypto.Signer, tbs []byte) ([]byte, error) { return pki.SignPlain(nil, g, pp, tbs) },
			assemble: func(tbs, sig []byte) ([]byte, error) { return pki.AssemblePlain(pp, tbs, sig) },
		}, nil
	}
	return &issuing{
		tbs:      func() ([]byte, error) { return pki.IntermediateTBS(p) },
		sign:     func(g crypto.Signer, tbs []byte) ([]byte, error) { return pki.SignIntermediate(nil, g, p, tbs) },
		assemble: func(tbs, sig []byte) ([]byte, error) { return pki.Assemble(tbs, sig, p.IssuerKey) },
	}, nil
}

// requestDER is the DER of the request of the intermediate.
func (in *CompanyIntermediateIn) requestDER() ([]byte, error) {
	if in.Plain != nil {
		csr, err := pki.ParsePlainRequestFile(in.Request)
		if err != nil {
			return nil, err
		}
		return csr.DER(), nil
	}
	csr, err := pki.ParseRequestFile(in.Request)
	if err != nil {
		return nil, err
	}
	return csr.DER(), nil
}

// answerPaths are the files of the answer: the certificate, and the result when the request has a proof.
func (in *CompanyIntermediateIn) answerPaths() []string {
	if in.Plain != nil {
		return files.PlainAnswerPaths(in.Stem)
	}
	return files.AnswerPaths(in.Stem)
}

// judgePlainIntermediate judges the answer to a plain request before anything is written: it reads the certificate with the
// standard library and compares every member with the request, the root and the limits of the person. It shares nothing with the
// package that made the certificate but the reading of the time, so a fault there is found here (record 0005, rule 12). An
// extension that is not one of the six, such as a name of the service itself, is refused.
func judgePlainIntermediate(in CompanyRenewIn, made *CompanyMade, root []byte) error {
	bad := func(format string, args ...any) error { return artifactErr("answer", "", format, args...) }
	ask := in.Intermediate
	block, rest := pem.Decode(made.Answer[0].Data)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(rest) != 0 {
		return bad("is not one certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return bad("holds a certificate that does not parse")
	}
	issuer, err := x509.ParseCertificate(root)
	if err != nil {
		return bad("cannot be judged: the certificate of the root does not parse")
	}
	file := ask.Request
	if b, _ := pem.Decode(file); b != nil {
		file = b.Bytes
	}
	csr, err := x509.ParseCertificateRequest(file)
	if err != nil {
		return bad("cannot be judged: the request does not read")
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	l := ask.Plain.Limits
	if !ok || !pub.Equal(csr.PublicKey) {
		return bad("holds a certificate of another key than the request")
	}
	if cert.CheckSignatureFrom(issuer) != nil {
		return bad("holds a certificate that the root key %s did not sign", in.Label)
	}
	for _, m := range []struct {
		what string
		same bool
	}{
		{"the serial", cert.SerialNumber.Cmp(ask.Serial) == 0},
		{"the start and the end", cert.NotBefore.Equal(in.Time) && cert.NotAfter.Equal(addMonthsClamped(in.Time, pki.IntermediateValidityMonths))},
		{"the subject", bytes.Equal(cert.RawSubject, csr.RawSubject)},
		{"the number of extensions", len(cert.Extensions) == 6 && len(cert.UnhandledCriticalExtensions) == 0},
		{"the path length", cert.BasicConstraintsValid && cert.IsCA && cert.MaxPathLenZero && cert.MaxPathLen == 0},
		{"the key identifier of the root", len(issuer.SubjectKeyId) > 0 && bytes.Equal(cert.AuthorityKeyId, issuer.SubjectKeyId) && len(cert.SubjectKeyId) > 0},
		{"the key usage", cert.KeyUsage == x509.KeyUsageCertSign|x509.KeyUsageCRLSign},
		{"the DNS names", slices.Equal(cert.PermittedDNSDomains, l.DNS) && len(cert.ExcludedDNSDomains) == 0},
		{"the URI hosts", slices.Equal(cert.PermittedURIDomains, l.URI) && len(cert.ExcludedURIDomains) == 0},
		{"the IP ranges", sameNets(cert.PermittedIPRanges, prefixTexts(l.IP)) && sameNets(cert.ExcludedIPRanges, excludedRanges(len(l.IP) > 0))},
		{"the purposes", slices.Equal(cert.ExtKeyUsage, purposesOf(l.Servers, l.Clients)) && len(cert.UnknownExtKeyUsage) == 0},
		{"the critical flag of the limits", cert.PermittedDNSDomainsCritical},
	} {
		if !m.same {
			return bad("holds a certificate that has not %s of the plan", m.what)
		}
	}
	return nil
}

// excludedRanges are the ranges that a certificate excludes: every address, when it permits none.
func excludedRanges(permits bool) []string {
	if permits {
		return nil
	}
	return []string{netip.PrefixFrom(netip.IPv4Unspecified(), 0).String(), netip.PrefixFrom(netip.IPv6Unspecified(), 0).String()}
}

func sameNets(have []*net.IPNet, want []string) bool {
	return slices.EqualFunc(have, want, func(n *net.IPNet, w string) bool { return n.String() == w })
}

func purposesOf(servers, clients bool) []x509.ExtKeyUsage {
	var out []x509.ExtKeyUsage
	if servers {
		out = append(out, x509.ExtKeyUsageServerAuth)
	}
	if clients {
		out = append(out, x509.ExtKeyUsageClientAuth)
	}
	return out
}

// askedNames are the words for the extensions that a person may know. Another one is shown by its number.
var askedNames = map[string]string{
	"2.5.29.15": "a key usage", "2.5.29.17": "names of the service itself", "2.5.29.19": "the mark of an authority",
	"2.5.29.30": "limits of names", "2.5.29.37": "purposes",
}

// purposeWords are the words for certificates_for.
var purposeWords = map[string]string{wanted.ForServers: "servers", wanted.ForClients: "clients", wanted.ForBoth: "servers and clients"}

// plainKeyWords are the lines of the plan about the key of a plain request: what a person compares before the yes.
func plainKeyWords(in *files.IntermediatePlan) []string {
	esc := jsonset.EscapeExact
	return []string{
		"this is a plain request: no proof is beside it",
		cannotCheckKey,
		"its key: SHA-256 " + esc(in.Key),
		"its key identifier, which some programs show as subject_key_id: " + esc(in.SubjectKeyID),
		"compare one of these two with what the service itself shows. Say yes only when every character is the same: a yes to another key gives these names to a stranger",
		fmt.Sprintf("a service that shows neither has its own copy of the request %s.%s. This command prints the SHA-256 of its key there: "+
			"openssl req -in %s.%s -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256", esc(in.Stem), handoff.FileCSR, esc(in.Stem), handoff.FileCSR),
	}
}

// plainLimitWords are the lines about what the certificate of a plain request allows, and what of the request is left out.
func plainLimitWords(in *files.IntermediatePlan) []string {
	esc := jsonset.EscapeExact
	lines := []string{
		"its certificates are for " + purposeWords[in.CertificatesFor],
		"these limits are those of the wanted file. From the request come the subject and the key, and nothing else",
	}
	for _, a := range in.Asked {
		what, known := askedNames[a.ID]
		if !known {
			what = "an extension that ritueel does not know"
		}
		line := fmt.Sprintf("the request also asks for %s (%s)", what, esc(a.ID))
		if len(a.Says) > 0 {
			line += ": " + jsonset.Escape(strings.Join(a.Says, ", "))
		}
		lines = append(lines, line+". It is not copied")
	}
	return append(lines,
		"ritueel writes: an authority with no other one below it, which signs certificates and lists of revoked ones",
		"the key counts as one that can be copied: whoever copies it can sign for these names until the certificate ends")
}

// plainStands reads the request again and refuses one that got a proof since the yes, or a file that may be one.
func (s *companyRenewRun) plainStands() error {
	if s.sign == nil || s.sign.plain == nil {
		return nil
	}
	stem := s.sign.stem
	if _, err := handoff.LoadPlainRequest(s.in.Writer.FS, "requests/"+stem, stem); err != nil {
		return ownErr(errBundleChanged, "the request changed since the yes: requests/%s is no plain request any more", jsonset.EscapeExact(stem))
	}
	return nil
}
