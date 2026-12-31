package history

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/rootlist"
	"ritueel.id/ritueel/internal/wanted"
)

// This file judges what the key of a renewal of a company's root signs beside it (companyrenewal.go): the certificate of
// an intermediate, with the files of its answer, and the CRL of the key (docs/reference/crl.md). The CRL of a key stands
// in every trust set after its first one, and only the key that signs a ceremony makes a new one.

const (
	kindIntermediate = "intermediate-certificate"
	kindCRL          = "crl"
	crlPrefix        = "crl-"
	crlSuffix        = ".pem"
)

// crlLabel is the label of the root key whose CRL the file of a trust set is.
func crlLabel(name string) (string, bool) {
	l, ok := strings.CutPrefix(name, crlPrefix)
	l, pem := strings.CutSuffix(l, crlSuffix)
	return l, ok && pem && len(l) == 1 && l[0] >= 'A' && l[0] <= 'Z'
}

// writesCRL reports whether the plan of the closed ceremony writes the file at the path, a CRL in its trust set.
func (cp closedPlan) writesCRL(path string) bool {
	set, ok := trustSetOf(path)
	name := strings.TrimPrefix(path, "trust/"+set+"/")
	if _, crl := crlLabel(name); !ok || !crl || cp.renewal == nil {
		return false
	}
	return slices.ContainsFunc(cp.renewal.Writes, func(w string) bool { return strings.HasPrefix(w, "trust/") && strings.HasSuffix(w, "-*/"+name) })
}

// companyCRLs reads the CRLs of a trust set, by label. ok is false when one stands and is not a file that reads.
func (ck *checker) companyCRLs(set string, roots []rootlist.Root) (crls map[string][]byte, ok bool, err error) {
	crls = map[string][]byte{}
	for _, r := range roots {
		b, st, err := ck.rd.read("trust/" + set + "/" + crlPrefix + r.Label + crlSuffix)
		switch {
		case err != nil:
			return nil, false, err
		case st.kind == standMissing:
		case st.kind != standOK:
			return nil, false, nil
		default:
			crls[r.Label] = b
		}
	}
	return crls, true, nil
}

// crlsDiffer says what is wrong with the CRLs of the trust set of n beside those of the set before it, or "". root is the
// new certificate of the key that signs, entries what its CRL must revoke, and made takes the digest of the signature of its
// CRL.
func (n *companyRenewal) crlsDiffer(before, after map[string][]byte, root *x509.Certificate, signedAt time.Time, entries []pki.CRLEntry, made map[string][sha256.Size]byte) string {
	for l, file := range before {
		if l != n.label && !bytes.Equal(file, after[l]) {
			return "its trust set changes or loses the CRL of another key than its root"
		}
	}
	for l := range after {
		if l != n.label && before[l] == nil {
			return "its trust set has a CRL of another key than its root that the set before it has not"
		}
	}
	file, was := after[n.label], before[n.label]
	switch {
	case file == nil && was != nil:
		return "its trust set loses the CRL of its root"
	case file == nil && n.sign != nil:
		return "it signs an intermediate, and its trust set has no CRL of its root"
	case file == nil:
		return ""
	case was == nil && n.sign == nil:
		return "its trust set has a CRL of its root, the set before it has none, and it signs no intermediate"
	}
	signature, why := signedCRL(file, root, "its root", n.trustSequence, signedAt, entries)
	made[kindCRL] = signature
	return why
}

// signedRequest is the intermediate of a completed ceremony, as its record and its plan say it.
type signedRequest struct {
	plan    *files.IntermediatePlan
	request files.RecordRequest
}

// signedRequestOf holds the request of the record to the plan, and returns both, or what is wrong between them.
func signedRequestOf(rec *files.Record, p *files.Plan) (*signedRequest, string) {
	if p.Intermediate == nil || len(rec.Requests) != 1 {
		return nil, "it signs an intermediate, and its plan is not the plan of one"
	}
	q := rec.Requests[0]
	switch in := p.Intermediate; {
	case !slices.Equal(p.Inputs, q.Inputs()):
		return nil, "its request is not the files that its plan names"
	case q.Stem != in.Stem || q.Plain != in.Plain || q.Store != in.Store || q.Key != in.Key:
		return nil, "the key of its request is not the one that its plan names"
	}
	// The limits of a plain request are those of the wanted file, so the record and the plan say the same.
	if in, d := p.Intermediate, q.Policy.Delegation; in.Plain && (in.CertificatesFor != d.CertificatesFor || !slices.Equal(in.PermittedDNSNames, d.PermittedDNSNames) ||
		!slices.Equal(in.PermittedURIHosts, d.PermittedURIHosts) || !slices.Equal(in.PermittedIPRanges, d.PermittedIPRanges)) {
		return nil, "the limits of its plan are not those of the delegation in the record"
	}
	return &signedRequest{plan: p.Intermediate, request: q}, ""
}

// answerResult is what this check reads of the result file of an answer.
type answerResult struct {
	Type      string `json:"type"`
	Outcome   string `json:"outcome"`
	Artifacts []struct {
		Name   string `json:"name"`
		SHA256 string `json:"sha256"`
	} `json:"artifacts"`
	ValidFrom     string `json:"valid_from"`
	ValidUntil    string `json:"valid_until"`
	Issuer        string `json:"issuer"`
	TrustSequence int64  `json:"trust_sequence"`
}

// plainDiffers says what the certificate of a plain request has that the person did not set, or "". For such a request nothing
// but the plan says what the certificate may be, so every extension is held to it.
func plainDiffers(plan *files.IntermediatePlan, cert *x509.Certificate) string {
	var purposes []x509.ExtKeyUsage
	if plan.CertificatesFor != wanted.ForClients {
		purposes = append(purposes, x509.ExtKeyUsageServerAuth)
	}
	if plan.CertificatesFor != wanted.ForServers {
		purposes = append(purposes, x509.ExtKeyUsageClientAuth)
	}
	shown, err := pki.ShownKeyIdentifier(cert.PublicKey)
	switch {
	case !slices.Equal(cert.ExtKeyUsage, purposes) || len(cert.UnknownExtKeyUsage) != 0:
		return "the certificate of its intermediate is for other purposes than its plan names"
	case cert.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign || len(cert.Extensions) != 6 || len(cert.UnhandledCriticalExtensions) != 0 ||
		len(cert.ExcludedDNSDomains)+len(cert.ExcludedURIDomains)+len(cert.PermittedEmailAddresses)+len(cert.ExcludedEmailAddresses) != 0:
		return "the certificate of its intermediate says more than ritueel writes for a plain request"
	case err != nil || shown != plan.SubjectKeyID:
		return "the key identifier that its plan shows is not that of its key"
	}
	return ""
}

// intermediateDiffers says what is wrong with the files of the answer that n lists, or "". A file that is not the
// listed one has its own finding.
func (ck *checker) intermediateDiffers(n *companyRenewal, root *x509.Certificate, signedAt time.Time, made map[string][sha256.Size]byte) (string, error) {
	if n.sign == nil {
		return "", nil
	}
	plan, answer := n.sign.plan, n.sign.request.Artifacts
	// files.ReadRecord held the list to the kind of the request: the certificate, and the result when it had a proof.
	var data [2][]byte
	for i, a := range answer {
		b, err := ck.listedBytes(a)
		if err != nil {
			return "", err
		}
		if b == nil {
			return "the files of its answer are not there as the record lists them", nil
		}
		data[i] = b
	}
	file, result := data[0], data[1]
	block, rest := pem.Decode(file)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		return "the certificate of its intermediate is not one certificate", nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "the certificate of its intermediate cannot be read", nil
	}
	key := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	end, err := pki.AddMonths(signedAt, pki.IntermediateValidityMonths)
	var subject pkix.RDNSequence
	_, serr := asn1.Unmarshal(cert.RawSubject, &subject)
	var excluded []string
	if plan.ExcludesEveryIP {
		excluded = []string{"0.0.0.0/0", "::/0"}
	}
	switch {
	case cert.CheckSignatureFrom(root) != nil || !bytes.Equal(cert.RawIssuer, root.RawSubject):
		return "the certificate of its intermediate is not signed by its root", nil
	case hex.EncodeToString(key[:]) != plan.Key:
		return "the certificate of its intermediate is for another key than its request", nil
	case cert.SerialNumber.Text(16) != plan.CertificateSerial:
		return "the certificate of its intermediate has not the serial that its plan names", nil
	case serr != nil || subject.String() != plan.Subject:
		return "the certificate of its intermediate has not the subject that its plan names", nil
	case err != nil || !cert.NotBefore.Equal(signedAt) || !cert.NotAfter.Equal(end) || renewTime(end) != plan.ValidUntil:
		return "the certificate of its intermediate does not start at the ceremony time and end 13 months later", nil
	case !cert.IsCA || !cert.MaxPathLenZero:
		return "the certificate of its intermediate is not that of an authority that signs leaves only", nil
	case !slices.Equal(cert.PermittedDNSDomains, plan.PermittedDNSNames) || !slices.Equal(cert.PermittedURIDomains, plan.PermittedURIHosts) ||
		!sameRanges(cert.PermittedIPRanges, plan.PermittedIPRanges) || !sameRanges(cert.ExcludedIPRanges, excluded):
		return "the certificate of its intermediate has other limits than its plan names", nil
	}
	if plan.Plain {
		// a plain request gets no result file
		made[kindIntermediate] = sha256.Sum256(cert.Signature)
		return plainDiffers(plan, cert), nil
	}
	var r answerResult
	name := answer[0].Path[strings.LastIndex(answer[0].Path, "/")+1:]
	if json.Unmarshal(result, &r) != nil || r.Type != n.sign.request.Type || r.Outcome != n.sign.request.Outcome || r.Issuer != n.pin || r.TrustSequence != n.trustSequence ||
		len(r.Artifacts) != 1 || r.Artifacts[0].Name != name || r.Artifacts[0].SHA256 != files.Digest(file) ||
		r.ValidFrom != renewTime(cert.NotBefore) || r.ValidUntil != renewTime(cert.NotAfter) {
		return "the result of its answer does not say what its certificate is", nil
	}
	made[kindIntermediate] = sha256.Sum256(cert.Signature)
	return "", nil
}

func sameRanges(have []*net.IPNet, want []string) bool {
	return slices.EqualFunc(have, want, func(n *net.IPNet, w string) bool { return n.String() == w })
}

// signedTwice holds a key that more than one completed ceremony signed. Signing it again renews its intermediate (record
// 0007, rule 17), also with another root key after a revocation (rule 11): under the same delegation only, and a key that
// can be copied until three years after its first certificate (record 0002, rule 15; record 0024, rule 11). A request
// whose folder has another name than its delegation is such a renewal and nothing else.
func (ck *checker) signedTwice() {
	type firstSigned struct {
		folder, delegation string
		at                 time.Time
		copyable           bool
	}
	signing := slices.DeleteFunc(slices.Clone(ck.companyRenewals), func(n *companyRenewal) bool { return n.sign == nil })
	// The times are all in one form, so their order as text is their order.
	slices.SortStableFunc(signing, func(a, b *companyRenewal) int { return strings.Compare(a.ceremonyTime, b.ceremonyTime) })
	first := map[string]*firstSigned{} // by the key of an intermediate
	for _, n := range signing {
		q := n.sign.request
		canCopy := q.Plain || q.Store == files.StoreSoftware
		// A time that does not read has its own finding with the record.
		at, _ := time.Parse(time.RFC3339, n.ceremonyTime)
		was, again := first[n.sign.plan.Key]
		if !again {
			first[n.sign.plan.Key] = &firstSigned{folder: n.folder, delegation: q.DelegationName(), at: at, copyable: canCopy}
			if q.DelegationName() != q.Stem {
				ck.renewalFinding(n.folder, "its request has another name than its delegation, and no earlier ceremony signed its key for that delegation")
			}
			continue
		}
		was.copyable = was.copyable || canCopy
		switch last, err := pki.AddMonths(was.at, pki.PlainSpanMonths); {
		case q.DelegationName() != was.delegation:
			ck.renewalFinding(n.folder, "it signs a key that history/"+was.folder+" signed already, under another name")
		case was.copyable && (err != nil || at.After(last)):
			ck.renewalFinding(n.folder, "it signs a key that can be copied more than three years after history/"+was.folder+" signed it first")
		}
	}
}
