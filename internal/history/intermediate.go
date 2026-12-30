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
	"reflect"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/rootlist"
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
// new certificate of the key that signs, and made takes the digest of the signature of its CRL.
func (n *companyRenewal) crlsDiffer(before, after map[string][]byte, root *x509.Certificate, signedAt time.Time, made map[string][sha256.Size]byte) string {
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
	crl, err := pki.ReadCRL(file, root.Raw)
	if err != nil {
		return "the CRL of its root is not one that its root signed: " + err.Error()
	}
	var entries []pki.CRLEntry
	if was != nil {
		old, err := pki.ReadCRL(was, root.Raw)
		if err != nil {
			return "the CRL of its root in the set before it cannot be read"
		}
		entries = old.Entries
	}
	end, err := pki.AddMonths(signedAt, pki.CRLValidityMonths)
	switch {
	case crl.Number != n.trustSequence:
		return "the number of the CRL of its root is not its trust_sequence"
	case err != nil || !crl.ThisUpdate.Equal(signedAt) || !crl.NextUpdate.Equal(end):
		return "the CRL of its root does not start at the ceremony time and end 25 months later"
	case len(crl.Entries) != len(entries) || len(entries) > 0 && !reflect.DeepEqual(crl.Entries, entries):
		return "the CRL of its root revokes other certificates than the one before it, and the record names no such change"
	}
	list, err := x509.ParseRevocationList(crl.DER)
	if err != nil {
		return "the CRL of its root cannot be read"
	}
	made[kindCRL] = sha256.Sum256(list.Signature)
	return ""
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
	request, proof := q.Files()
	switch {
	case !slices.Equal(p.Inputs, []files.FileRef{request, proof}):
		return nil, "its request is not the two files that its plan names"
	case q.Stem != p.Intermediate.Stem || q.Store != p.Intermediate.Store || q.Key != p.Intermediate.Key:
		return nil, "the key of its request is not the one that its plan names"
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

// intermediateDiffers says what is wrong with the two files of the answer that n lists, or "". A file that is not the
// listed one has its own finding.
func (ck *checker) intermediateDiffers(n *companyRenewal, root *x509.Certificate, signedAt time.Time, made map[string][sha256.Size]byte) (string, error) {
	if n.sign == nil {
		return "", nil
	}
	plan, answer := n.sign.plan, n.sign.request.Artifacts
	file, err := ck.listedBytes(answer[0])
	if err != nil {
		return "", err
	}
	result, err := ck.listedBytes(answer[1])
	if err != nil {
		return "", err
	}
	if file == nil || result == nil {
		return "the files of its answer are not there as the record lists them", nil
	}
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
		!slices.EqualFunc(cert.PermittedIPRanges, plan.PermittedIPRanges, func(have *net.IPNet, want string) bool { return have.String() == want }):
		return "the certificate of its intermediate has other limits than its plan names", nil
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

// signedTwice finds a key that two completed ceremonies signed: a key is signed once.
func (ck *checker) signedTwice() {
	first := map[string]string{} // the key of an intermediate, and the ceremony that signed it
	for _, n := range ck.companyRenewals {
		if n.sign == nil {
			continue
		}
		if was, ok := first[n.sign.plan.Key]; ok {
			ck.renewalFinding(n.folder, "it signs a key that history/"+was+" signed already")
			continue
		}
		first[n.sign.plan.Key] = n.folder
	}
}
