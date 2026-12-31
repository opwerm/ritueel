package files

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/wanted"
)

// The formats of a ceremony that signs an intermediate, from a request with a proof or from a plain one that has none
// (docs/reference/ceremony-record.md, "An intermediate"; record 0033, rules 1 to 3). The names stand here and nowhere else: the first release that writes them fixes them, and until then they
// are changed in this one place. The version of a file that holds them is in version2.go.

const (
	// ChangeSignIntermediate is the change that signs an intermediate certificate. Its object is delegations/<name>.
	ChangeSignIntermediate = "sign-intermediate"
	// RequestTypeX509Intermediate is the type of a request that brings the key of an intermediate.
	RequestTypeX509Intermediate = "x509-intermediate"
	// memberIntermediate is the member of a plan that describes the intermediate.
	memberIntermediate = "intermediate"
)

// The suffixes of the files of the answer, beside the request, and of the request itself.
const (
	requestCSRSuffix        = ".csr.pem"
	answerCertificateSuffix = ".cert.pem"
	answerResultSuffix      = ".result.json"
)

// IntermediatePlan is the member intermediate of a plan. The files of the request are the "inputs" of the plan.
type IntermediatePlan struct {
	// Stem is the name of the request. The name of a first request is the name of its delegation. A renewal comes in a folder
	// of its own, because nothing under requests/ is ever replaced: its stem is another name, and the change of applies says
	// the delegation.
	Stem string `json:"stem"`
	// Plain is true for a request that has no proof. Store is then absent, and SubjectKeyID, CertificatesFor and Asked are
	// only there.
	Plain bool `json:"plain,omitempty"`
	// Store is the key store that the proof says, and Key the SHA-256 of the public key of the request.
	Store string `json:"store,omitempty"`
	Key   string `json:"key"`
	// SubjectKeyID is the key as other programs show it (pki.ShownKeyIdentifier): the person compares it, or Key.
	SubjectKeyID string `json:"subject_key_id,omitempty"`
	// Subject is the subject that the request asks for, and the certificate gets.
	Subject string `json:"subject"`
	// The three lists are the limits of the certificate: the names that the service may sign for.
	PermittedURIHosts []string `json:"permitted_uri_hosts,omitempty"`
	PermittedDNSNames []string `json:"permitted_dns_names,omitempty"`
	PermittedIPRanges []string `json:"permitted_ip_ranges,omitempty"`
	// ExcludesEveryIP is true when the certificate is for no IP address. A certificate with ranges is for those alone, and one
	// with neither is for every address: a request with a proof may ask for that.
	ExcludesEveryIP bool `json:"excludes_every_ip,omitempty"`
	// CertificatesFor is what the certificates of the service may be used for: servers, clients or both.
	CertificatesFor string `json:"certificates_for,omitempty"`
	// Asked is what a plain request asks for beside its subject and its key. It is shown, and nothing of it is written.
	Asked []AskedExtension `json:"asked,omitempty"`
	// CertificateSerial is the serial of the new certificate, and ValidUntil its end.
	CertificateSerial string `json:"certificate_serial"`
	ValidUntil        string `json:"valid_until"`
	// Writes are the files of the answer: the certificate, and the result when the request has a proof.
	Writes []string `json:"writes"`
}

// AskedExtension is one extension that a plain request asks for.
type AskedExtension struct {
	// ID is its object identifier, and Critical its critical flag.
	ID       string `json:"id"`
	Critical bool   `json:"critical,omitempty"`
	// Says is what it says, in the words of pki.PlainAsk. It is absent for an extension that ritueel does not know.
	Says []string `json:"says,omitempty"`
}

// PlainChecksNotRun are the numbers of the checks of the hand-off contract that have nothing to read when a request has no
// proof: the version, the digest of the request, the store, the evidence, and the key in the evidence (record 0024, rule 9).
func PlainChecksNotRun() []int64 { return []int64{1, 3, 6, 7, 8} }

// requestPathsOf and answerPathsOf are the files of a request and of its answer: a plain request has no proof, and its answer
// no result.
func requestPathsOf(stem string, plain bool) []string {
	if plain {
		return RequestPaths(stem)[:1]
	}
	return RequestPaths(stem)
}

func answerPathsOf(stem string, plain bool) []string {
	if plain {
		return PlainAnswerPaths(stem)
	}
	return AnswerPaths(stem)
}

// PlainAnswerPaths is the file of the answer to a plain request: the certificate alone (record 0024, rule 12).
func PlainAnswerPaths(stem string) []string { return AnswerPaths(stem)[:1] }

// RequestPaths are the two files of the request of an intermediate, and AnswerPaths the two files of its answer: the
// certificate, then the result. Both lists are in the order of the paths.
func RequestPaths(stem string) []string {
	base := "requests/" + stem + "/" + stem
	return []string{base + requestCSRSuffix, base + requestProofSuffix}
}

// AnswerPaths is described at [RequestPaths].
func AnswerPaths(stem string) []string {
	base := "requests/" + stem + "/" + stem
	return []string{base + answerCertificateSuffix, base + answerResultSuffix}
}

// signedDelegation splits the changes of a ceremony that signs an intermediate: first the one change sign-intermediate, then
// the renewal of the key that signs.
func signedDelegation(changes []any) (name string, renewed []any, ok bool) {
	if len(changes) < 2 || holdsChange(changes[1:], ChangeSignIntermediate) {
		return "", nil, false
	}
	object, ok := oneChange(changes[:1], ChangeSignIntermediate)
	name, found := strings.CutPrefix(object, bindObjectPrefix)
	return name, changes[1:], ok && found && isStem(name)
}

// IntermediateDelegation is the name of the delegation that the plan signs an intermediate for, or "" for a plan that signs
// none. It is another name than the stem of the request when the request renews an intermediate.
func (p *Plan) IntermediateDelegation() string {
	name, _, ok := signedDelegation(p.Applies)
	if !ok || p.Intermediate == nil {
		return ""
	}
	return name
}

// intermediatePlan holds a plan that signs an intermediate. The key that signs extends itself in the same ceremony (record
// 0007, rule 15), so the plan is the plan of a renewal of a company's root with one member and one change more.
func (c checker) intermediatePlan(data []byte, p *Plan) error {
	bad := func(member, format string, args ...any) error { return formatError(c.what, member, format, args...) }
	in := p.Intermediate
	if in == nil {
		return c.missing(memberIntermediate)
	}
	name, renewed, ok := signedDelegation(p.Applies)
	if !ok {
		return bad("applies", "is not one change %s of delegations/<name>, and after it the renewal of the key that signs", ChangeSignIntermediate)
	}
	if err := c.renewalPlan(data, p, renewed); err != nil {
		return err
	}
	if p.Renewal.CertificateSerial == "" {
		return c.missing("renewal.certificate_serial")
	}
	at := func(member string) string { return memberIntermediate + "." + member }
	// The stem of a renewal is not the name of the delegation; which other name it may be, the history says.
	if !isStem(in.Stem) || name == "" {
		return bad(at("stem"), "is not the name of a request")
	}
	if !slices.EqualFunc(p.Inputs, requestPathsOf(in.Stem, in.Plain), func(f FileRef, path string) bool { return f.Path == path }) {
		return bad("inputs", "is not the files of the request: the request and its proof, or a plain request alone")
	}
	if none := len(in.PermittedIPRanges) == 0; in.ExcludesEveryIP && !none || in.Plain && in.ExcludesEveryIP != none {
		return bad(at("excludes_every_ip"), "does not fit permitted_ip_ranges")
	}
	if err := c.plainPlan(at, in); err != nil {
		return err
	}
	if err := c.ipRanges(at("permitted_ip_ranges"), in.PermittedIPRanges, in.Plain); err != nil {
		return err
	}
	switch {
	case !IsDigest(in.Key):
		return bad(at("key"), "is not 64 lower-case hexadecimal digits")
	case in.Subject == "":
		return c.missing(at("subject"))
	case !certificateSerial(in.CertificateSerial):
		return bad(at("certificate_serial"), "is not the serial of a certificate in lower-case hexadecimal digits")
	}
	if err := c.time(at("valid_until"), in.ValidUntil, true); err != nil {
		return err
	}
	if !slices.Equal(in.Writes, answerPathsOf(in.Stem, in.Plain)) {
		return bad(at("writes"), "is not the files of the answer: the certificate and the result, or the certificate alone for a plain request")
	}
	return nil
}

// plainPlan holds the members that only one of the two kinds of request has: the store with a proof, and the limits and
// what is shown without one.
func (c checker) plainPlan(at func(string) string, in *IntermediatePlan) error {
	if !in.Plain {
		for _, m := range []struct {
			name string
			has  bool
		}{{"subject_key_id", in.SubjectKeyID != ""}, {"certificates_for", in.CertificatesFor != ""}, {"asked", len(in.Asked) > 0}} {
			if m.has {
				return formatError(c.what, at(m.name), whyPlainOnly)
			}
		}
		return c.oneOf(at("store"), in.Store, StorePIV, storeOpenPGPCard, StoreAWSKMS, StoreSoftware)
	}
	switch {
	case in.Store != "":
		return formatError(c.what, at("store"), whyNoProof)
	case !shownKeyIdentifier(in.SubjectKeyID):
		return formatError(c.what, at("subject_key_id"), "is not 20 lower-case hexadecimal pairs with a colon between two")
	case len(in.PermittedDNSNames) == 0:
		return c.missing(at("permitted_dns_names"))
	}
	for i, a := range in.Asked {
		here := at(fmt.Sprintf("asked[%d]", i))
		if !objectIdentifier(a.ID) {
			return formatError(c.what, here+".id", "is not an object identifier")
		}
		if slices.ContainsFunc(a.Says, func(s string) bool { return s == "" || strings.Trim(s, printable) != "" }) {
			return formatError(c.what, here+".says", "is not a list of printable texts")
		}
	}
	return c.oneOf(at("certificates_for"), in.CertificatesFor, wanted.ForServers, wanted.ForClients, wanted.ForBoth)
}

// ipRanges holds ranges of addresses to their one written form. Those of a plain request are the person's, and are held to
// the whole rule of [pki.CheckIPRanges]. Those of a request with a proof are the request's own, in its order.
func (c checker) ipRanges(member string, texts []string, persons bool) error {
	list := make([]netip.Prefix, len(texts))
	for i, s := range texts {
		p, ok := pki.ParseIPRange(s)
		if !ok {
			return formatError(c.what, member, "holds a text that is not an IPv4 or IPv6 range in its one written form")
		}
		list[i] = p
	}
	if persons {
		if _, err := pki.CheckIPRanges(list); err != nil {
			return formatError(c.what, member, "%s", err.Error())
		}
	}
	return nil
}

const (
	whyPlainOnly = "is only for a plain request, which has no proof"
	whyNoProof   = "is not there for a plain request: it has no proof that says it"
)

// printable are the characters of a text that a plain request asks for: printable ASCII, whatever the request held.
var printable = func() string {
	var b strings.Builder
	for c := byte(' '); c <= '~'; c++ {
		b.WriteByte(c)
	}
	return b.String()
}()

// shownKeyIdentifier reports whether s is 20 lower-case hexadecimal pairs with a colon between two.
func shownKeyIdentifier(s string) bool {
	pairs := strings.Split(s, ":")
	return len(pairs) == 20 && !slices.ContainsFunc(pairs, func(p string) bool { return !isHex(p, 2) })
}

// objectIdentifier reports whether s is numbers with a period between two, at least two of them.
func objectIdentifier(s string) bool {
	parts := strings.Split(s, ".")
	return len(parts) > 1 && !slices.ContainsFunc(parts, func(p string) bool {
		return p == "" || strings.Trim(p, "0123456789") != "" || len(p) > 1 && p[0] == '0'
	})
}

// plainRequest holds the entry of a plain request in a record: nothing in it was read from a proof, and it says so.
func (c checker) plainRequest(at string, r RecordRequest) error {
	bad := func(member, why string) error { return formatError(c.what, at+"."+member, "%s", why) }
	switch {
	case r.Type != RequestTypeX509Intermediate:
		return bad("plain", "is only for an intermediate: every other request needs its proof")
	case r.ProofSHA256 != "":
		return bad("proof_sha256", whyNoProof)
	case r.Store != "":
		return bad("store", whyNoProof)
	case r.Evidence != nil:
		return bad("evidence", whyNoProof)
	case !slices.Equal(r.NotRun, PlainChecksNotRun()):
		return bad("not_run", "is not the checks of the contract that had no proof to read")
	case r.Policy == nil:
		return c.missing(at + ".policy")
	}
	d := r.Policy.Delegation
	switch {
	case !d.PlainRequest:
		return bad("policy.delegation.plain_request", "is not true, and the request has no proof")
	case len(d.PermittedDNSNames) == 0:
		return c.missing(at + ".policy.delegation.permitted_dns_names")
	}
	return c.oneOf(at+".policy.delegation.certificates_for", d.CertificatesFor, wanted.ForServers, wanted.ForClients, wanted.ForBoth)
}

// intermediateRecord holds the record of a ceremony that signed an intermediate.
func (c checker) intermediateRecord(data []byte, r *Record) error {
	name, renewed, ok := signedDelegation(r.Applied)
	if !ok {
		return formatError(c.what, "applied", "is not one change %s of delegations/<name>, and after it the renewal of the key that signs", ChangeSignIntermediate)
	}
	if err := c.renewalRecord(data, r, renewed); err != nil {
		return err
	}
	if r.Outcome != OutcomeCompleted {
		return nil
	}
	if len(r.Requests) != 1 || r.Requests[0].DelegationName() != name || r.Requests[0].Type != RequestTypeX509Intermediate {
		return formatError(c.what, "requests", "is not the one request of the intermediate, with the name of its delegation")
	}
	answer := r.Requests[0].Artifacts
	if !slices.EqualFunc(answer, answerPathsOf(r.Requests[0].Stem, r.Requests[0].Plain), func(f FileRef, path string) bool { return f.Path == path && slices.Contains(r.Artifacts, f) }) {
		return formatError(c.what, "requests[0].artifacts", "is not the files of the answer, as the artifacts of the record list them")
	}
	return nil
}

// limitsFit refuses the limits of an intermediate in the copy of another delegation: version 1 has no such member.
func (c checker) limitsFit(at string, r RecordRequest) error {
	d := r.Policy.Delegation
	limits := len(d.PermittedURIHosts)+len(d.PermittedDNSNames)+len(d.PermittedIPRanges) > 0 || d.PlainRequest || d.CertificatesFor != ""
	if intermediate := r.Type == RequestTypeX509Intermediate; intermediate && d.Type != r.Type || !intermediate && limits {
		return formatError(c.what, at+".policy.delegation", "is not a delegation of the type of the request")
	}
	if d.PlainRequest != (d.CertificatesFor != "") {
		return formatError(c.what, at+".policy.delegation", "holds plain_request or certificates_for alone: the two stand together")
	}
	return c.ipRanges(at+".policy.delegation.permitted_ip_ranges", d.PermittedIPRanges, d.PlainRequest)
}
