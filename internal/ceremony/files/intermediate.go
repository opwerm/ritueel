package files

import (
	"slices"
	"strings"
)

// The formats of a ceremony that signs an intermediate from a request with a proof (docs/reference/ceremony-record.md, "An
// intermediate"). The names stand here and nowhere else: the first release that writes them fixes them, and until then they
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

// IntermediatePlan is the member intermediate of a plan. The two files of the request are the "inputs" of the plan.
type IntermediatePlan struct {
	// Stem is the name of the request, which is the name of the delegation.
	Stem string `json:"stem"`
	// Store is the key store that the proof says, and Key the SHA-256 of the public key of the request.
	Store string `json:"store"`
	Key   string `json:"key"`
	// Subject is the subject that the request asks for, and the certificate gets.
	Subject string `json:"subject"`
	// The three lists are the limits of the certificate: the names that the service may sign for.
	PermittedURIHosts []string `json:"permitted_uri_hosts,omitempty"`
	PermittedDNSNames []string `json:"permitted_dns_names,omitempty"`
	PermittedIPRanges []string `json:"permitted_ip_ranges,omitempty"`
	// CertificateSerial is the serial of the new certificate, and ValidUntil its end.
	CertificateSerial string `json:"certificate_serial"`
	ValidUntil        string `json:"valid_until"`
	// Writes are the two files of the answer.
	Writes []string `json:"writes"`
}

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

// certificateSerial reports whether s is the serial of a certificate: 1 to 40 lower-case hexadecimal digits, no zero first.
func certificateSerial(s string) bool {
	return s != "" && len(s) <= 40 && s[0] != '0' && strings.Trim(s, "0123456789abcdef") == ""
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
	if in.Stem != name {
		return bad(at("stem"), "is not the name of the delegation")
	}
	if !slices.EqualFunc(p.Inputs, RequestPaths(name), func(f FileRef, path string) bool { return f.Path == path }) {
		return bad("inputs", "is not the two files of the request")
	}
	if err := c.oneOf(at("store"), in.Store, StorePIV, storeOpenPGPCard, StoreAWSKMS, StoreSoftware); err != nil {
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
	if !slices.Equal(in.Writes, AnswerPaths(name)) {
		return bad(at("writes"), "is not the two files of the answer")
	}
	return nil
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
	if len(r.Requests) != 1 || r.Requests[0].Stem != name || r.Requests[0].Type != RequestTypeX509Intermediate {
		return formatError(c.what, "requests", "is not the one request of the intermediate, with the name of its delegation")
	}
	answer := r.Requests[0].Artifacts
	if !slices.EqualFunc(answer, AnswerPaths(name), func(f FileRef, path string) bool { return f.Path == path && slices.Contains(r.Artifacts, f) }) {
		return formatError(c.what, "requests[0].artifacts", "is not the two files of the answer, as the artifacts of the record list them")
	}
	return nil
}

// limitsFit refuses the limits of an intermediate in the copy of another delegation: version 1 has no such member.
func (c checker) limitsFit(at string, r RecordRequest) error {
	d := r.Policy.Delegation
	limits := len(d.PermittedURIHosts) + len(d.PermittedDNSNames) + len(d.PermittedIPRanges)
	if intermediate := r.Type == RequestTypeX509Intermediate; intermediate && d.Type != r.Type || !intermediate && limits > 0 {
		return formatError(c.what, at+".policy.delegation", "is not a delegation of the type of the request")
	}
	return nil
}
