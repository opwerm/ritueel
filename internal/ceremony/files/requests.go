package files

import (
	"fmt"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/wanted"
)

// The member requests of a ceremony record: what a ceremony holds of each request that it bound
// (docs/reference/ceremony-record.md, "The record").

const (
	// RequestTypeOpenPGPSubkey is the type of a request that brings an OpenPGP subkey.
	// [RequestTypeX509Intermediate] is the other type that a ceremony answers.
	RequestTypeOpenPGPSubkey = "openpgp-subkey"
	// RequestIssued is the outcome of a request that the ceremony bound.
	RequestIssued = "issued"
)

// storeOpenPGPCard is a key on an OpenPGP card, in the words of the hand-off contract.
const storeOpenPGPCard = "openpgp-card"

// The members of the evidence of a request.
const (
	EvidenceUnprotected      = "unprotected"
	EvidenceSlot             = "slot"
	EvidenceSerial           = "serial"
	EvidenceFingerprint      = "fingerprint"
	EvidenceCreated          = "created"
	EvidenceFormFactor       = "form_factor"
	EvidenceUnreadExtensions = "unread_extensions"
	EvidencePolicyRead       = "policy_read"
	EvidenceBundleVersion    = "attestation_bundle_version"
	EvidenceBundleSHA256     = "attestation_bundle_sha256"
	EvidenceFirmware         = "firmware"
	EvidenceTouch            = "touch"
	EvidencePINPolicy        = "pin_policy"
)

// The members that the evidence of a key on an OpenPGP card has, and those that it has only when
// the attestation says them.
var (
	openPGPCardEvidence = []string{
		EvidenceSlot, EvidenceSerial, EvidenceFingerprint, EvidenceCreated, EvidencePolicyRead,
		EvidenceBundleVersion, EvidenceBundleSHA256, EvidenceFirmware, EvidenceTouch,
	}
	openPGPCardOptional = []string{EvidenceFormFactor, EvidenceUnreadExtensions}
)

// RecordRequest is one member of "requests" of a ceremony record.
type RecordRequest struct {
	// Stem is the name of the request: its folder is requests/<stem>.
	Stem string `json:"stem"`
	// Delegation is the name of the delegation that the request is for, when it is not the stem. Only the record of a
	// renewal has it (see [RecordRequest.DelegationName]): a second request for one delegation needs a stem of its own.
	Delegation *string `json:"delegation,omitempty"`
	// Type is the type of the request.
	Type string `json:"type"`
	// RequestSHA256 is the digest of the file of the request, <stem>.subkey.pgp or <stem>.csr.pem, and ProofSHA256
	// that of <stem>.proof.json. A plain request has no proof, so ProofSHA256, Store and Evidence are empty, and only there.
	RequestSHA256 string `json:"request_sha256"`
	ProofSHA256   string `json:"proof_sha256,omitempty"`
	// Store is the key store, and Key the fingerprint of the requester's key: of an intermediate, the SHA-256 of its public key.
	Store string `json:"store,omitempty"`
	Key   string `json:"key"`
	// Plain is true for a request with no proof (record 0024): nothing proved where its key lives. NotRun are then the checks
	// of the contract that had no proof to read, always [PlainChecksNotRun].
	Plain  bool    `json:"plain,omitempty"`
	NotRun []int64 `json:"not_run,omitempty"`
	// Evidence is what was read from the proof and checked.
	Evidence map[string]any `json:"evidence,omitempty"`
	// Policy is the copy of the policy that was applied.
	Policy *RequestPolicy `json:"policy"`
	// Outcome is issued.
	Outcome string `json:"outcome"`
	// Artifacts are the files of the answer with their digests; the list is empty when no answer
	// file was written.
	Artifacts []FileRef `json:"artifacts"`
}

// RequestPolicy is "policy" of a request: the policy block of ritueel.yaml and the wanted file of
// the delegation, as they were applied.
type RequestPolicy struct {
	Policy     PolicyCopy     `json:"policy"`
	Delegation DelegationCopy `json:"delegation"`
}

// PolicyCopy is the policy block of ritueel.yaml.
type PolicyCopy struct {
	Stores                 []string `json:"stores"`
	MinFirmware            string   `json:"min_firmware"`
	PINPolicy              []string `json:"pin_policy"`
	RequireNameConstraints bool     `json:"require_name_constraints"`
	ValidityMonths         int64    `json:"validity_months"`
}

// DelegationCopy is the members of the wanted file of the delegation.
type DelegationCopy struct {
	Type         string            `json:"type"`
	Root         string            `json:"root"`
	Capability   string            `json:"capability,omitempty"`
	Card         string            `json:"card,omitempty"`
	Touch        string            `json:"touch,omitempty"`
	KMSReadRoles map[string]string `json:"kms_read_roles,omitempty"`
	// The limits of an intermediate, only for the type x509-intermediate.
	PermittedURIHosts []string `json:"permitted_uri_hosts,omitempty"`
	PermittedDNSNames []string `json:"permitted_dns_names,omitempty"`
	PermittedIPRanges []string `json:"permitted_ip_ranges,omitempty"`
	// The two members for a plain request, each when the wanted file has it.
	PlainRequest    bool   `json:"plain_request,omitempty"`
	CertificatesFor string `json:"certificates_for,omitempty"`
}

// The suffixes of the two files of a request of an OpenPGP subkey.
const (
	requestSubkeySuffix = ".subkey.pgp"
	requestProofSuffix  = ".proof.json"
)

// Inputs are the files of the request that stand in the bundle, with their digests: the request and its proof, and the
// request alone when it is a plain one.
func (r RecordRequest) Inputs() []FileRef {
	request, proof := r.Files()
	if r.Plain {
		return []FileRef{request}
	}
	return []FileRef{request, proof}
}

// Files are the two files of the request with their digests, with their paths in the bundle: the
// request itself and its proof. A plain request has no proof: see [RecordRequest.Inputs].
func (r RecordRequest) Files() (request, proof FileRef) {
	base, suffix := "requests/"+r.Stem+"/"+r.Stem, requestSubkeySuffix
	if r.Type == RequestTypeX509Intermediate {
		suffix = requestCSRSuffix
	}
	return FileRef{Path: base + suffix, SHA256: r.RequestSHA256}, FileRef{Path: base + requestProofSuffix, SHA256: r.ProofSHA256}
}

// bindObjectPrefix is what stands before the name of the delegation in the object of a change
// bind-subkey. The name of the request is the name of the delegation.
const bindObjectPrefix = "delegations/"

// DelegationName is the name of the delegation that the request is for: the member delegation, and the stem without it.
func (r RecordRequest) DelegationName() string {
	if r.Delegation != nil {
		return *r.Delegation
	}
	return r.Stem
}

// CheckRequestsFit holds the requests of a record to its changes: one request for each change
// bind-subkey, in the order of the changes, with the name of the delegation as its stem. A renewal has at most one
// request for each delegation that it renews, in the order of the changes: a key that ritueel made needs none.
func CheckRequestsFit(changes []AppliedChange, requests []RecordRequest) error {
	if slices.ContainsFunc(changes, func(c AppliedChange) bool { return c.Change == ChangeSignIntermediate }) {
		// [ReadRecord] holds the one request to its delegation
		if len(requests) != 1 || changes[0] != (AppliedChange{ChangeSignIntermediate, bindObjectPrefix + requests[0].DelegationName()}) {
			return formatError("ceremony record", "requests", "is not the one request of the intermediate, with the name of its delegation")
		}
		return nil
	}
	if slices.ContainsFunc(changes, func(c AppliedChange) bool { return c.Change == ChangeRenew }) {
		return checkRenewalRequestsFit(changes, requests)
	}
	if slices.ContainsFunc(requests, func(r RecordRequest) bool { return r.Delegation != nil }) {
		return formatError("ceremony record", "requests.delegation", "is only in the record of a renewal")
	}
	var names []string
	for _, c := range changes {
		if c.Change != ChangeBindSubkey {
			continue
		}
		name, ok := strings.CutPrefix(c.Object, bindObjectPrefix)
		if !ok {
			return formatError("ceremony record", "applied", "has a change bind-subkey whose object is not a delegation")
		}
		names = append(names, name)
	}
	if !slices.EqualFunc(names, requests, func(name string, r RecordRequest) bool { return name == r.Stem }) {
		return formatError("ceremony record", "requests", "does not hold one request for each subkey that was bound, in the order of the changes")
	}
	return nil
}

// checkRenewalRequestsFit is [CheckRequestsFit] for a renewal: the delegations of the requests are some of those of the
// changes, each once and in their order.
func checkRenewalRequestsFit(changes []AppliedChange, requests []RecordRequest) error {
	next := 0
	for _, r := range requests {
		i := slices.IndexFunc(changes[next:], func(c AppliedChange) bool {
			return c.Change == ChangeRenew && c.Object == bindObjectPrefix+r.DelegationName()
		})
		if i < 0 {
			return formatError("ceremony record", "requests", "holds a request for a delegation that the renewal does not renew, two for one, or one out of the order of the changes")
		}
		next += i + 1
	}
	return nil
}

// isStem reports whether s is the name of a request: 1 to 63 lower-case letters, digits and
// hyphens that start with a letter or a digit.
func isStem(s string) bool {
	if s == "" || len(s) > 63 || s[0] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// requests judges the list "requests" of a record: not an empty list, no stem twice and each entry
// whole. The words of an error show no value of the evidence: it can hold a serial number.
func (c checker) requests(list []RecordRequest) error {
	if list == nil {
		return nil
	}
	if len(list) == 0 {
		return formatError(c.what, "requests", "is an empty list: leave the member out, or give it an entry")
	}
	seen := make(map[string]bool, len(list))
	for i, r := range list {
		at := fmt.Sprintf("requests[%d]", i)
		if !isStem(r.Stem) {
			return formatError(c.what, at+".stem", "is not the name of a request")
		}
		if seen[r.Stem] {
			return formatError(c.what, at+".stem", "is the stem of an earlier entry")
		}
		seen[r.Stem] = true
		if r.Delegation != nil {
			if wanted.ValidName(*r.Delegation) != nil {
				return formatError(c.what, at+".delegation", "is not the name of a delegation")
			}
			if *r.Delegation == r.Stem {
				return formatError(c.what, at+".delegation", "is the stem: the member is left out then")
			}
		}
		if err := c.request(at, r); err != nil {
			return err
		}
	}
	return nil
}

func (c checker) request(at string, r RecordRequest) error {
	proved := func() error {
		if r.Plain {
			return c.plainRequest(at, r)
		}
		if err := c.digest(at+".proof_sha256", r.ProofSHA256, true); err != nil {
			return err
		}
		return c.oneOf(at+".store", r.Store, StorePIV, storeOpenPGPCard, StoreAWSKMS, StoreSoftware)
	}
	for _, err := range []error{
		c.oneOf(at+".type", r.Type, RequestTypeOpenPGPSubkey, RequestTypeX509Intermediate),
		c.digest(at+".request_sha256", r.RequestSHA256, true),
		proved(),
		c.oneOf(at+".outcome", r.Outcome, RequestIssued),
	} {
		if err != nil {
			return err
		}
	}
	digits := 40
	if r.Type == RequestTypeX509Intermediate {
		digits = 64
	}
	if !isHex(r.Key, digits) {
		return formatError(c.what, at+".key", "is not %d lower-case hexadecimal digits", digits)
	}
	if !r.Plain {
		if err := c.evidence(at+".evidence", r); err != nil {
			return err
		}
	}
	if err := c.requestPolicy(at+".policy", r.Policy); err != nil {
		return err
	}
	if err := c.limitsFit(at, r); err != nil {
		return err
	}
	if r.Artifacts == nil {
		return c.missing(at + ".artifacts")
	}
	return c.refs(at+".artifacts", r.Artifacts)
}

// evidence holds the evidence of a request to what its store gives. The members of piv and aws-kms
// are not fixed yet, so their evidence is only an object that is not empty.
func (c checker) evidence(at string, r RecordRequest) error {
	e := r.Evidence
	if len(e) == 0 {
		return c.missing(at)
	}
	switch r.Store {
	case StoreSoftware:
		if len(e) != 1 || e[EvidenceUnprotected] != true {
			return formatError(c.what, at, "of a key in a file is the one member unprotected, which is true")
		}
	case storeOpenPGPCard:
		for _, name := range openPGPCardEvidence {
			if _, ok := e[name]; !ok {
				return c.missing(at + "." + name)
			}
		}
		for name, v := range e {
			if !slices.Contains(openPGPCardEvidence, name) && !slices.Contains(openPGPCardOptional, name) {
				return formatError(c.what, at, "has a member that the evidence of a key on an OpenPGP card does not have")
			}
			if name == EvidencePolicyRead {
				if v != false {
					return formatError(c.what, at+"."+name, "is not false: the attestation holds no PIN rule")
				}
				continue
			}
			if s, ok := v.(string); !ok || s == "" {
				return formatError(c.what, at+"."+name, "is not a text")
			}
		}
		text := func(name string) string { s, _ := e[name].(string); return s }
		switch {
		case text(EvidenceSlot) != "signature" && text(EvidenceSlot) != "authentication":
			return formatError(c.what, at+"."+EvidenceSlot, "is not signature or authentication")
		case text(EvidenceFingerprint) != r.Key:
			return formatError(c.what, at+"."+EvidenceFingerprint, "is not the key of the request")
		case CheckTime(text(EvidenceCreated)) != nil:
			return formatError(c.what, at+"."+EvidenceCreated, "is not a time")
		case !IsDigest(text(EvidenceBundleSHA256)):
			return formatError(c.what, at+"."+EvidenceBundleSHA256, "is not a SHA-256 digest")
		}
	}
	return nil
}

func (c checker) requestPolicy(at string, p *RequestPolicy) error {
	switch {
	case p == nil:
		return c.missing(at)
	case len(p.Policy.Stores) == 0:
		return c.missing(at + ".policy.stores")
	case p.Policy.MinFirmware == "":
		return c.missing(at + ".policy.min_firmware")
	case len(p.Policy.PINPolicy) == 0:
		return c.missing(at + ".policy.pin_policy")
	case p.Policy.ValidityMonths < 1:
		return c.missing(at + ".policy.validity_months")
	case p.Delegation.Type == "":
		return c.missing(at + ".delegation.type")
	case p.Delegation.Root == "":
		return c.missing(at + ".delegation.root")
	}
	return nil
}
