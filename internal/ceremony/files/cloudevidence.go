package files

import (
	"bytes"
	"slices"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/strictjson"
)

// The two evidence files of a cloud root that ritueel writes itself (docs/reference/kms-root.md, "Evidence files"). The
// others are the key policies, byte for byte as the service returned them. All of it is public.

// CloudKeyEvidence is the file <purpose>.key.json: what the service said of one key.
type CloudKeyEvidence struct {
	KeyARN          string            `json:"key_arn"`
	Spec            string            `json:"spec"`
	Usage           string            `json:"usage"`
	Origin          string            `json:"origin"`
	MultiRegion     bool              `json:"multi_region"`
	State           string            `json:"state"`
	ReplicaARN      string            `json:"replica_arn"`
	Tags            map[string]string `json:"tags"`
	PublicKeySHA256 string            `json:"public_key_sha256"`
	PolicySHA256    string            `json:"policy_sha256"`
}

// CloudResult is result.json of a cloud root: the checks that ran on each key before the birth signed.
type CloudResult struct {
	Version int64  `json:"version"`
	Store   string `json:"store"`
	// RoleSession is the ARN of the session of the ceremony role. It is no credential.
	RoleSession string           `json:"role_session"`
	CheckedAt   string           `json:"checked_at"`
	Keys        []CloudResultKey `json:"keys"`
}

// CloudResultKey are the checks of one key, in the order of the page.
type CloudResultKey struct {
	Purpose string             `json:"purpose"`
	KeyARN  string             `json:"key_arn"`
	Checks  []CloudResultCheck `json:"checks"`
}

// CloudResultCheck is one check, by the number that the page gives it, with its outcome.
type CloudResultCheck struct {
	Check   string `json:"check"`
	Outcome string `json:"outcome"`
}

// CloudChecks are the numbers of the checks, in the order in which they run.
var CloudChecks = []string{"1", "2", "3", "3a", "3b", "4", "5", "6", "7", "8", "9"}

// CloudCheckPassed is the one outcome with which a key signs.
const CloudCheckPassed = "passed"

// What the service calls the one kind of key that a cloud root has.
const (
	CloudKeySpec   = "ECC_NIST_P384"
	CloudKeyUsage  = "SIGN_VERIFY"
	CloudKeyOrigin = "AWS_KMS"
	CloudKeyState  = "Enabled"
)

// Canonical returns the bytes of the file, or an error for a value that [ReadCloudKeyEvidence] refuses.
func (e *CloudKeyEvidence) Canonical() ([]byte, error) {
	if err := e.validate(); err != nil {
		return nil, err
	}
	return canonjson.Marshal(e)
}

// Canonical returns the bytes of the file, or an error for a value that [ReadCloudResult] refuses.
func (r *CloudResult) Canonical() ([]byte, error) {
	if err := r.validate(); err != nil {
		return nil, err
	}
	return canonjson.Marshal(r)
}

// ReadCloudKeyEvidence reads the file <purpose>.key.json in its one form.
func ReadCloudKeyEvidence(data []byte) (*CloudKeyEvidence, error) {
	var e CloudKeyEvidence
	if err := readEvidence(data, "key.json", &e, e.Canonical); err != nil {
		return nil, err
	}
	return &e, nil
}

// ReadCloudResult reads result.json of a cloud root in its one form.
func ReadCloudResult(data []byte) (*CloudResult, error) {
	var r CloudResult
	if err := readEvidence(data, "result.json", &r, r.Canonical); err != nil {
		return nil, err
	}
	return &r, nil
}

// readEvidence reads the bytes into a value, whose own check and canonical form must give the same bytes.
func readEvidence(data []byte, what string, into any, again func() ([]byte, error)) error {
	if err := strictjson.Unmarshal(data, into, strictjson.Options{MaxBytes: strictjson.DefaultMaxBytes}); err != nil {
		return formatError(what, "file", "is not in the form that ritueel writes")
	}
	b, err := again()
	if err != nil {
		return err
	}
	if !bytes.Equal(b, data) {
		return formatError(what, "file", "is not in the canonical form that ritueel writes")
	}
	return nil
}

func (e *CloudKeyEvidence) validate() error {
	c := checker{what: "key.json"}
	_, region := ARNPlace(e.ReplicaARN)
	switch {
	case !cloudKeyARN.MatchString(e.KeyARN):
		return formatError(c.what, "key_arn", "is not the ARN of a multi-Region key")
	case region == "" || e.ReplicaARN == e.KeyARN || CloudReplicaARN(e.KeyARN, region) != e.ReplicaARN:
		return formatError(c.what, "replica_arn", "is not the ARN of the replica of the key in another Region")
	case e.Spec != CloudKeySpec || e.Usage != CloudKeyUsage || e.Origin != CloudKeyOrigin || e.State != CloudKeyState || !e.MultiRegion:
		return formatError(c.what, "spec", "and usage, origin, state and multi_region are not those of a root key")
	case len(e.Tags) == 0:
		return c.missing("tags")
	}
	if err := c.digest("public_key_sha256", e.PublicKeySHA256, true); err != nil {
		return err
	}
	return c.digest("policy_sha256", e.PolicySHA256, true)
}

func (r *CloudResult) validate() error {
	c := checker{what: "result.json"}
	switch {
	case r.Version != FormatVersion || r.Store != StoreAWSKMS:
		return formatError(c.what, "version", "and store are not 1 and %s", StoreAWSKMS)
	case !cloudSession.MatchString(r.RoleSession):
		return formatError(c.what, "role_session", "is not the ARN of the session of a role")
	case len(r.Keys) == 0:
		return c.missing("keys")
	}
	for _, k := range r.Keys {
		if !cloudKeyARN.MatchString(k.KeyARN) {
			return formatError(c.what, "keys.key_arn", "is not the ARN of a multi-Region key")
		}
		if !slices.EqualFunc(k.Checks, CloudChecks, func(got CloudResultCheck, want string) bool {
			return got == CloudResultCheck{Check: want, Outcome: CloudCheckPassed}
		}) {
			return formatError(c.what, "keys.checks", "are not all checks of a root key, in order, each passed")
		}
	}
	return c.time("checked_at", r.CheckedAt, true)
}
