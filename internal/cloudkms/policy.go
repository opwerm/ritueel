package cloudkms

import "encoding/json"

// The two values that the Sign statement asks for, and the names of the conditions (AWS KMS condition keys).
const (
	signingAlgorithm = "ECDSA_SHA_384"
	messageType      = "DIGEST"

	condAlgorithm = "kms:SigningAlgorithm"
	condMessage   = "kms:MessageType"
	condPrincipal = "aws:PrincipalArn"
	condReplica   = "kms:ReplicaRegion"
)

// The actions that the checks look for by name.
const (
	actSign          = "kms:Sign"
	actReplicate     = "kms:ReplicateKey"
	actUpdatePrimary = "kms:UpdatePrimaryRegion"
)

// statement is one statement of a policy that ritueel writes. The order of its members is the order of the text.
type statement struct {
	Sid       string                       `json:"Sid"`
	Effect    string                       `json:"Effect"`
	Principal any                          `json:"Principal"`
	Action    []string                     `json:"Action"`
	Resource  string                       `json:"Resource"`
	Condition map[string]map[string]string `json:"Condition,omitempty"`
}

type document struct {
	Version   string      `json:"Version"`
	ID        string      `json:"Id"`
	Statement []statement `json:"Statement"`
}

type awsPrincipal struct {
	AWS []string `json:"AWS"`
}

func allow(sid string, roles []string, actions ...string) statement {
	return statement{Sid: sid, Effect: "Allow", Principal: awsPrincipal{AWS: roles}, Action: actions, Resource: "*"}
}

func denyAll(sid string, actions ...string) statement {
	return statement{Sid: sid, Effect: "Deny", Principal: "*", Action: actions, Resource: "*"}
}

func (s Settings) read() statement {
	return allow("Read", []string{s.AdminRole, s.CeremonyRole},
		"kms:DescribeKey", "kms:GetPublicKey", "kms:GetKeyPolicy", "kms:ListResourceTags", "kms:ListGrants")
}

func (s Settings) manage() statement {
	return allow("Manage", []string{s.AdminRole}, "kms:PutKeyPolicy", "kms:TagResource", "kms:DisableKey", "kms:EnableKey")
}

func (s Settings) deletion() []statement {
	return []statement{
		allow("Delete", []string{s.DeletionRole}, "kms:ScheduleKeyDeletion"),
		allow("CancelDeletion", []string{s.AdminRole}, "kms:CancelKeyDeletion"),
	}
}

// signOnly lets one role sign SHA-384 digests and nothing else.
func signOnly(role string) statement {
	sign := allow("Sign", []string{role}, actSign)
	sign.Condition = map[string]map[string]string{"StringEquals": {condAlgorithm: signingAlgorithm, condMessage: messageType}}
	return sign
}

func denyGrants() statement {
	return denyAll("DenyGrants", "kms:CreateGrant", "kms:RetireGrant", "kms:RevokeGrant")
}

// Policy returns the text of the key policy, the same bytes for the same settings: the table "The key
// policy" of docs/reference/kms-root.md, one statement for each row and in its order. The key and its replica get
// the same text.
//
// Nobody may replicate but the break-glass role, by a Deny for every principal whose aws:PrincipalArn is another
// one. That key holds the ARN of the role, not of its session, and AWS advises this form in place of NotPrincipal.
func (s Settings) Policy() (string, error) {
	if err := s.Check(); err != nil {
		return "", err
	}
	return write("ritueel-root-key", s.final())
}

// openPolicy returns the policy of a test key at its end: the final policy, and a statement that gives the key back to
// the account, so that its holder can still work on a key when a test run stops. Checks 3a and 4 refuse it.
func (s Settings) openPolicy() (string, error) {
	if err := s.Check(); err != nil {
		return "", err
	}
	root := "arn:" + partitionOf(s.AdminRole) + ":iam::" + s.Account + ":root"
	return write("ritueel-test-key-end", append(s.final(), allow("Account", []string{root}, "kms:*")))
}

func (s Settings) final() []statement {
	sign := signOnly(s.CeremonyRole)
	noReplicas := denyAll("DenyReplicas", actReplicate, actUpdatePrimary)
	noReplicas.Condition = map[string]map[string]string{"ArnNotEquals": {condPrincipal: s.BreakGlassRole}}

	list := []statement{s.read(), sign, s.manage()}
	list = append(list, s.deletion()...)
	return append(list, allow("BreakGlass", []string{s.BreakGlassRole}, actReplicate, actUpdatePrimary), noReplicas, denyGrants())
}

// birthPolicy returns the policy that a key has between its birth and the final policy. Nobody may sign under
// it. The admin role may replicate the key to the replica Region and to no other. The deletion role may
// already schedule its deletion, so that a birth that stops half way leaves a key that the holder can remove.
func (s Settings) birthPolicy() (string, error) {
	if err := s.Check(); err != nil {
		return "", err
	}
	replicate := allow("ReplicateAtBirth", []string{s.AdminRole}, actReplicate)
	replicate.Condition = map[string]map[string]string{"StringEquals": {condReplica: s.ReplicaRegion}}
	list := append([]statement{s.read(), s.manage()}, s.deletion()...)
	list = append(list, replicate, denyGrants())
	return write("ritueel-root-key-birth", list)
}

func write(id string, list []statement) (string, error) {
	text, err := json.MarshalIndent(document{Version: "2012-10-17", ID: id, Statement: list}, "", "  ")
	return string(text), err // at most a dozen ARNs of 512 bytes: far below the 32768 characters that AWS takes
}
