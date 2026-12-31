package files

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// A signing key in the cloud key service below a main GPG key (record 0032): the member cloud_signing_key of the plan that binds it and of the record of
// that ceremony. Both are members of version 2.

// PurposeCloudSigning is the purpose of a signing key in the journal of births.
const PurposeCloudSigning = "openpgp-sign"

// CloudSigningPlan is the member cloud_signing_key of a plan that binds a signing key in the cloud key service: where the key is and who may do what with
// it. The bindings of the plan say the rest. It holds no credential.
type CloudSigningPlan struct {
	Account string `json:"account"`
	Region  string `json:"region"`
	// AdminRole makes the key, SigningRole is the only one that signs with it, and DeletionRole may schedule its deletion.
	AdminRole    string `json:"admin_role"`
	SigningRole  string `json:"signing_role"`
	DeletionRole string `json:"deletion_role"`
	// PolicySHA256 is the digest of the key policy that the key has after its birth.
	PolicySHA256 string `json:"policy_sha256"`
	// KeyARN is the key that a stopped ceremony made and whose finished request is bound now. It is absent when this ceremony makes the key.
	KeyARN string `json:"key_arn,omitempty"`
}

// KeyPlace is what the journal says of the place of a key that has no name yet.
func (k *CloudSigningPlan) KeyPlace() string { return "account " + k.Account + ", Region " + k.Region }

// CloudSigningKey is the member cloud_signing_key of a ceremony record: what the ceremony read of the signing key right before the main key signed for it.
type CloudSigningKey struct {
	// RoleSession is the ARN of the session of the admin role.
	RoleSession string `json:"role_session"`
	KeyARN      string `json:"key_arn"`
	// PolicySHA256 is the digest of the key policy as the service returned it.
	PolicySHA256 string `json:"policy_sha256"`
}

// cloudSingleARN is the ARN of a key in one Region. The id of such a key has another form than that of a multi-Region key.
var cloudSingleARN = regexp.MustCompile(`^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// ReadCloudSigningBirth reads the lines of the journal of births of a ceremony that made a signing key in the cloud key service and was not stopped: that
// the service was asked, the name of the key, and the key itself. The label is that of the main key.
func ReadCloudSigningBirth(p *CloudSigningPlan, label string, lines [][]byte) (CloudBorn, error) {
	k := CloudBorn{Purpose: PurposeCloudSigning}
	steps := append(slices.Clone(stepsOf(PurposeCloudSigning)), "")
	if len(lines) != len(steps) {
		return CloudBorn{}, fmt.Errorf("births.jsonl holds %d lines, and the birth of a signing key has %d", len(lines), len(steps))
	}
	for i, step := range steps {
		l, err := ReadBirthLine(lines[i])
		if err != nil {
			return CloudBorn{}, fmt.Errorf("line %d of births.jsonl is refused by its reader: %w", i+1, err)
		}
		place := p.KeyPlace()
		switch step {
		case StepMade:
			if place = l.Place; !p.holds(l.Place) {
				place = ""
			}
			k.KeyARN = l.Place
		case "":
			place, k.PublicKeySHA256 = k.KeyARN, l.PublicKeySHA256
		}
		if l.Label != label || l.Purpose != PurposeCloudSigning || l.Store != StoreAWSKMS || l.Step != step || l.Place != place {
			return CloudBorn{}, fmt.Errorf("line %d of births.jsonl is not the line of the plan for the signing key", i+1)
		}
	}
	return k, nil
}

// CloudSigningSubkey is what the bindings of a plan say of the one subkey whose key is in the cloud key service.
type CloudSigningSubkey struct {
	// Label is the label of the main key, and Entry the name of the entry of signing_keys, which is that of the request too.
	Label, Entry string
	// Created is the creation time of the subkey, which its fingerprint covers.
	Created string
}

// CloudSigningSubkey reads that subkey from a plan. It is false for a plan that binds no signing key in the cloud key service.
func (p *Plan) CloudSigningSubkey() (CloudSigningSubkey, bool) {
	var b struct {
		Label   string `json:"label"`
		Subkeys []struct {
			Request string `json:"request"`
			Created string `json:"created"`
		} `json:"subkeys"`
	}
	if p.CloudSigningKey == nil || json.Unmarshal(p.Bindings, &b) != nil || len(b.Subkeys) != 1 {
		return CloudSigningSubkey{}, false
	}
	return CloudSigningSubkey{Label: b.Label, Entry: b.Subkeys[0].Request, Created: b.Subkeys[0].Created}, true
}

// CloudSigningOrigin is a signing key in the cloud key service with the ceremony that made it. A key whose ceremony stopped after its request was
// finished is bound by a later one, and that is done only for a key that a closed ceremony of the same history made: whoever can write a request can name
// any key, and a key that nobody here made may have signed before.
type CloudSigningOrigin struct {
	Subkey CloudSigningSubkey
	Place  CloudSigningPlan
	Born   CloudBorn
}

// CloudSigningOriginOf reads the key that a closed ceremony made from its plan and the lines of its journal of births. It is false when the plan makes no
// signing key in the cloud key service, when the subkey is not of the time of the ceremony, and when the journal does not name a finished key.
func CloudSigningOriginOf(p *Plan, births [][]byte) (CloudSigningOrigin, bool) {
	sub, ok := p.CloudSigningSubkey()
	if !ok || p.CloudSigningKey.KeyARN != "" || p.CeremonyTime == "" || sub.Created != p.CeremonyTime {
		return CloudSigningOrigin{}, false
	}
	born, err := ReadCloudSigningBirth(p.CloudSigningKey, sub.Label, births)
	if err != nil {
		return CloudSigningOrigin{}, false
	}
	return CloudSigningOrigin{Subkey: sub, Place: *p.CloudSigningKey, Born: born}, true
}

// Made reports whether this is the key of an entry: its name, the creation time of its subkey, its ARN and the digest of its public key.
func (o CloudSigningOrigin) Made(entry, created, arn, publicKeySHA256 string) bool {
	return o.Subkey.Entry == entry && o.Subkey.Created == created && o.Born.KeyARN == arn && o.Born.PublicKeySHA256 == publicKeySHA256
}

// Differs compares the place and the roles that the key was made with to those of another plan. It names the first that is another, and what it was; both
// are "" when none is.
func (o CloudSigningOrigin) Differs(k *CloudSigningPlan) (what, was string) {
	for _, m := range []struct{ what, was, is string }{
		{"account", o.Place.Account, k.Account},
		{"Region", o.Place.Region, k.Region},
		{"admin role", o.Place.AdminRole, k.AdminRole},
		{"signing role", o.Place.SigningRole, k.SigningRole},
		{"deletion role", o.Place.DeletionRole, k.DeletionRole},
	} {
		if m.was != m.is {
			return m.what, m.was
		}
	}
	return "", ""
}

// holds reports whether the ARN is of a key in one Region, that of the plan, and of its account.
func (k *CloudSigningPlan) holds(arn string) bool {
	part := strings.Split(arn, ":")
	return cloudSingleARN.MatchString(arn) && part[3] == k.Region && part[4] == k.Account
}

const (
	whySingleARN    = "is not the ARN of a key in one Region"
	memberSigning   = "cloud_signing_key"
	whySigningAlone = "is only there when a ceremony binds one signing key in the cloud key service and no other subkey"
)

// cloudSigningPlan checks the member cloud_signing_key of a plan. That it stands beside bindings and no other kind is the rule of [checker.oneKind].
func (c checker) cloudSigningPlan(p *Plan) error {
	k := p.CloudSigningKey
	if k == nil {
		return nil
	}
	const at = memberSigning + "."
	if len(p.Bindings) == 0 {
		return formatError(c.what, memberSigning, "%s", whySigningAlone)
	}
	switch {
	case !cloudAccount.MatchString(k.Account):
		return formatError(c.what, at+"account", "is not an account of 12 digits")
	case !cloudRegion.MatchString(k.Region):
		return formatError(c.what, at+"region", "is not the name of a Region")
	}
	if err := c.cloudRoles(at, k.Account, []string{"admin_role", "signing_role", "deletion_role"}, []string{k.AdminRole, k.SigningRole, k.DeletionRole}); err != nil {
		return err
	}
	if k.KeyARN != "" && !k.holds(k.KeyARN) {
		return formatError(c.what, at+"key_arn", "%s of the account and the Region of the plan", whySingleARN)
	}
	return c.digest(at+"policy_sha256", k.PolicySHA256, true)
}

// cloudSigningRecord checks the member cloud_signing_key of a record, which the record of a ceremony that bound such a key has, and no other.
func (c checker) cloudSigningRecord(r *Record) error {
	k := r.CloudSigningKey
	binds := r.Command == CommandApply && r.Outcome == OutcomeCompleted && holdsChange(r.Applied, ChangeBindSubkey) &&
		slices.ContainsFunc(r.Requests, func(q RecordRequest) bool { return q.Type == RequestTypeOpenPGPSubkey && q.Store == StoreAWSKMS })
	const at = memberSigning + "."
	switch {
	case k == nil && !binds:
		return nil
	case k == nil:
		return c.missing(memberSigning)
	case !binds || len(r.Requests) != 1 || len(r.Applied) != 1:
		return formatError(c.what, memberSigning, "%s", whySigningAlone)
	case !cloudSession.MatchString(k.RoleSession):
		return formatError(c.what, at+"role_session", "is not the ARN of the session of a role")
	case !cloudSingleARN.MatchString(k.KeyARN):
		return formatError(c.what, at+"key_arn", "%s", whySingleARN)
	case r.Requests[0].Evidence["key_arn"] != k.KeyARN:
		return formatError(c.what, at+"key_arn", "is not the key of the request")
	}
	if err := c.digest(at+"policy_sha256", k.PolicySHA256, true); err != nil {
		return err
	}
	if r.Requests[0].Evidence["policy_sha256"] != k.PolicySHA256 {
		return formatError(c.what, at+"policy_sha256", "is not the digest in the evidence of the request")
	}
	return nil
}
