package files

import (
	"regexp"
	"slices"

	"ritueel.id/ritueel/internal/keystore/port"
)

// The birth of a root key in the cloud key service (record 0004). No command writes a plan of it yet. [ReadPlan] reads
// one, so that close can say what a stopped birth left.

const (
	// ChangeMakeCloudKey is the change of the birth of the root key of one label in the cloud key service. Its object is
	// the label.
	ChangeMakeCloudKey = "make-cloud-key"
)

// The steps of a line of the journal of births that is written before the key was read back. A cloud key costs money and
// has a name before anybody knows its public key, so its journal cannot wait for the line of the key.
const (
	// StepAsked is written right before the service is asked to make the key. From this line on a key may exist whose
	// name is not known.
	StepAsked = "asked"
	// StepMade is written as soon as the service gave the ARN of the key, before anything else is asked. The place is
	// the ARN.
	StepMade = "made"
	// StepReplicated is the same for the replica. It is written too when the answer of the service was lost, because the
	// ARN of a replica is known before.
	StepReplicated = "replicated"
)

// cloudSteps are the steps in their order.
var cloudSteps = []string{StepAsked, StepMade, StepReplicated}

// CloudBirthPlan is the member cloud_birth of a plan: where the keys of one label are made and who may do what with
// them. It holds no secret and no credential.
type CloudBirthPlan struct {
	// Label is the label of the root. A cloud root has one label, with one key for each purpose; a replica is no second
	// key.
	Label string `json:"label"`
	// Test is true for a test root. The keys have the tag of a test key then, and nobody can add it later.
	Test bool `json:"test"`
	// Account and the two Regions are where the keys live, and the four roles are the principals of the key policy.
	Account        string `json:"account"`
	Region         string `json:"region"`
	ReplicaRegion  string `json:"replica_region"`
	AdminRole      string `json:"admin_role"`
	CeremonyRole   string `json:"ceremony_role"`
	BreakGlassRole string `json:"break_glass_role"`
	DeletionRole   string `json:"deletion_role"`
	// PolicySHA256 is the digest of the key policy that each key and each replica gets.
	PolicySHA256 string `json:"policy_sha256"`
	// Purposes are the keys, in the order in which they are made: x509-root, openpgp-primary or both.
	Purposes []string `json:"purposes"`
}

// KeyPlace is what the journal says of the place of a key that has no name yet.
func (b *CloudBirthPlan) KeyPlace() string { return "account " + b.Account + ", Region " + b.Region }

var (
	cloudAccount = regexp.MustCompile(`^[0-9]{12}$`)
	cloudRegion  = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)+$`)
	cloudRole    = regexp.MustCompile(`^arn:aws[a-z-]*:iam::([0-9]{12}):role/[!-~]+$`)
	cloudKeyARN  = regexp.MustCompile(`^(arn:aws[a-z-]*:kms:)([a-z0-9-]+)(:[0-9]{12}:key/mrk-[0-9a-f]{32})$`)
)

// CloudReplicaARN is the ARN that the replica of the key has in the Region: only the Region differs. It is empty when
// the text is not the ARN of a multi-Region key.
func CloudReplicaARN(key, region string) string {
	m := cloudKeyARN.FindStringSubmatch(key)
	if m == nil {
		return ""
	}
	return m[1] + region + m[3]
}

// cloudStep checks a line that has a step.
func (c checker) cloudStep(l *BirthLine) error {
	switch {
	case !slices.Contains(cloudSteps, l.Step):
		return c.oneOf("step", l.Step, cloudSteps...)
	case l.Store != StoreAWSKMS:
		return formatError(c.what, "step", "is only in the line of a key of the store %s", StoreAWSKMS)
	case l.PublicKeySHA256 != "":
		return formatError(c.what, "public_key_sha256", "is absent in a line with a step: the key was not read yet")
	case l.Step != StepAsked && !cloudKeyARN.MatchString(l.Place):
		return formatError(c.what, "place", "is not the ARN of a multi-Region key")
	}
	return nil
}

// CloudStepBefore is the step whose line stands before the line with the step, for one key: "" for the first. The line
// of the key itself, which has no step, comes after them all.
func CloudStepBefore(step string) string {
	if step == "" {
		return cloudSteps[len(cloudSteps)-1]
	}
	if i := slices.Index(cloudSteps, step); i > 0 {
		return cloudSteps[i-1]
	}
	return ""
}

// cloudPlan checks the plan of the birth of a cloud root.
func (c checker) cloudPlan(data []byte, p *Plan) error {
	b := p.CloudBirth
	if b == nil {
		return c.missing("cloud_birth")
	}
	if label, ok := oneChange(p.Applies, ChangeMakeCloudKey); !ok || label != b.Label {
		return formatError(c.what, "applies", "a plan with cloud_birth applies the change %s of its label and no other", ChangeMakeCloudKey)
	}
	if p.TrustSequence == nil || *p.TrustSequence < 1 {
		return c.missing("trust_sequence")
	}
	if *p.TrustSequence > 1 && p.LastRecordSHA256 == "" {
		return c.missing("last_record_sha256")
	}
	if err := c.refuseMembers(data, "is absent in the plan of the birth of a cloud root", "root", "root_reason", "requests", "adoption",
		"bindings", "card_setup", "encryption_key", "card_load", "card_adoption", "card_secrets_answer", "main_key_birth", "company_birth",
		"company_add", "card_revocation", "renewal", "intermediate"); err != nil {
		return err
	}
	if err := c.label("cloud_birth.label", b.Label); err != nil {
		return err
	}
	return c.cloudPlace(b)
}

// cloudPlace checks where the keys are made and for what. The four roles differ in name: package cloudkms holds them to
// that when it writes the policy whose digest is here.
func (c checker) cloudPlace(b *CloudBirthPlan) error {
	const at = "cloud_birth."
	switch {
	case !cloudAccount.MatchString(b.Account):
		return formatError(c.what, at+"account", "is not an account of 12 digits")
	case !cloudRegion.MatchString(b.Region):
		return formatError(c.what, at+"region", "is not the name of a Region")
	case !cloudRegion.MatchString(b.ReplicaRegion) || b.ReplicaRegion == b.Region:
		return formatError(c.what, at+"replica_region", "is not the name of another Region")
	}
	seen := map[string]bool{}
	for _, r := range []struct{ member, arn string }{{"admin_role", b.AdminRole}, {"ceremony_role", b.CeremonyRole},
		{"break_glass_role", b.BreakGlassRole}, {"deletion_role", b.DeletionRole}} {
		m := cloudRole.FindStringSubmatch(r.arn)
		if m == nil || m[1] != b.Account || seen[r.arn] {
			return formatError(c.what, at+r.member, "is not the ARN of a role of its own in the account")
		}
		seen[r.arn] = true
	}
	if err := c.digest(at+"policy_sha256", b.PolicySHA256, true); err != nil {
		return err
	}
	x, gpg := port.PurposeX509Root, port.PurposeOpenPGPPrimary
	if !slices.ContainsFunc([][]string{{x}, {gpg}, {x, gpg}}, func(l []string) bool { return slices.Equal(l, b.Purposes) }) {
		return formatError(c.what, at+"purposes", "are not %s, %s or both in this order", x, gpg)
	}
	return nil
}
