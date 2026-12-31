package files

import (
	"errors"
	"fmt"
	"regexp"
	"slices"

	"ritueel.id/ritueel/internal/keystore/port"
)

// The birth of a company's root in the cloud key service (record 0004): its plan and the lines of its journal. Its
// record and its root.json are in cloudrecord.go.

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

// stepsOf are the steps of a key of the purpose: a signing key is a single key, so it has no replica.
func stepsOf(purpose string) []string {
	if purpose == PurposeCloudSigning {
		return cloudSteps[:2]
	}
	return cloudSteps
}

// CloudBirthPlan is the member cloud_birth of a plan: where the keys of one label are made and who may do what with
// them. It holds no secret and no credential.
type CloudBirthPlan struct {
	// CertificateOnly is true for a certificate root, which has no GPG release key.
	CertificateOnly bool `json:"certificate_only,omitempty"`
	// Label is the label of the root. A cloud root has one label, with one key for each purpose; a replica is no second
	// key.
	Label string `json:"label"`
	// Test is true for a test root. The keys have the tag of a test key then, and nobody can add it later.
	Test bool `json:"test"`
	// Name and ReleaseAddress are the company's name and release address. A certificate root has no release address.
	Name           string `json:"name"`
	ReleaseAddress string `json:"release_address,omitempty"`
	// Ends is the end of the root certificate and of the OpenPGP primary.
	Ends string `json:"ends"`
	// CertificateSerial is the serial of the root certificate, in hexadecimal, and CertificateName its common name.
	// UserID is the user ID of the OpenPGP primary, which a certificate root has not.
	CertificateSerial string `json:"certificate_serial"`
	CertificateName   string `json:"certificate_name"`
	UserID            string `json:"user_id,omitempty"`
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
	// Purposes are the keys, in the order in which they are made: x509-root and openpgp-primary, or x509-root alone for a
	// certificate root.
	Purposes []string `json:"purposes"`
	// Reasons are the reasons of the revocations that are made. A certificate root has none.
	Reasons []string `json:"reasons,omitempty"`
	// Writes are the files that the run writes into the bundle; a "*" stands for what the birth gives.
	Writes []string `json:"writes"`
	// OutsideFiles are the names of the files that go to a folder apart. A plan names no folder.
	OutsideFiles []string `json:"outside_files"`
}

// CloudPurposes are the purposes of the keys of a cloud root, in the order in which they are made.
func CloudPurposes(certificateOnly bool) []string {
	if certificateOnly {
		return []string{port.PurposeX509Root}
	}
	return []string{port.PurposeX509Root, port.PurposeOpenPGPPrimary}
}

// RevocationReasons are the reasons of the revocations of the OpenPGP primary: none for a certificate root.
func (b *CloudBirthPlan) RevocationReasons() []string {
	return (&CompanyBirthPlan{CertificateOnly: b.CertificateOnly}).RevocationReasons()
}

// RootFile reports whether the run of the birth writes a file at the path under roots/.
func (b *CloudBirthPlan) RootFile(path string) bool {
	return path == "roots/"+b.Label+"/"+RootJSONFile || slices.Contains(CloudAttestationPaths(b.Label, b.CertificateOnly), path)
}

// SetFile reports whether the run of the birth writes a file of the name in its trust set.
func (b *CloudBirthPlan) SetFile(name string) bool {
	return slices.Contains(CompanySetFiles(b.CertificateOnly), name)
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
	steps := stepsOf(l.Purpose)
	switch {
	case !slices.Contains(steps, l.Step):
		return c.oneOf("step", l.Step, steps...)
	case l.Store != StoreAWSKMS:
		return formatError(c.what, "step", "is only in the line of a key of the store %s", StoreAWSKMS)
	case l.PublicKeySHA256 != "":
		return formatError(c.what, "public_key_sha256", "is absent in a line with a step: the key was not read yet")
	case l.Purpose == PurposeCloudSigning:
		if l.Step != StepAsked && !cloudSingleARN.MatchString(l.Place) {
			return formatError(c.what, "place", "%s", whySingleARN)
		}
	case l.Step != StepAsked && !cloudKeyARN.MatchString(l.Place):
		return formatError(c.what, "place", "is not the ARN of a multi-Region key")
	}
	return nil
}

// CloudStepBefore is the step whose line stands before the line with the step, for one key of the purpose: "" for the
// first. The line of the key itself, which has no step, comes after them all.
func CloudStepBefore(purpose, step string) string {
	steps := stepsOf(purpose)
	if step == "" {
		return steps[len(steps)-1]
	}
	if i := slices.Index(steps, step); i > 0 {
		return steps[i-1]
	}
	return ""
}

// CloudBorn is one key of a cloud root as the journal of births of a whole birth names it.
type CloudBorn struct{ Purpose, KeyARN, ReplicaARN, PublicKeySHA256 string }

// ReadCloudBirths reads the lines of the journal of births of a birth that was not stopped: for each key of the plan, in
// its order, the four lines of its steps and no other. The place of the first line is that of the plan, and the names of
// the key and of its replica are of the account and of the Regions of the plan.
func ReadCloudBirths(b *CloudBirthPlan, lines [][]byte) ([]CloudBorn, error) {
	steps := append(slices.Clone(cloudSteps), "")
	if len(lines) != len(b.Purposes)*len(steps) {
		return nil, fmt.Errorf("births.jsonl holds %d lines, and the birth of the root has %d", len(lines), len(b.Purposes)*len(steps))
	}
	var out []CloudBorn
	for i, purpose := range b.Purposes {
		k := CloudBorn{Purpose: purpose}
		for j, step := range steps {
			n := i*len(steps) + j
			l, err := ReadBirthLine(lines[n])
			if err != nil {
				return nil, fmt.Errorf("line %d of births.jsonl is refused by its reader: %w", n+1, err)
			}
			place := b.KeyPlace()
			switch step {
			case StepMade:
				k.KeyARN = l.Place
				place = CloudReplicaARN(l.Place, b.Region)
				if account, _ := ARNPlace(l.Place); account != b.Account {
					place = ""
				}
			case StepReplicated:
				k.ReplicaARN, place = l.Place, CloudReplicaARN(k.KeyARN, b.ReplicaRegion)
			case "":
				k.PublicKeySHA256, place = l.PublicKeySHA256, k.KeyARN
			}
			if l.Label != b.Label || l.Purpose != purpose || l.Store != StoreAWSKMS || l.Step != step || l.Place != place {
				return nil, fmt.Errorf("line %d of births.jsonl is not the line of the plan for the key %s", n+1, purpose)
			}
		}
		if slices.ContainsFunc(out, func(o CloudBorn) bool { return o.KeyARN == k.KeyARN || o.PublicKeySHA256 == k.PublicKeySHA256 }) {
			return nil, errors.New("births.jsonl gives two purposes one key")
		}
		out = append(out, k)
	}
	return out, nil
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
	if err := c.cloudPlace(b); err != nil {
		return err
	}
	return c.cloudTexts(b)
}

// cloudTexts checks what is signed into the certificate and the primary. That each text is the one of the name, the
// address and the label is the check of the package that makes the plan.
func (c checker) cloudTexts(b *CloudBirthPlan) error {
	const at, gpg = "cloud_birth.", "is absent in the plan of a certificate root: it is of a GPG release key"
	if b.CertificateOnly {
		switch {
		case b.ReleaseAddress != "":
			return formatError(c.what, at+"release_address", gpg)
		case b.UserID != "":
			return formatError(c.what, at+"user_id", gpg)
		case b.Reasons != nil:
			return formatError(c.what, at+"reasons", gpg)
		}
	}
	switch {
	case b.Name == "":
		return c.missing(at + "name")
	case b.ReleaseAddress == "" && !b.CertificateOnly:
		return c.missing(at + "release_address")
	case !certificateSerial(b.CertificateSerial):
		return formatError(c.what, at+"certificate_serial", whyCertificateSerial)
	case b.CertificateName == "":
		return c.missing(at + "certificate_name")
	case b.UserID == "" && !b.CertificateOnly:
		return c.missing(at + "user_id")
	case !slices.Equal(b.Reasons, b.RevocationReasons()):
		return formatError(c.what, at+"reasons", "is not compromised and superseded")
	case len(b.Writes) == 0:
		return c.missing(at + "writes")
	case len(b.OutsideFiles) == 0:
		return c.missing(at + "outside_files")
	}
	return c.time(at+"ends", b.Ends, true)
}

// accountAndRoles checks the account, the two Regions and the four roles: of the administrator, the ceremony, the break
// glass and the deletion. They differ in name: package cloudkms holds them to that when it writes the policy.
func (c checker) accountAndRoles(at, account, region, replica string, roles [4]string) error {
	switch {
	case !cloudAccount.MatchString(account):
		return formatError(c.what, at+"account", "is not an account of 12 digits")
	case !cloudRegion.MatchString(region):
		return formatError(c.what, at+"region", "is not the name of a Region")
	case !cloudRegion.MatchString(replica) || replica == region:
		return formatError(c.what, at+"replica_region", "is not the name of another Region")
	}
	return c.cloudRoles(at, account, []string{"admin_role", "ceremony_role", "break_glass_role", "deletion_role"}, roles[:])
}

// cloudRoles checks the roles of a key policy, each under its member: roles of the account, and no role twice.
func (c checker) cloudRoles(at, account string, members, roles []string) error {
	seen := map[string]bool{}
	for i, member := range members {
		m := cloudRole.FindStringSubmatch(roles[i])
		if m == nil || m[1] != account || seen[roles[i]] {
			return formatError(c.what, at+member, "is not the ARN of a role of its own in the account")
		}
		seen[roles[i]] = true
	}
	return nil
}

// cloudPlace checks where the keys are made and for what.
func (c checker) cloudPlace(b *CloudBirthPlan) error {
	const at = "cloud_birth."
	if err := c.accountAndRoles(at, b.Account, b.Region, b.ReplicaRegion, [4]string{b.AdminRole, b.CeremonyRole, b.BreakGlassRole, b.DeletionRole}); err != nil {
		return err
	}
	if err := c.digest(at+"policy_sha256", b.PolicySHA256, true); err != nil {
		return err
	}
	if !slices.Equal(b.Purposes, CloudPurposes(b.CertificateOnly)) {
		return formatError(c.what, at+"purposes", "are not %s and %s in this order, or %s alone for a certificate root",
			port.PurposeX509Root, port.PurposeOpenPGPPrimary, port.PurposeX509Root)
	}
	return nil
}
