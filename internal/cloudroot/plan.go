package cloudroot

import (
	"errors"
	"fmt"
	"slices"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cloudkms"
	"ritueel.id/ritueel/internal/wanted"
)

// ErrSettings marks a ritueel.yaml from which no cloud root can be made. The text says what is missing.
var ErrSettings = errors.New("ritueel.yaml does not say enough for a root key in the cloud key service")

// Plan returns what the member cloud_birth of the plan of a root with this label says of the place of its keys: the
// account, the Regions, the roles, the digest of the key policy and the purposes. The caller adds the names, the end and
// the files. It asks the service nothing.
func Plan(s *wanted.Settings, label string, test bool) (*files.CloudBirthPlan, error) {
	missing := func(words string) error { return fmt.Errorf("%w: %s", ErrSettings, words) }
	switch {
	case !s.Valid():
		return nil, errors.New("cloudroot: there are no settings")
	case !slices.Contains(s.Policy.Stores, files.StoreAWSKMS):
		return nil, missing("policy.stores does not allow " + files.StoreAWSKMS)
	case s.KMS == nil:
		return nil, missing("it has no block aws_kms")
	case s.KMS.BreakGlassRole == "" || s.KMS.DeletionRole == "":
		return nil, missing("the key policy names four roles, so aws_kms needs break_glass_role and deletion_role too")
	}
	b := &files.CloudBirthPlan{
		Label: label, Test: test, Account: s.KMS.Account, Region: s.KMS.Region, ReplicaRegion: s.KMS.ReplicaRegion,
		AdminRole: s.KMS.AdminRole, CeremonyRole: s.KMS.CeremonyRole, BreakGlassRole: s.KMS.BreakGlassRole, DeletionRole: s.KMS.DeletionRole,
		CertificateOnly: s.CertificateOnly(), Purposes: files.CloudPurposes(s.CertificateOnly()),
	}
	policy, err := Settings(b).Policy()
	if err != nil {
		return nil, err
	}
	b.PolicySHA256 = files.Digest([]byte(policy))
	return b, nil
}

// Settings are the settings of the sessions that the plan needs.
func Settings(b *files.CloudBirthPlan) cloudkms.Settings {
	return cloudkms.Settings{
		Account: b.Account, Region: b.Region, ReplicaRegion: b.ReplicaRegion,
		AdminRole: b.AdminRole, CeremonyRole: b.CeremonyRole, BreakGlassRole: b.BreakGlassRole, DeletionRole: b.DeletionRole,
	}
}
