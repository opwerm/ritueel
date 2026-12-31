package cloudkms

import (
	"errors"
	"fmt"
	"strings"

	"ritueel.id/ritueel/internal/handoff/evidence/kms"
)

// ErrSettings marks settings that cannot be used. The text says which member and why.
var ErrSettings = errors.New("cloudkms: the settings of the key in the cloud key service cannot be used")

// Settings say where the keys of a cloud root live and who may do what with them. The page's four principals
// are all roles here.
//
// They are the block aws_kms of ritueel.yaml. The break-glass role and the deletion role are optional there, and the
// key policy cannot be written without them.
type Settings struct {
	// Account is the 12-digit id of the root account.
	Account string
	// Region is the Region of the primary keys, ReplicaRegion the one Region of the replicas.
	Region, ReplicaRegion string
	// AdminRole makes and reads the keys.
	AdminRole string
	// CeremonyRole is the only principal that may sign.
	CeremonyRole string
	// BreakGlassRole is the only principal that may replicate a key after its birth, or change its primary Region.
	BreakGlassRole string
	// DeletionRole is the only principal that may schedule a deletion.
	DeletionRole string
}

// Check says whether the settings can be used: two different Regions, and four different roles of the one
// account. The error is an [ErrSettings].
func (s Settings) Check() error {
	partition, err := checkRoles(s.Account, []namedRole{
		{"admin role", s.AdminRole},
		{"ceremony role", s.CeremonyRole},
		{"break-glass role", s.BreakGlassRole},
		{"deletion role", s.DeletionRole},
	})
	if err != nil {
		return err
	}
	for _, r := range []struct{ what, region string }{{"Region", s.Region}, {"replica Region", s.ReplicaRegion}} {
		if err := checkRegion(partition, r.what, r.region, s.Account); err != nil {
			return err
		}
	}
	if s.Region == s.ReplicaRegion {
		return badSettings("the replica Region is the Region of the key")
	}
	return nil
}

func badSettings(words string) error { return fmt.Errorf("%w: %s", ErrSettings, words) }

// namedRole is the ARN of a role and what the role is for.
type namedRole struct{ what, arn string }

// checkRoles says whether the ARNs are those of different roles of the one account, and returns their partition.
func checkRoles(account string, roles []namedRole) (partition string, err error) {
	names := map[string]string{}
	for _, r := range roles {
		of, err := kms.ParseRoleARN(r.arn)
		if err != nil {
			return "", badSettings("the " + r.what + " is not the ARN of a role")
		}
		if of != account {
			return "", badSettings("the " + r.what + " is not a role of the account")
		}
		p := partitionOf(r.arn)
		if partition == "" {
			partition = p
		}
		if p != partition {
			return "", badSettings("the roles are not of one partition")
		}
		// A role name is unique in its account whatever its path and its letter case, and a session names its
		// role without the path. So two roles that differ only there are one mistake and not two roles.
		name := strings.ToLower(roleName(r.arn))
		if other, taken := names[name]; taken {
			return "", badSettings("the " + r.what + " and the " + other + " are one role")
		}
		names[name] = r.what
	}
	return partition, nil
}

// checkRegion says whether region is the name of a Region in the partition.
func checkRegion(partition, what, region, account string) error {
	probe := kms.KeyARN{Partition: partition, Region: region, Account: account, ID: multiRegionID + strings.Repeat("0", 32)}
	if _, err := kms.ParseKeyARN(probe.String()); err != nil {
		return badSettings("the " + what + " is not the name of a Region")
	}
	return nil
}

// partitionOf returns the partition of an ARN that was parsed before.
func partitionOf(arn string) string {
	_, rest, _ := strings.Cut(arn, ":")
	p, _, _ := strings.Cut(rest, ":")
	return p
}

// roleName returns the name of a role from its ARN, without its path.
func roleName(arn string) string {
	return arn[strings.LastIndexByte(arn, '/')+1:]
}

// keyARN reads the ARN of a multi-Region key of these settings in the Region, and says what is wrong with it.
func (s Settings) keyARN(text, region string) (kms.KeyARN, string) {
	a, err := kms.ParseKeyARN(text)
	switch {
	case err != nil:
		return kms.KeyARN{}, "the name of the key is not the ARN of a KMS key"
	case a.Account != s.Account || a.Partition != partitionOf(s.AdminRole):
		return kms.KeyARN{}, "the key is in another account"
	case a.Region != region:
		return kms.KeyARN{}, "the key is in another Region"
	}
	return a, ""
}
