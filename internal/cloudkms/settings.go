package cloudkms

import (
	"errors"
	"fmt"
	"strings"

	"ritueel.id/ritueel/internal/handoff/evidence/kms"
)

// ErrSettings marks settings that cannot be used. The text says which member and why.
var ErrSettings = errors.New("cloudkms: the settings of the cloud root cannot be used")

// Settings say where the keys of a cloud root live and who may do what with them. The page's four principals
// are all roles here.
//
// The block aws_kms of ritueel.yaml has the first five members today. The break-glass role and the deletion
// role have no member there yet, and the key policy cannot be written without them.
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
	bad := func(words string) error { return fmt.Errorf("%w: %s", ErrSettings, words) }
	partition := ""
	names := map[string]string{}
	for _, r := range []struct{ what, arn string }{
		{"admin role", s.AdminRole},
		{"ceremony role", s.CeremonyRole},
		{"break-glass role", s.BreakGlassRole},
		{"deletion role", s.DeletionRole},
	} {
		account, err := kms.ParseRoleARN(r.arn)
		if err != nil {
			return bad("the " + r.what + " is not the ARN of a role")
		}
		if account != s.Account {
			return bad("the " + r.what + " is not a role of the account")
		}
		p := partitionOf(r.arn)
		if partition == "" {
			partition = p
		}
		if p != partition {
			return bad("the roles are not of one partition")
		}
		// A role name is unique in its account whatever its path and its letter case, and a session names its
		// role without the path. So two roles that differ only there are one mistake and not two roles.
		name := strings.ToLower(roleName(r.arn))
		if other, taken := names[name]; taken {
			return bad("the " + r.what + " and the " + other + " are one role")
		}
		names[name] = r.what
	}
	for _, r := range []struct{ what, region string }{{"Region", s.Region}, {"replica Region", s.ReplicaRegion}} {
		probe := kms.KeyARN{Partition: partition, Region: r.region, Account: s.Account, ID: "mrk-" + strings.Repeat("0", 32)}
		if _, err := kms.ParseKeyARN(probe.String()); err != nil {
			return bad("the " + r.what + " is not the name of a Region")
		}
	}
	if s.Region == s.ReplicaRegion {
		return bad("the replica Region is the Region of the key")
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
