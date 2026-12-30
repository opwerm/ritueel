package files

import "slices"

// CloudRenewal is the member cloud of the renewal of a root in the cloud key service: where its keys are, and the digest
// of each key policy as the service returned it when the plan was made. A key whose policy is another one than the last
// ceremony recorded has both digests, so the person who confirms the plan confirms the change (record 0004, rule 7). It is
// a member of version 2 of the plan, and stands in the place of the card.
type CloudRenewal struct {
	Account        string `json:"account"`
	Region         string `json:"region"`
	ReplicaRegion  string `json:"replica_region"`
	AdminRole      string `json:"admin_role"`
	CeremonyRole   string `json:"ceremony_role"`
	BreakGlassRole string `json:"break_glass_role"`
	DeletionRole   string `json:"deletion_role"`
	// Keys are the keys of the root, in the order in which they were made. The record of the renewal has the same.
	Keys []CloudRootKey `json:"keys"`
}

// cloudRenewal checks the member cloud of a renewal.
func (c checker) cloudRenewal(r *RenewalPlan) error {
	const at = "renewal.cloud."
	x := r.Cloud
	if r.Card != "" || r.CardSerial != "" || r.Row != 0 {
		return formatError(c.what, "renewal.cloud", "stands beside a root card: the key of a root is in the cloud key service or on a card")
	}
	if err := c.accountAndRoles(at, x.Account, x.Region, x.ReplicaRegion, [4]string{x.AdminRole, x.CeremonyRole, x.BreakGlassRole, x.DeletionRole}); err != nil {
		return err
	}
	if err := c.cloudKeys(at, x.Keys, r.CertificateOnly); err != nil {
		return err
	}
	if slices.ContainsFunc(x.Keys, func(k CloudRootKey) bool {
		account, region := ARNPlace(k.KeyARN)
		_, replica := ARNPlace(k.ReplicaARN)
		return account != x.Account || region != x.Region || replica != x.ReplicaRegion
	}) {
		return formatError(c.what, at+"keys", "are not in the account and the Regions of the plan")
	}
	return nil
}
