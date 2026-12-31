package wanted

import (
	"slices"

	"go.yaml.in/yaml/v3"
)

// The keys of a company root in AWS KMS (record 0004). An entry of root_keys with the member store asks for them: one
// label, whose keys are made in the account of the block aws_kms and never leave it. The replica in the second Region
// takes the place of a second card, so the entry stands alone.

// StoreAWSKMS is the one value of the member store of an entry of root_keys.
const StoreAWSKMS = "aws-kms"

const keyStore = "store"

// cloudKeyMembers is the table of an entry of root_keys that has the member store. card and the members of [overlapMembers]
// are in it so that an entry with one of them is refused in words.
var cloudKeyMembers = []member{
	{name: "label", required: true},
	{name: keyStore, required: true, enum: []string{StoreAWSKMS}},
	{name: keyCard},
	{name: keyReplaces},
	{name: keyOverlapUntil},
	{name: keyRetireOn},
	{name: keyRetireReason},
}

// overlapMembers are the members of a key on a card that replaces another one, or that is to end.
var overlapMembers = []string{keyReplaces, keyOverlapUntil, keyRetireOn, keyRetireReason}

// isCloudKey reports whether the entry of root_keys has the member store.
func isCloudKey(e *yaml.Node) bool {
	for i := 0; e.Kind == yaml.MappingNode && i+1 < len(e.Content); i += 2 {
		if e.Content[i].Value == keyStore {
			return true
		}
	}
	return false
}

// cloudStore reads the member store of an entry of root_keys, which then names no card.
func (m *mapping) cloudStore(at string) (string, error) {
	if m.has(keyCard) {
		return "", m.fail(keyCard, at+": a key of the store "+StoreAWSKMS+" is on no card; remove "+keyCard)
	}
	for _, name := range overlapMembers {
		if m.has(name) {
			return "", m.fail(name, at+": a root in AWS KMS has one key, which replaces no other and does not end while the root is used; remove "+name)
		}
	}
	return m.enumStr(keyStore, []string{StoreAWSKMS})
}

// CloudRoot returns the label of the company root in AWS KMS that root_keys asks for, and false when it asks for none.
func (s *Settings) CloudRoot() (label string, ok bool) {
	if s == nil || len(s.rootKeys) != 1 || s.rootKeys[0].Store != StoreAWSKMS {
		return "", false
	}
	return s.rootKeys[0].Label, true
}

// checkCloudRoot judges the other members of ritueel.yaml for a root in AWS KMS. It runs after the last member was
// read.
func (s *Settings) checkCloudRoot(top *mapping) error {
	if !slices.ContainsFunc(s.rootKeys, func(k CompanyKey) bool { return k.Store == StoreAWSKMS }) {
		return nil
	}
	switch {
	case len(s.rootKeys) != 1:
		return top.fail(settingsRootKeys, "a company root in AWS KMS is one entry of "+settingsRootKeys+": its replica in the second Region takes the place of a second key; write that entry alone")
	case s.backupRecovery:
		return top.fail(settingsBackupRecovery, settingsBackupRecovery+" is for a root on cards: no backup-recovery key is made in AWS KMS; remove this member")
	case s.KMS == nil:
		return top.fail(settingsRootKeys, settingsRootKeys+" asks for a key in AWS KMS, and there is no block aws_kms, which names the account, the two Regions and the roles: add it")
	case s.KMS.BreakGlassRole == "":
		return top.fail("aws_kms", "aws_kms needs break_glass_role and deletion_role: the key policy of a root names both")
	case !slices.Contains(s.Policy.Stores, StoreAWSKMS):
		return top.fail(settingsRootKeys, settingsRootKeys+" asks for a key in AWS KMS, and policy.stores does not hold "+StoreAWSKMS+": add it there or remove the entry")
	}
	return nil
}
