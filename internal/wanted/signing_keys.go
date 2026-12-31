package wanted

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
	"ritueel.id/ritueel/internal/fsx"
)

// The signing keys in AWS KMS of a key for software (record 0032, rules 3 and 4): the member signing_keys of ritueel.yaml. An entry says all that a
// delegation file says of a signing subkey on a card, and where its key is made. So it has no delegation file, and the readers of the delegations return
// it as one.

const settingsSigningKeys = "signing_keys"

const (
	signingAdminRole    = "admin_role"
	signingSigningRole  = "signing_role"
	signingDeletionRole = "deletion_role"
)

var signingKeyMembers = []member{
	{name: "name", required: true},
	{name: keyStore, required: true, enum: []string{StoreAWSKMS}},
	{name: "account", required: true},
	{name: "region", required: true},
	{name: signingAdminRole, required: true},
	{name: signingSigningRole, required: true},
	{name: signingDeletionRole, required: true},
}

// notASoftwareKey is what is said of signing_keys in a bundle that is not one of a key for software.
const notASoftwareKey = settingsSigningKeys + " is for the GPG key of a software project, whose published key and standby are on two root cards: remove it, or write the root file of such a key"

// SigningKey is one entry of signing_keys: a signing subkey whose key is made in AWS KMS, in one Region, and never leaves it.
type SigningKey struct {
	// Name is the name of the signing key, as that of a delegation file.
	Name string
	// Account is the 12-digit account id, and Region the one Region of the key.
	Account, Region string
	// AdminRole makes the key, SigningRole is the only one that signs with it afterwards, and DeletionRole may schedule its deletion: three roles of
	// the account.
	AdminRole, SigningRole, DeletionRole string
}

// SigningKeys returns a copy of the entries of signing_keys, in the order written.
func (s *Settings) SigningKeys() []SigningKey {
	if s == nil {
		return nil
	}
	return slices.Clone(s.signingKeys)
}

// takeSigningKeys reads signing_keys of a bundle that is not personal, after the policy.
func (s *Settings) takeSigningKeys(top *mapping) error {
	if !top.has(settingsSigningKeys) {
		return nil
	}
	fail := func(msg string) error { return top.fail(settingsSigningKeys, msg) }
	switch {
	case len(s.rootKeys) > 0 || s.certificateOnly:
		return fail(notASoftwareKey)
	case !slices.Contains(s.Policy.Stores, StoreAWSKMS):
		return fail(settingsSigningKeys + " asks for a key in AWS KMS, and policy.stores does not hold " + StoreAWSKMS + ": add it there or remove " + settingsSigningKeys)
	}
	v := top.val[settingsSigningKeys]
	if v.Kind != yaml.SequenceNode || len(v.Content) == 0 || len(v.Content) > MaxPersonalDelegations {
		return fail(fmt.Sprintf("%s is a list of 1 to %d entries, each with a name, its place in AWS KMS and three roles", settingsSigningKeys, MaxPersonalDelegations))
	}
	for i, e := range v.Content {
		k, err := top.d.signingKey(e, fmt.Sprintf("%s[%d]", settingsSigningKeys, i+1))
		if err != nil {
			return err
		}
		if err := k.fits(s.signingKeys); err != nil {
			return top.d.fail(e, fmt.Sprintf("%s[%d]: %s", settingsSigningKeys, i+1, err))
		}
		s.signingKeys = append(s.signingKeys, k)
	}
	return nil
}

// signingKey reads one entry.
func (d *document) signingKey(e *yaml.Node, at string) (k SigningKey, err error) {
	m, err := d.mappingOf(e, at, signingKeyMembers)
	if err != nil {
		return k, err
	}
	if k.Name, err = m.str("name"); err != nil {
		return k, err
	}
	if why := delegationNameProblem(k.Name); why != "" {
		return k, m.fail("name", at+".name: "+why)
	}
	if _, err = m.enumStr(keyStore, []string{StoreAWSKMS}); err != nil {
		return k, err
	}
	if k.Account, err = m.account(); err != nil {
		return k, err
	}
	if k.Region, err = m.region("region"); err != nil {
		return k, err
	}
	for _, f := range []struct {
		name string
		to   *string
	}{{signingAdminRole, &k.AdminRole}, {signingSigningRole, &k.SigningRole}, {signingDeletionRole, &k.DeletionRole}} {
		if *f.to, err = m.role(f.name, k.Account); err != nil {
			return k, err
		}
	}
	return k, nil
}

// roleKey is a role as AWS tells roles apart: a role name is unique in its account whatever its path and its letter case.
func roleKey(arn string) string {
	account, _ := roleAccount(arn)
	return account + "/" + strings.ToLower(arn[strings.LastIndexByte(arn, '/')+1:])
}

// fits holds an entry to itself and to the entries before it. The role that signs is one that a program takes with no person there, so it is no other role
// of any entry, and no second key has it: who stops one key then stops no other, and the audit trail says which key signed.
func (k SigningKey) fits(before []SigningKey) error {
	signs := roleKey(k.SigningRole)
	if signs == roleKey(k.AdminRole) || signs == roleKey(k.DeletionRole) || roleKey(k.AdminRole) == roleKey(k.DeletionRole) {
		return errors.New("admin_role, signing_role and deletion_role are three different roles: one role has one task")
	}
	for _, o := range before {
		other := roleKey(o.SigningRole)
		switch {
		case o.Name == k.Name:
			return errors.New("the name " + k.Name + " is used twice")
		case signs == other:
			return errors.New("the signing_role is that of " + o.Name + " too: each signing key has a signing role of its own")
		case signs == roleKey(o.AdminRole), signs == roleKey(o.DeletionRole), other == roleKey(k.AdminRole), other == roleKey(k.DeletionRole):
			return errors.New("a role signs with one key and has another task for the other (" + o.Name + "): one role has one task")
		}
	}
	return nil
}

// signingDelegations returns the entries of signing_keys as delegations under the one root of the bundle that fsys reads.
func signingDelegations(fsys fsx.FS, s *Settings) ([]*Delegation, error) {
	if len(s.signingKeys) == 0 {
		return nil, nil
	}
	roots, err := ListRoots(fsys)
	if err != nil {
		return nil, err
	}
	root := SoftwareRoot(s, roots)
	if root == nil {
		return nil, errorf(s.File.Path, 0, notASoftwareKey)
	}
	out := make([]*Delegation, 0, len(s.signingKeys))
	for _, k := range s.signingKeys {
		out = append(out, &Delegation{File: s.File, Name: k.Name, Type: TypeOpenPGPSubkey, Root: root.Name, Capability: "sign", Cloud: &k, made: true})
	}
	return out, nil
}

// twoOfOneName refuses a delegation file with the name of an entry of signing_keys.
func twoOfOneName(name string) error {
	return errorf(delegationPath(name), 0, "a delegation file and an entry of "+settingsSigningKeys+" have the name "+name+": give one of them another name, or remove it")
}
