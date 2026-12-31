package wanted_test

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/wanted"
)

// The signing keys in AWS KMS of a key for software: the member signing_keys of ritueel.yaml.

var skAccount = strings.Repeat("1122", 3)

func skRole(name string) string { return "arn:aws:iam::" + skAccount + ":role/" + name }

// skEntry is one entry of signing_keys.
func skEntry(name, signer string) string {
	return "  - name: " + name + "\n    store: aws-kms\n    account: \"" + skAccount + "\"\n    region: eu-west-1\n    admin_role: " + skRole("key-admin") +
		"\n    signing_role: " + skRole(signer) + "\n    deletion_role: " + skRole("key-deletion") + "\n"
}

func skSettings(entries ...string) string {
	return strings.Replace(sfSettings, "stores: [piv]", "stores: [piv, aws-kms]", 1) + "signing_keys:\n" + strings.Join(entries, "")
}

// skBundle writes the wanted files of a key for software into a folder.
func skBundle(t *testing.T, settings string, delegations map[string]string) fsx.FS {
	t.Helper()
	files := map[string]string{"ritueel.yaml": settings, "want/roots/openpgp.yaml": sfRoot}
	for name, text := range delegations {
		files["want/delegations/"+name+".yaml"] = text
	}
	_, fsys := bundleDir(t, files)
	return fsys
}

func TestASigningKeyInTheCloudIsADelegationWithItsPlace(t *testing.T) {
	fsys := skBundle(t, skSettings(skEntry("release-2027-01", "release"), skEntry("nightly", "night")), map[string]string{
		"laptop": "version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: sign\ncard: day\n",
	})
	s, err := wanted.LoadSettings(fsys)
	if err != nil {
		t.Fatal(err)
	}
	list, err := wanted.ListDelegations(fsys, s)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 || list[0].Name != "laptop" || list[1].Name != "nightly" || list[2].Name != "release-2027-01" {
		t.Fatalf("the delegations are %v", list)
	}
	if list[0].Cloud != nil {
		t.Error("the key on a card has a place in the cloud")
	}
	d := list[2]
	want := wanted.SigningKey{Name: "release-2027-01", Account: skAccount, Region: "eu-west-1", AdminRole: skRole("key-admin"), SigningRole: skRole("release"), DeletionRole: skRole("key-deletion")}
	if !d.Valid() || d.Cloud == nil || *d.Cloud != want {
		t.Errorf("the signing key is %+v", d.Cloud)
	}
	if d.Type != wanted.TypeOpenPGPSubkey || d.Root != "openpgp" || d.Capability != "sign" || d.Card != "" || d.Touch != "" || d.File.Path != wanted.SettingsPath || d.File.SHA256 != s.File.SHA256 {
		t.Errorf("the delegation is %+v", d)
	}
	one, err := wanted.LoadDelegation(fsys, "nightly", s)
	if err != nil || one.Cloud == nil || one.Cloud.SigningRole != skRole("night") {
		t.Errorf("one signing key: %+v, %v", one, err)
	}
	if err := wanted.CheckDelegations(fsys, s); err != nil {
		t.Errorf("the check refuses: %v", err)
	}
	roots, err := wanted.ListRoots(fsys)
	if err != nil {
		t.Fatal(err)
	}
	if err := wanted.CheckSoftwareSubkeys(roots[0], list[1:], nil); err != nil {
		t.Errorf("the subkeys are refused: %v", err)
	}
}

func TestASigningKeyInTheCloudThatIsRefused(t *testing.T) {
	good := skSettings(skEntry("release", "release"))
	_, policy, _ := strings.Cut(sfSettings, "policy:")
	personal := "version: 1\nkind: personal\nperson:\n  name: Quokka Tester\n  address: releases@example.org\npolicy:" +
		strings.Replace(policy, "stores: [piv]", "stores: [piv, software]", 1) + "signing_keys:\n" + skEntry("release", "release")
	for _, c := range []struct{ name, text, says string }{
		{"the key of a person", personal, "a person's own GPG key gets no signing key in a cloud key service"},
		{"a company root", good + "root_keys:\n  - {label: A, card: root-a}\n  - {label: B, card: root-b}\n", "signing_keys is for the GPG key of a software project"},
		{"no list", strings.Replace(good, "signing_keys:\n"+skEntry("release", "release"), "signing_keys: release\n", 1), "signing_keys is a list of 1 to"},
		{"an empty list", strings.Replace(good, "signing_keys:\n"+skEntry("release", "release"), "signing_keys: []\n", 1), "signing_keys is a list of 1 to"},
		{"the store is not allowed", strings.Replace(good, "[piv, aws-kms]", "[piv]", 1), "policy.stores does not hold aws-kms"},
		{"another store", strings.Replace(good, "store: aws-kms", "store: piv", 1), "signing_keys[1].store"},
		{"no store", strings.Replace(good, "    store: aws-kms\n", "", 1), "store is required"},
		{"a second Region", good + "    replica_region: eu-central-1\n", "\"replica_region\" is not known"},
		{"an account that is a number", strings.Replace(good, "\""+skAccount+"\"", skAccount, 1), "account must be quoted"},
		{"an account that is short", strings.Replace(good, "\""+skAccount+"\"", "\"1122\"", 1), "account is 12 digits"},
		{"a bad Region", strings.Replace(good, "eu-west-1", "\"eu west\"", 1), "region is"},
		{"a role of another account", strings.Replace(good, skRole("release"), strings.Replace(skRole("release"), skAccount, strings.Repeat("3344", 3), 1), 1), "signing_role is a role in the account"},
		{"no role", strings.Replace(good, skRole("release"), "release", 1), "signing_role is a role ARN"},
		{"the admin role signs", strings.Replace(good, skRole("release"), skRole("key-admin"), 1), "one role has one task"},
		{"the admin role with a path signs", strings.Replace(good, skRole("release"), skRole("x/Key-Admin"), 1), "one role has one task"},
		{"the admin role deletes", strings.Replace(good, skRole("key-deletion"), skRole("key-admin"), 1), "one role has one task"},
		{"two keys of one signing role", good + skEntry("nightly", "release"), "each signing key has a signing role of its own"},
		{"a signing role that makes another key", good + strings.Replace(skEntry("nightly", "key-admin"), "admin_role: "+skRole("key-admin"), "admin_role: "+skRole("other"), 1), "one role has one task"},
		{"one name twice", good + skEntry("release", "night"), "is used twice"},
		{"a bad name", strings.Replace(good, "name: release\n", "name: Release\n", 1), "signing_keys[1].name"},
	} {
		s, err := wanted.ParseSettings(wanted.SettingsPath, []byte(c.text))
		if err == nil || s != nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v, want %q", c.name, err, c.says)
		}
	}
	if _, err := wanted.ParseSettings(wanted.SettingsPath, []byte(good)); err != nil {
		t.Errorf("the good file: %v", err)
	}
}

func TestASigningKeyAndADelegationFileOfOneName(t *testing.T) {
	fsys := skBundle(t, skSettings(skEntry("release", "release")), map[string]string{
		"release": "version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: sign\n",
	})
	s, err := wanted.LoadSettings(fsys)
	if err != nil {
		t.Fatal(err)
	}
	const says = "a delegation file and an entry of signing_keys have the name release"
	if _, err := wanted.ListDelegations(fsys, s); err == nil || !strings.Contains(err.Error(), says) {
		t.Errorf("the list: %v", err)
	}
	if _, err := wanted.LoadDelegation(fsys, "release", s); err == nil || !strings.Contains(err.Error(), says) {
		t.Errorf("the load: %v", err)
	}
	if err := wanted.CheckDelegations(fsys, s); err == nil || !strings.Contains(err.Error(), says) {
		t.Errorf("the check: %v", err)
	}
}

// signing_keys without the two main keys on root cards has nothing to be under.
func TestASigningKeyWithoutAMainKeyIsRefused(t *testing.T) {
	_, fsys := bundleDir(t, map[string]string{"ritueel.yaml": skSettings(skEntry("release", "release")), "want/roots/x509.yaml": "version: 1\nkind: x509\n"})
	s, err := wanted.LoadSettings(fsys)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wanted.ListDelegations(fsys, s); err == nil || !strings.Contains(err.Error(), "signing_keys is for the GPG key of a software project") {
		t.Errorf("the list: %v", err)
	}
}
