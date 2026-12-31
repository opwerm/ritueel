package wanted_test

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/wanted"
)

// The entry of root_keys that asks for a company root in AWS KMS.

const cloudKeyLine = "  - {label: A, store: aws-kms}\n"

// cloudBlock is the block aws_kms with all four roles.
func cloudBlock() string {
	account := strings.Repeat("1122", 3)
	role := func(member, name string) string {
		return "  " + member + ": arn:aws:iam::" + account + ":role/" + name + "\n"
	}
	return "aws_kms:\n  account: \"" + account + "\"\n  region: eu-west-1\n  replica_region: eu-central-1\n" +
		role("admin_role", "a") + role("ceremony_role", "b") + role("break_glass_role", "c") + role("deletion_role", "d")
}

func cloudCompany(t *testing.T) companyBundle {
	t.Helper()
	return companyBundle{
		settings: goodSettings + "root_keys:\n" + cloudKeyLine + cloudBlock(), // the policy of the good settings allows the store
		roots:    map[string]string{"x509": companyX509, "openpgp": companyOpenPGP},
		cards:    map[string]string{},
	}
}

func TestACompanyRootInTheCloudIsOneEntry(t *testing.T) {
	b := cloudCompany(t)
	if err := b.check(t); err != nil {
		t.Fatal(err)
	}
	s, err := wanted.ParseSettings(wanted.SettingsPath, []byte(b.settings))
	if err != nil {
		t.Fatal(err)
	}
	if label, ok := s.CloudRoot(); !ok || label != "A" {
		t.Errorf("the root in the cloud is %q %v", label, ok)
	}
	for _, text := range []string{goodCompany().settings, goodSettings, goodPersonal} {
		s, err := wanted.ParseSettings(wanted.SettingsPath, []byte(text))
		if err != nil {
			t.Fatal(err)
		}
		if label, ok := s.CloudRoot(); ok || label != "" {
			t.Errorf("a bundle without a root in the cloud says %q %v", label, ok)
		}
	}
	var none *wanted.Settings
	if _, ok := none.CloudRoot(); ok {
		t.Error("no settings ask for a root in the cloud")
	}
	// a certificate root has no GPG release key
	b.settings = swap(t, b.settings, "release_address: release@example.org\n", "") + "certificate_only: true\n"
	delete(b.roots, "openpgp")
	if err := b.check(t); err != nil {
		t.Errorf("a certificate root in the cloud: %v", err)
	}
}

func TestACompanyRootInTheCloudRefusesWhatDoesNotFit(t *testing.T) {
	for _, c := range []struct {
		name     string
		old, new string
		says     string
	}{
		{"a card too", "store: aws-kms}", "store: aws-kms, card: root-a}", "root_keys[1]: a key of the store aws-kms is on no card; remove card"},
		{"a key that ends", "store: aws-kms}", `store: aws-kms, retire_on: "2027-05-26", retire_reason: old}`,
			"root_keys[1]: a root in AWS KMS has one key, which replaces no other and does not end while the root is used; remove retire_on"},
		{"a key that replaces", "store: aws-kms}", `store: aws-kms, replaces: B, overlap_until: "2027-05-26"}`, "does not end while the root is used; remove replaces"},
		{"another store", "store: aws-kms}", "store: piv}", "root_keys[1].store"},
		{"a second label", cloudKeyLine, cloudKeyLine + "  - {label: B, store: aws-kms}\n", "a company root in AWS KMS is one entry of root_keys"},
		{"a card beside it", cloudKeyLine, cloudKeyLine + "  - {label: B, card: root-b}\n", "a company root in AWS KMS is one entry of root_keys"},
		{"a card before it", cloudKeyLine, "  - {label: B, card: root-b}\n" + cloudKeyLine, "a company root in AWS KMS is one entry of root_keys"},
		{"a backup recovery", cloudKeyLine, cloudKeyLine + "backup_recovery: true\n", "backup_recovery is for a root on cards"},
		{"no block", cloudBlock(), "", "root_keys asks for a key in AWS KMS, and there is no block aws_kms"},
		{"no roles of the policy", "  break_glass_role: arn:aws:iam::" + strings.Repeat("1122", 3) + ":role/c\n  deletion_role: arn:aws:iam::" + strings.Repeat("1122", 3) + ":role/d\n", "",
			"aws_kms needs break_glass_role and deletion_role"},
		{"a policy without the store", ", aws-kms", "", "policy.stores does not hold aws-kms"},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := cloudCompany(t)
			b.settings = swap(t, b.settings, c.old, c.new)
			if err := b.check(t); err == nil || !strings.Contains(err.Error(), c.says) {
				t.Errorf("%v, want %q", err, c.says)
			}
		})
	}
	b := cloudCompany(t)
	delete(b.roots, "openpgp")
	if err := b.check(t); err == nil || !strings.Contains(err.Error(), "a company root in AWS KMS is made as X.509 and OpenPGP together") {
		t.Errorf("one root file: %v", err)
	}
	b = cloudCompany(t)
	b.roots["ssh"] = "version: 1\nkind: ssh\n"
	if err := b.check(t); err == nil || !strings.Contains(err.Error(), "is not made in AWS KMS") {
		t.Errorf("an SSH root: %v", err)
	}
}
