package cloudroot_test

import (
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cloudkms"
	"ritueel.id/ritueel/internal/cloudroot"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/wanted"
)

func publicDigest(t *testing.T, key *ecdsa.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return files.Digest(der)
}

func TestThePlanComesFromTheSettings(t *testing.T) {
	parse := func(text string) *wanted.Settings {
		s, err := wanted.ParseSettings(wanted.SettingsPath, []byte(text))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	b, err := cloudroot.Plan(parse(settingsYAML()), "A", true)
	if err != nil {
		t.Fatal(err)
	}
	if b.CertificateOnly || !slices.Equal(b.Purposes, []string{port.PurposeX509Root, port.PurposeOpenPGPPrimary}) {
		t.Errorf("the keys are %v", b.Purposes)
	}
	certificate := strings.Replace(settingsYAML(), "release_address: release@example.org\n", "certificate_only: true\nroot_keys: [{label: A, store: aws-kms}]\n", 1)
	if c, err := cloudroot.Plan(parse(certificate), "A", true); err != nil || !c.CertificateOnly || !slices.Equal(c.Purposes, []string{port.PurposeX509Root}) {
		t.Errorf("a certificate root: %+v, %v", c, err)
	}
	if b.Account != account || b.Region != region || b.ReplicaRegion != replica || b.AdminRole != role("admin") || b.CeremonyRole != role("ceremony") ||
		b.BreakGlassRole != role("glass") || b.DeletionRole != role("deletion") || !b.Test || b.Label != "A" || !files.IsDigest(b.PolicySHA256) {
		t.Errorf("the plan is %+v", b)
	}
	cut := func(member string) string {
		var out []string
		for _, l := range strings.SplitAfter(settingsYAML(), "\n") {
			if !strings.HasPrefix(l, "  "+member) {
				out = append(out, l)
			}
		}
		return strings.Join(out, "")
	}
	block, _, _ := strings.Cut(settingsYAML(), "aws_kms:")
	twoRoles := strings.Join(strings.SplitAfter(settingsYAML(), "\n")[:15], "")
	for what, c := range map[string]struct {
		text, word string
	}{
		"no store":  {strings.Replace(settingsYAML(), ", aws-kms", "", 1), "policy.stores"},
		"no block":  {block, "no block aws_kms"},
		"two roles": {twoRoles, "break_glass_role and deletion_role"},
	} {
		if _, err := cloudroot.Plan(parse(c.text), "A", false); !errors.Is(err, cloudroot.ErrSettings) || !strings.Contains(err.Error(), c.word) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if _, err := wanted.ParseSettings(wanted.SettingsPath, []byte(cut("deletion_role"))); err == nil {
		t.Error("three roles are read")
	}
	same := strings.Replace(settingsYAML(), role("glass"), role("ceremony"), 1)
	if _, err := cloudroot.Plan(parse(same), "A", false); !errors.Is(err, cloudkms.ErrSettings) {
		t.Errorf("one role for two: %v", err)
	}
	if _, err := cloudroot.Plan(nil, "A", false); err == nil {
		t.Error("no settings give a plan")
	}
}
