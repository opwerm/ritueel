package wanted_test

import (
	"testing"

	"ritueel.id/ritueel/internal/wanted"
)

// certificate_only of ritueel.yaml: a certificate root without a GPG release key (record 0019, rules 1 to 3).

const certificateLine = "certificate_only: true\n"

// certificateCompany is the good bundle of a certificate root: one root file, and no release_address.
func certificateCompany(t *testing.T) companyBundle {
	b := goodCompany()
	b.settings = swap(t, b.settings, "release_address: release@example.org\n", "") + certificateLine
	delete(b.roots, "openpgp")
	return b
}

func TestACertificateRootIsAskedForInRitueelYAML(t *testing.T) {
	b := certificateCompany(t)
	if err := b.check(t); err != nil {
		t.Fatal(err)
	}
	if s := mustSettings(t, b.settings); !s.CertificateOnly() || s.ReleaseAddress != "" || len(s.RootKeys()) != 2 || !s.BackupRecovery() {
		t.Fatalf("settings %+v", s)
	}
	both := goodCompany()
	both.settings += "certificate_only: false\n"
	if err := both.check(t); err != nil || mustSettings(t, both.settings).CertificateOnly() {
		t.Fatalf("certificate_only: false: %v", err)
	}
	var none *wanted.Settings
	if none.CertificateOnly() || mustSettings(t, goodCompany().settings).CertificateOnly() {
		t.Error("a bundle that does not ask for it has a certificate root")
	}
}

// What is missing never makes a certificate root: only the member does.
func TestABundleThatLostItsGPGHalfIsRefused(t *testing.T) {
	const address = "release_address: release@example.org\n"
	lostFile := goodCompany()
	delete(lostFile.roots, "openpgp")
	_ = wantFault(t, lostFile.check(t), "want/roots", 0, "there is no root file of the kind openpgp")

	lostBoth := goodCompany()
	delete(lostBoth.roots, "openpgp")
	lostBoth.settings = swap(t, lostBoth.settings, address, "")
	_ = wantFault(t, lostBoth.check(t), "ritueel.yaml", -1, "the member release_address is required in a company bundle")

	saidFalse := lostBoth
	saidFalse.settings += "certificate_only: false\n"
	_ = wantFault(t, saidFalse.check(t), "ritueel.yaml", -1, "the member release_address is required in a company bundle")
}

func TestACertificateRootIsRefused(t *testing.T) {
	for name, c := range map[string]struct {
		edit        func(b *companyBundle)
		path, words string
	}{
		"with an OpenPGP root file": {func(b *companyBundle) { b.roots["openpgp"] = companyOpenPGP }, "want/roots/openpgp.yaml", "asks for a GPG release key, and ritueel.yaml has certificate_only: true"},
		"with a release address":    {func(b *companyBundle) { b.settings += "release_address: release@example.org\n" }, "ritueel.yaml", "release_address is the address of a GPG release key"},
		"with no root file":         {func(b *companyBundle) { delete(b.roots, "x509") }, "want/roots", "there is no root file of the kind x509, and ritueel.yaml asks for a certificate root"},
		"with two root files":       {func(b *companyBundle) { b.roots["zzz"] = companyX509 }, "want/roots/zzz.yaml", "the second root file of the kind x509"},
		"with no keys": {func(b *companyBundle) {
			b.settings = swap(t, swap(t, b.settings, "root_keys:\n"+companyKeyLines, ""), "backup_recovery: true\n", "")
		}, "ritueel.yaml", "certificate_only needs root_keys"},
		"as a word": {func(b *companyBundle) { b.settings = swap(t, b.settings, certificateLine, "certificate_only: yes\n") }, "ritueel.yaml", "certificate_only must be true or false"},
		"a real root on a test card": {func(b *companyBundle) {
			b.cards["root-b"] = swap(t, b.cards["root-b"], "kind: root", "kind: rehearsal")
		}, "ritueel.yaml", "born on a card of the kind root"},
	} {
		t.Run(name, func(t *testing.T) {
			b := certificateCompany(t)
			c.edit(&b)
			_ = wantFault(t, b.check(t), c.path, -1, c.words)
		})
	}
	_ = refuseSettings(t, goodPersonal+certificateLine, -1, "certificate_only is not allowed in a personal bundle: it is a setting of a company bundle")
}
