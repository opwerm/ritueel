package bundle_test

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/bundle"
	"ritueel.id/ritueel/internal/wanted"
)

// The starter of a certificate root (record 0019, rule 1): no release address and no OpenPGP root.
func TestTheStarterOfACertificateRoot(t *testing.T) {
	for _, test := range []bool{false, true} {
		files, err := bundle.Starter(bundle.StarterOptions{CertificateOnly: true, TestRoot: test})
		if err != nil {
			t.Fatal(err)
		}
		if len(files) != 2 || files[0].Path != "want/roots/x509.yaml" || files[1].Path != wanted.SettingsPath {
			t.Fatalf("test %v: the files are %v", test, files)
		}
		text := string(files[1].Data)
		if strings.Contains(text, "release_address") || !isPlainASCII(files[1].Data) {
			t.Errorf("test %v: %s", test, text)
		}
		s, err := wanted.ParseSettings(wanted.SettingsPath, files[1].Data)
		if err != nil {
			t.Fatal(err)
		}
		keys := s.RootKeys()
		if !s.CertificateOnly() || s.ReleaseAddress != "" || len(keys) != 2 || keys[0].Card != "root-a" || keys[1].Card != "root-b" {
			t.Errorf("test %v: read as %+v", test, s)
		}
		kind := "kind: root "
		if test {
			kind = "kind: rehearsal "
		}
		if !strings.Contains(text, kind) || !strings.Contains(text, "other_rows") {
			t.Errorf("test %v: the comment of the card files: %s", test, text)
		}
	}
}

func TestOnlyACompanyStartsACertificateRoot(t *testing.T) {
	if _, err := bundle.Starter(bundle.StarterOptions{CertificateOnly: true, Template: bundle.TemplatePersonal}); err == nil {
		t.Error("a personal starter of a certificate root is made")
	}
}
