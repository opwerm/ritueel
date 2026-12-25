package ceremony_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

type noPassphrase struct{}

func (noPassphrase) Passphrase(context.Context, software.Purpose) ([]byte, error) {
	return nil, errors.New("no passphrase in this test")
}

// mkBornBundle is a personal bundle after the birth of a published key, with wanted files that list the adopted key.
func mkBornBundle(t *testing.T) (*severaltest.Bundle, fsx.FS) {
	t.Helper()
	b := severaltest.New(t)
	b.Adopt()
	b.Birth()
	for path, text := range map[string]string{
		"ritueel.yaml":            "version: 1\nkind: personal\nperson:\n  name: Quokka Tester\n  address: quokka@example.org\npolicy:\n  stores: [openpgp-card]\n  min_firmware: 5.7.0\n  pin_policy: [once]\n  require_name_constraints: true\n  validity_months: 13\n",
		"want/roots/openpgp.yaml": fmt.Sprintf("version: 1\nkind: openpgp\nencryption: false\nkeys:\n  - {label: A, role: adopted, fingerprint: %q, valid_until: \"2029-01-02\"}\n", b.Fingerprint("A")),
	} {
		p := filepath.Join(b.Dir, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	fsys, err := fsx.OpenFS(b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	return b, fsys
}

func TestNothingIsBoundUnderTheAdoptedKeyOnceAPublishedKeyIsActive(t *testing.T) {
	_, fsys := mkBornBundle(t)
	found, err := ceremony.Find(context.Background(), ceremony.FindInput{FS: fsys, Now: func() time.Time { return severaltest.Born.AddDate(0, 1, 0) }})
	var ref *ceremony.RefusedError
	if found != nil || !errors.As(err, &ref) || len(ref.Reasons) != 1 || ref.Reasons[0] != ceremony.ReasonPublishedKeyActive {
		t.Fatalf("%v %v", found, err)
	}
	if !strings.Contains(err.Error(), "card set-up and card load stop here too") {
		t.Errorf("the words do not say what else stops: %v", err)
	}
}

func TestARestoreCheckAfterTheBirthIsOfTheAdoptedKey(t *testing.T) {
	b, fsys := mkBornBundle(t)
	rep, err := ceremony.CheckRestore(context.Background(), ceremony.RestoreIn{
		FS: fsys, BundleDir: b.Dir, KeyDir: t.TempDir(), Passphrases: noPassphrase{}, Now: severaltest.Born,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Fingerprint != b.Fingerprint("A") {
		t.Errorf("the report is of %s, want the adopted key %s", rep.Fingerprint, b.Fingerprint("A"))
	}
}
