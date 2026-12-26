package ceremony_test

import (
	"errors"
	"os"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
)

// A label of a company root has an X.509 key and an OpenPGP key, and its journal names both.

// twoKeys is a flow up to the record whose key A makes three signatures of the kinds, and whose root.json holds the
// pin and the fingerprint. labels are the labels of the signatures.
func twoKeys(t *testing.T, pin, fingerprint string, kinds, keys, labels []string) *flow {
	t.Helper()
	b := newBundle(t)
	s := newSpec(name1, 1, "")
	s.edit = func(m map[string]any) {
		delete(m, "root")
		delete(m, "root_reason")
		for i, e := range m["signatures"].([]any) {
			sig := e.(map[string]any)
			sig["kind"], sig["key"], sig["subject"] = kinds[i], labels[i], labels[i]
		}
	}
	files.BornCardKeysForTest(t)
	fl := newFlow(t, b, s)
	fl.must("births")
	for i, kind := range kinds {
		if err := fl.tr.Signatures().Append(sigBytes(t, int64(i+1), kind, keys[i])); err != nil {
			t.Fatal(err)
		}
	}
	fl.skipTo("end")
	fl.must("artifacts")
	root := &files.RootJSON{
		Version: 1, Label: s.label, Store: files.StorePIV, CreatedAt: ts, X509SPKISHA256: pin, OpenPGPFingerprint: fingerprint, OpenPGPCreated: ts,
		Revocations: map[string]string{files.ReasonCompromised: rep('1'), files.ReasonSuperseded: rep('2')}, RemovalSHA256: rep('3'),
	}
	data, err := root.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fl.b.path("roots", s.label, "root.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	return fl
}

var companyKinds = []string{"primary-self-signature", "root-certificate", "root-removal"}

func TestTheRecordTakesAnX509AndAnOpenPGPKeyOfOneLabel(t *testing.T) {
	pgp, pin := pgpOf('a'), rep('a')
	fl := twoKeys(t, pin, pgp, companyKinds, []string{pgp, pin, pin}, []string{"A", "A", "A"})
	if _, err := recordWithRoot(fl, nil); err != nil {
		t.Fatalf("Record: %v", err)
	}
}

func TestRecordRefusesMoreKeysOfALabelThanOneOfEachClass(t *testing.T) {
	pgp, other, pin, otherPin := pgpOf('a'), pgpOf('b'), rep('a'), rep('b')
	one := []string{"A", "A", "A"}
	cases := map[string]struct {
		kinds, keys, labels []string
		pin, fingerprint    string
		words               string
	}{
		"two X.509 keys": {companyKinds, []string{pgp, pin, otherPin}, one, pin, pgp, "signature 3"},
		"two OpenPGP keys": {[]string{"primary-self-signature", "openpgp-vouch", "root-removal"},
			[]string{pgp, other, pin}, one, pin, pgp, "signature 2"},
		"an OpenPGP signature by an X.509 key": {[]string{"primary-self-signature", "openpgp-vouch", "root-removal"},
			[]string{pgp, otherPin, pin}, one, pin, pgp, "signature 2"},
		"two labels, one X.509 key": {companyKinds, []string{pgp, pin, pin}, []string{"A", "A", "B"}, pin, pgp, "signature 3"},
		"another pin in root.json":  {companyKinds, []string{pgp, pin, pin}, one, otherPin, pgp, "another X.509 pin"},
		"another primary in root.json": {companyKinds, []string{pgp, pin, pin}, one, pin, other,
			"another OpenPGP fingerprint"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			fl := twoKeys(t, c.pin, c.fingerprint, c.kinds, c.keys, c.labels)
			_, err := recordWithRoot(fl, nil)
			if !errors.Is(err, ceremony.ErrDiskMismatch) || !strings.Contains(err.Error(), c.words) {
				t.Errorf("err = %v, want a mismatch with %q", err, c.words)
			}
			noRecord(t, fl)
		})
	}
}
