package ceremony_test

import (
	"errors"
	"os"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
)

// A ceremony of several keys has no root: its plan names the key of each signature by its label, the record keeps
// the label, and the journal has the fingerprint.

// byLabel is the plan of the flow with no root, and with the labels as the keys of its three signatures.
func byLabel(labels ...string) func(*spec) {
	return func(s *spec) {
		s.edit = func(m map[string]any) {
			delete(m, "root")
			delete(m, "root_reason")
			for i, e := range m["signatures"].([]any) {
				e.(map[string]any)["key"] = labels[i]
			}
		}
	}
}

// signed is a flow by labels up to the record, whose journal has the keys and whose root.json is that of a born key
// with the fingerprint.
func signed(t *testing.T, fingerprint string, keys []string, labels ...string) *flow {
	t.Helper()
	files.BornCardKeysForTest(t)
	b := newBundle(t)
	s := newSpec(name1, 1, "")
	byLabel(labels...)(s)
	fl := newFlow(t, b, s)
	fl.must("births")
	for i, kind := range []string{"root-certificate", "root-removal", "root-list"} {
		if err := fl.tr.Signatures().Append(sigBytes(t, int64(i+1), kind, keys[i])); err != nil {
			t.Fatal(err)
		}
	}
	fl.skipTo("end")
	fl.must("artifacts")
	root := &files.RootJSON{
		Version: 1, Label: s.label, Store: files.StorePIV, CreatedAt: ts, OpenPGPFingerprint: fingerprint, OpenPGPCreated: ts,
		Revocations: map[string]string{files.ReasonCompromised: rep('1'), files.ReasonSuperseded: rep('2')},
		StoreRef:    &files.StoreRef{Serial: "1234567", Row: 2}, VouchedBy: "Z", Vouches: &files.Vouches{OpenPGPSHA256: rep('3')},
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

// noRootFlow is a flow up to the record whose plan has no root: the one key A makes its three signatures.
func noRootFlow(t *testing.T) *flow {
	t.Helper()
	a := pgpOf('a')
	return signed(t, a, []string{a, a, a}, "A", "A", "A")
}

func TestTheRecordOfSignaturesByLabelKeepsTheLabels(t *testing.T) {
	a, b := pgpOf('a'), pgpOf('b')
	fl := signed(t, a, []string{a, b, a}, "A", "B", "A")
	out, err := recordWithRoot(fl, nil)
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	r, err := files.ReadRecord(out)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range r.Signatures {
		l, _ := files.SignerLabel(e)
		got = append(got, l)
	}
	if strings.Join(got, "") != "ABA" || r.Root != nil {
		t.Errorf("the record has the keys %q and the root %+v", got, r.Root)
	}
}

func TestRecordRefusesAJournalThatDoesNotFitTheLabels(t *testing.T) {
	a, b := pgpOf('a'), pgpOf('b')
	cases := map[string]struct {
		keys        []string
		labels      []string
		fingerprint string
		words       string
	}{
		"one label, two keys":           {[]string{a, b, b}, []string{"A", "B", "A"}, a, "signature 3"},
		"two labels, one key":           {[]string{a, a, a}, []string{"A", "B", "A"}, a, "signature 2"},
		"another key than in root.json": {[]string{a, b, a}, []string{"A", "B", "A"}, pgpOf('c'), "another OpenPGP fingerprint"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			fl := signed(t, c.fingerprint, c.keys, c.labels...)
			_, err := recordWithRoot(fl, nil)
			if !errors.Is(err, ceremony.ErrDiskMismatch) || !strings.Contains(err.Error(), c.words) {
				t.Errorf("err = %v, want a mismatch with %q", err, c.words)
			}
			noRecord(t, fl)
		})
	}
}

func TestRecordRefusesARootFileOfALabelThatCannotBeRead(t *testing.T) {
	fl := noRootFlow(t)
	if err := os.WriteFile(fl.b.path("roots", "A", "root.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := recordWithRoot(fl, nil)
	if !errors.Is(err, ceremony.ErrDiskMismatch) || !strings.Contains(err.Error(), "refused by its reader") {
		t.Errorf("err = %v, want a mismatch of a root.json that cannot be read", err)
	}
	noRecord(t, fl)
}
