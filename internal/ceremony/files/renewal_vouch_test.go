package files_test

import (
	"slices"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// renewVouchDoc is the plan of a renewal by the key A that vouches again for the added key C.
func renewVouchDoc() map[string]any {
	m := renewalDoc()
	m["version"] = 2
	r := m["renewal"].(map[string]any)
	items := r["items"].([]any)
	r["items"] = []any{items[2], items[3], items[5]}
	r["certificate_serial"], r["card"], r["card_serial"], r["row"] = "1a", "root-a", "1234567", 3
	r["vouches_for"], r["cross_serial"] = "C", "1b"
	r["writes"] = []any{"trust/4-*/ca-bundle.pem", "trust/4-*/keyring.gpg", "trust/4-*/root-list.json", "trust/4-*/root-list.jws",
		"trust/4-*/crl-A.pem", "trust/4-*/crl-B.pem", "trust/4-*/vouches/openpgp-C-by-A.pgp", "trust/4-*/vouches/x509-C-by-A.pem"}
	m["applies"] = []any{map[string]any{"change": "renew", "object": "roots/A"}, map[string]any{"change": "renew", "object": "root-list"}}
	return m
}

func TestThePlanOfARenewalThatVouchesAgain(t *testing.T) {
	p, err := files.ReadPlan(encode(t, renewVouchDoc(), nil))
	if err != nil || p.Renewal.VouchesFor != "C" || p.LowestVersion() != 2 {
		t.Fatalf("%v", err)
	}
	want := []string{"ca-bundle.pem", "keyring.gpg", "root-list.json", "root-list.jws", "crl-A.pem", "crl-B.pem",
		"vouches/openpgp-C-by-A.pgp", "vouches/x509-C-by-A.pem"}
	if got := p.Renewal.SetFiles(); !slices.Equal(got, want) {
		t.Errorf("the files of the set: %q", got)
	}
	in := func(name string, v any) func(map[string]any) { return setIn("renewal", name, v) }
	short := func(i int) func(map[string]any) {
		return func(m map[string]any) {
			r := m["renewal"].(map[string]any)
			r["writes"] = slices.Delete(slices.Clone(r["writes"].([]any)), i, i+1)
		}
	}
	drop := func(names ...string) func(map[string]any) {
		return func(m map[string]any) { without(names...)(m["renewal"].(map[string]any)) }
	}
	for name, c := range map[string]struct {
		edit  func(map[string]any)
		words string
	}{
		"version 1":                     {set("version", 1), "member version: is 1"},
		"version 2 without it":          {drop("vouches_for", "cross_serial"), "member version: is 2"},
		"the serial alone":              {func(m map[string]any) { drop("vouches_for")(m); m["version"] = 1 }, "renewal.cross_serial: stands only"},
		"the label alone":               {drop("cross_serial"), "renewal.cross_serial: is not a serial"},
		"an empty label":                {func(m map[string]any) { in("vouches_for", "")(m); m["version"] = 1 }, "renewal.vouches_for: stands only"},
		"a label that is none":          {in("vouches_for", "CC"), "renewal.vouches_for"},
		"the key that renews":           {in("vouches_for", "A"), "a key does not vouch for itself"},
		"a serial that is none":         {in("cross_serial", "01b"), "renewal.cross_serial"},
		"the serial of the certificate": {in("cross_serial", "1a"), "renewal.cross_serial"},
		"a certificate root":            {in("certificate_only", true), "renewal.certificate_only"},
		"a person's renewal":            {drop("certificate_serial", "card", "card_serial", "row"), "renewal.vouches_for: stands only"},
		"no CRL of the key":             {short(4), "renewal.writes"},
		"no certification":              {short(6), "renewal.writes"},
		"no cross-certificate":          {short(7), "renewal.writes"},
	} {
		_, err := files.ReadPlan(encode(t, renewVouchDoc(), c.edit))
		wantWords(t, name, err, c.words)
	}
	// The renewal of a certificate root vouches again with the cross-certificate alone.
	certificate := func(m map[string]any) {
		r := m["renewal"].(map[string]any)
		items := r["items"].([]any)
		r["certificate_only"], r["items"] = true, []any{items[0], items[2]}
		r["writes"] = []any{"trust/4-*/ca-bundle.pem", "trust/4-*/root-list.json", "trust/4-*/root-list.jws",
			"trust/4-*/crl-A.pem", "trust/4-*/vouches/x509-C-by-A.pem"}
	}
	p, err = files.ReadPlan(encode(t, renewVouchDoc(), certificate))
	if err != nil || p.Renewal.VouchesFor != "C" || slices.Contains(p.Renewal.SetFiles(), "keyring.gpg") {
		t.Fatalf("a certificate root: %v", err)
	}
	_, err = files.ReadPlan(encode(t, renewVouchDoc(), both(certificate, short(4))))
	wantWords(t, "a certificate root without its vouch", err, "does not have the cross-certificate and the CRL")
}

func TestTheNamesOfVouchesAndCRLs(t *testing.T) {
	for name, want := range map[string][2]bool{
		"vouches/openpgp-C-by-A.pgp": {true, false}, "vouches/x509-C-by-A.pem": {true, false}, "crl-A.pem": {false, true},
		"vouches/openpgp-C-by-C.pgp": {}, "vouches/openpgp-C-by-A.pem": {}, "vouches/x509-CC-by-A.pem": {}, "vouches/x509-C.pem": {},
		"x509-C-by-A.pem": {}, "crl-AA.pem": {}, "crl-A": {}, "crl-.pem": {}, "crl-A.pem.pem": {}, "keyring.gpg": {}, "": {},
	} {
		if got := [2]bool{files.IsVouchName(name), files.IsCRLName(name)}; got != want {
			t.Errorf("%q: %v", name, got)
		}
	}
}
