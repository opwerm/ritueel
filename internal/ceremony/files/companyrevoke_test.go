package files_test

import (
	"bytes"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/files"
)

// companyRevokeDoc is the record of the revocation of a company's root key.
func companyRevokeDoc() map[string]any {
	const set = "trust/3-3fa9c1d2/"
	return map[string]any{
		"version":            2,
		"ceremony":           "20261114T100000Z-revoke",
		"command":            "revoke",
		"outcome":            "completed",
		"prev_record_sha256": dg('2'),
		"transcript_sha256":  dg('3'),
		"trust_sequence":     3,
		"confirmation":       map[string]any{"by": "typed", "at": "2026-11-14T10:00:00Z"},
		"root":               map[string]any{"label": "B", "store": "piv", "x509": dg('b'), "openpgp": strings.Repeat("b", 40)},
		"applied":            []any{map[string]any{"change": "revoke-company-key", "object": "roots/A"}},
		"signatures":         []any{map[string]any{"n": 1, "kind": "root-list", "subject": "root-list", "signature_sha256": dg('9')}},
		"artifacts": []any{ref(set+"ca-bundle.pem", '5'), ref(set+"keyring.gpg", '6'), ref(set+"root-list.json", '7'),
			ref(set+"root-list.jws", '8')},
		"revokes": map[string]any{
			"label": "A", "fingerprint": strings.Repeat("a", 40), "x509_spki_sha256": dg('a'), "reason": "compromised",
			"revocation_sha256": dg('c'), "removal_sha256": dg('d'), "base_set": "trust/2-3fa9c1d2", "trust_set": "trust/3-3fa9c1d2",
		},
	}
}

func TestTheRecordOfARevokedCompanyKeyIsRead(t *testing.T) {
	in := encode(t, companyRevokeDoc(), nil)
	r, err := files.ReadRecord(in)
	if err != nil {
		t.Fatal(err)
	}
	if !r.RevokesCompanyKey() || r.Revokes.X509SPKISHA256 != dg('a') || r.Revokes.RemovalSHA256 != dg('d') || r.RootListSignature() != dg('9') {
		t.Errorf("%+v", r.Revokes)
	}
	out, err := r.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if want, err := canonjson.Canonicalize(in); err != nil || !bytes.Equal(out, want) {
		t.Errorf("it is written again as %s (%v)", out, err)
	}
	if p, err := files.ReadRecord(encode(t, revokeDoc(), nil)); err != nil || p.RevokesCompanyKey() || p.RootListSignature() != "" {
		t.Errorf("the record of a person's key: %v", err)
	}
}

func TestTheRecordOfARevokedCompanyKeyIsStrict(t *testing.T) {
	in := setIn
	drop := func(outer, name string) func(map[string]any) {
		return func(m map[string]any) { delete(m[outer].(map[string]any), name) }
	}
	sign := func(name string, v any) func(map[string]any) {
		return func(m map[string]any) { m["signatures"].([]any)[0].(map[string]any)[name] = v }
	}
	for name, c := range map[string]struct {
		change func(map[string]any)
		member string
	}{
		"version 1":                   {set("version", 1), "version"},
		"no confirmation":             {without("confirmation"), "confirmation"},
		"a button":                    {in("confirmation", "by", "button"), "confirmation.by"},
		"a plan":                      {set("plan_sha256", dg('1')), "plan_sha256"},
		"wanted files":                {set("wanted", []any{ref("ritueel.yaml", '4')}), "wanted"},
		"another outcome":             {set("outcome", "closed"), "outcome"},
		"no record before":            {without("prev_record_sha256"), "prev_record_sha256"},
		"no root":                     {without("root"), "root"},
		"a root with no X.509":        {drop("root", "x509"), "root"},
		"a root with no OpenPGP":      {drop("root", "openpgp"), "root"},
		"a software root":             {in("root", "store", "software"), "root"},
		"signed by the revoked label": {in("root", "label", "A"), "root"},
		"signed by the revoked pin":   {in("root", "x509", dg('a')), "root"},
		"signed by the revoked print": {in("root", "openpgp", strings.Repeat("a", 40)), "root"},
		"no signature":                {without("signatures"), "signatures"},
		"two signatures": {func(m map[string]any) {
			m["signatures"] = append(m["signatures"].([]any), m["signatures"].([]any)[0])
		}, "signatures"},
		"another kind":          {sign("kind", "root-certificate"), "signatures"},
		"another number":        {sign("n", 2), "signatures"},
		"another subject":       {sign("subject", "B"), "signatures"},
		"an unknown member":     {sign("key", "B"), "signatures"},
		"no signature digest":   {sign("signature_sha256", "x"), "signatures"},
		"another reason":        {in("revokes", "reason", "retired"), "revokes.reason"},
		"no pin":                {drop("revokes", "x509_spki_sha256"), "revokes.x509_spki_sha256"},
		"an empty pin":          {in("revokes", "x509_spki_sha256", ""), "revokes.x509_spki_sha256"},
		"no removal":            {drop("revokes", "removal_sha256"), "revokes.removal_sha256"},
		"an empty removal":      {in("revokes", "removal_sha256", ""), "revokes.removal_sha256"},
		"no revocation digest":  {drop("revokes", "revocation_sha256"), "revokes.revocation_sha256"},
		"a short fingerprint":   {in("revokes", "fingerprint", "ab"), "revokes.fingerprint"},
		"the same set":          {in("revokes", "base_set", "trust/3-3fa9c1d2"), "revokes"},
		"another number of set": {set("trust_sequence", 4), "revokes"},
		"another object":        {set("applied", []any{map[string]any{"change": "revoke-company-key", "object": "roots/B"}}), "applied"},
		"a second change": {set("applied", []any{map[string]any{"change": "revoke-company-key", "object": "roots/A"},
			map[string]any{"change": "revoke-main-key", "object": "openpgp/A"}}), "applied"},
		"three files": {func(m map[string]any) { m["artifacts"] = m["artifacts"].([]any)[1:] }, "artifacts"},
		"a file beside the set": {func(m map[string]any) {
			m["artifacts"] = append([]any{ref("roots/A/root.json", '1')}, m["artifacts"].([]any)...)
		}, "artifacts"},
	} {
		_, err := files.ReadRecord(encode(t, companyRevokeDoc(), c.change))
		if err == nil {
			t.Errorf("%s: read", name)
			continue
		}
		t.Run(name, func(t *testing.T) { fault(t, err, c.member) })
	}
}

// What version 1 can hold stays in version 1, and a person's record takes no member of a company's.
func TestTheRecordOfAPersonsRevokedKeyTakesNothingOfACompanys(t *testing.T) {
	_, err := files.ReadRecord(encode(t, revokeDoc(), setIn("revokes", "x509_spki_sha256", dg('a'))))
	fault(t, err, "revokes.x509_spki_sha256")
	_, err = files.ReadRecord(encode(t, revokeDoc(), setIn("revokes", "removal_sha256", dg('a'))))
	fault(t, err, "revokes.removal_sha256")
	for _, by := range []string{"typed", "flag"} {
		_, err = files.ReadRecord(encode(t, revokeDoc(), confirmedBy(2, by)))
		fault(t, err, "confirmation.by")
	}
	// The change alone, in the record of an apply, does not open version 2 to a typed yes.
	_, err = files.ReadRecord(encode(t, applyDoc(), func(m map[string]any) {
		confirmedBy(2, "typed")(m)
		m["applied"] = []any{map[string]any{"change": "revoke-company-key", "object": "roots/A"}}
	}))
	fault(t, err, "confirmation.by")
}
