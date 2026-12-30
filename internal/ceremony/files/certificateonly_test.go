package files_test

import (
	"bytes"
	"reflect"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// A certificate root without a GPG release key: the four files say so with certificate_only, in version 2. A file that lost
// its GPG half and does not say so is refused as before.

// certificatePlanDoc is the plan of the birth of a certificate root.
func certificatePlanDoc() map[string]any {
	m := companyPlanDoc()
	m["version"] = 2
	b := m["company_birth"].(map[string]any)
	b["certificate_only"] = true
	without("release_address", "reasons")(b)
	for i := range 2 {
		inKey(i, loseGPG)(m)
	}
	return m
}

// loseGPG takes the GPG half out of what a plan says of one label.
func loseGPG(k map[string]any) {
	delete(k, "user_id")
	delete(k["slots"].(map[string]any), "openpgp_primary")
	delete(k["rules"].(map[string]any), "openpgp_primary")
	k["card_steps"] = []any{"check-management-key", "write-placeholder", "make-key", "write-placeholder", "make-key", "prove-recovery-key"}
}

func certificateRecordDoc() map[string]any {
	m := companyRecordDoc()
	m["version"], m["certificate_only"] = 2, true
	m["confirmation"] = map[string]any{"by": "typed", "at": "2026-11-14T10:00:00Z"}
	loseRecordGPG(m)
	return m
}

func loseRecordGPG(m map[string]any) {
	is := func(member, end string) func(any) bool {
		return func(v any) bool { s, _ := v.(map[string]any)[member].(string); return strings.HasSuffix(s, end) }
	}
	m["artifacts"] = slices.DeleteFunc(m["artifacts"].([]any), is("path", "/keyring.gpg"))
	m["revocations"] = slices.DeleteFunc(m["revocations"].([]any), func(v any) bool { return !is("reason", "root-removal")(v) })
}

func certificateRoot() *files.RootJSON {
	r := companyRoot()
	r.Version, r.CertificateOnly = 2, true
	r.OpenPGPFingerprint, r.OpenPGPCreated, r.Revocations = "", "", nil
	return r
}

func wantWords(t *testing.T, name string, err error, words string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), words) {
		t.Errorf("%s: err = %v, want %q", name, err, words)
	}
}

func TestThePlanOfTheBirthOfACertificateRoot(t *testing.T) {
	in := encode(t, certificatePlanDoc(), nil)
	p, err := files.ReadPlan(in)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := p.Canonical(); err != nil || !bytes.Equal(again, in) {
		t.Fatalf("written again as %s, %v", again, err)
	}
	b := p.CompanyBirth
	if !b.CertificateOnly || p.LowestVersion() != 2 || b.RevocationReasons() != nil || b.SetFile("keyring.gpg") || !b.SetFile("ca-bundle.pem") ||
		b.RootFile("roots/A/attestation/slot-87.pem") || b.RootFile("roots/A/attestation/slot-.pem") || !b.RootFile("roots/A/attestation/slot-86.pem") {
		t.Errorf("read %+v", b)
	}
	// a closed birth of both halves may have left an OpenPGP key in the row, and it is deleted first
	half := inKey(0, func(k map[string]any) {
		k["half_born"] = map[string]any{"openpgp_primary": map[string]any{"ceremony": "20261101T100000Z-apply", "label": "C"}}
		k["card_steps"] = slices.Insert(k["card_steps"].([]any), 1, any("delete-half-born-key"))
	})
	if _, err := files.ReadPlan(encode(t, certificatePlanDoc(), half)); err != nil {
		t.Errorf("with a half-born OpenPGP key: %v", err)
	}
	for name, c := range map[string]struct {
		edit   func(map[string]any)
		member string
	}{
		"version 1":              {set("version", 1), "member version: is 1"},
		"a release address":      {inBirth("release_address", "release@example.org"), "company_birth.release_address"},
		"an empty address":       {inBirth("release_address", ""), "canonical form"},
		"reasons":                {inBirth("reasons", []any{"compromised", "superseded"}), "company_birth.reasons"},
		"an empty list":          {inBirth("reasons", []any{}), "company_birth.reasons"},
		"a user ID":              {inKey(1, func(k map[string]any) { k["user_id"] = "Example Release Root" }), "user_id"},
		"an empty user ID":       {inKey(1, func(k map[string]any) { k["user_id"] = "" }), "canonical form"},
		"a slot of a GPG key":    {inKey(1, func(k map[string]any) { k["slots"].(map[string]any)["openpgp_primary"] = "87" }), "slots"},
		"a rule of a GPG key":    {inKey(1, func(k map[string]any) { k["rules"].(map[string]any)["openpgp_primary"] = always() }), "rules"},
		"the steps of three":     {inKey(1, func(k map[string]any) { k["card_steps"] = companyKeyDoc("B", "b", "2", "2")["card_steps"] }), "card_steps"},
		"the marker says false":  {inBirth("certificate_only", false), "certificate_only: is true or absent"},
		"the marker is not here": {func(m map[string]any) { delete(m["company_birth"].(map[string]any), "certificate_only") }, "member version: is 2"},
	} {
		_, err := files.ReadPlan(encode(t, certificatePlanDoc(), c.edit))
		wantWords(t, name, err, c.member)
	}
}

// Every part of the GPG half that is missing from a file that does not say certificate_only is a fault, one by one and all.
func TestAPlanThatLostItsGPGHalfIsRefused(t *testing.T) {
	all := func(m map[string]any) {
		without("release_address", "reasons")(m["company_birth"].(map[string]any))
		for i := range 2 {
			inKey(i, loseGPG)(m)
		}
	}
	for name, edit := range map[string]func(map[string]any){
		"the address": func(m map[string]any) { delete(m["company_birth"].(map[string]any), "release_address") },
		"the reasons": func(m map[string]any) { delete(m["company_birth"].(map[string]any), "reasons") },
		"a user ID":   inKey(0, func(k map[string]any) { delete(k, "user_id") }),
		"a slot":      inKey(0, func(k map[string]any) { delete(k["slots"].(map[string]any), "openpgp_primary") }),
		"a rule":      inKey(0, func(k map[string]any) { delete(k["rules"].(map[string]any), "openpgp_primary") }),
		"all of it":   all,
		"all of it, and it says false": func(m map[string]any) {
			all(m)
			inBirth("certificate_only", false)(m)
		},
	} {
		if _, err := files.ReadPlan(encode(t, companyPlanDoc(), edit)); err == nil {
			t.Errorf("a plan of version 1 without %s is read", name)
		}
	}
	_, err := files.ReadPlan(encode(t, companyPlanDoc(), set("version", 2)))
	wantWords(t, "a birth of both halves in version 2", err, "member version: is 2, and version 1 can hold this file")
}

func TestTheRecordOfTheBirthOfACertificateRoot(t *testing.T) {
	for _, by := range []string{"typed", "flag", "name", "email"} {
		in := encode(t, certificateRecordDoc(), setIn("confirmation", "by", by))
		r, err := files.ReadRecord(in)
		if err != nil {
			t.Errorf("confirmed by %s: %v", by, err)
			continue
		}
		if !r.CertificateOnly || r.LowestVersion() != 2 {
			t.Errorf("read %+v", r)
		}
	}
	artifacts := func(add ...any) func(map[string]any) {
		return func(m map[string]any) { m["artifacts"] = append(m["artifacts"].([]any), add...) }
	}
	for name, c := range map[string]struct {
		edit   func(map[string]any)
		member string
	}{
		"version 1":               {set("version", 1), "member version: is 1"},
		"no confirmation":         {without("confirmation"), "confirmation"},
		"a click":                 {setIn("confirmation", "by", "click"), "confirmation.by"},
		"a keyring":               {artifacts(ref("trust/1-0a1b2c3d/keyring.gpg", '2')), "three files"},
		"a set without a file":    {func(m map[string]any) { m["artifacts"] = slices.Delete(m["artifacts"].([]any), 6, 7) }, "three files"},
		"a revocation":            {func(m map[string]any) { m["revocations"] = companyRecordDoc()["revocations"].([]any)[:4] }, "revocations: are not the removal authorisation"},
		"no removal":              {func(m map[string]any) { m["revocations"] = m["revocations"].([]any)[:1] }, "revocations: are not the removal authorisation"},
		"no pair in software":     {func(m map[string]any) { m["artifacts"] = m["artifacts"].([]any)[:9] }, "pair in software"},
		"the marker says false":   {set("certificate_only", false), "confirmation.by"},
		"the marker is not there": {without("certificate_only"), "confirmation.by"},
	} {
		_, err := files.ReadRecord(encode(t, certificateRecordDoc(), c.edit))
		wantWords(t, name, err, c.member)
	}
	other := applyDoc()
	other["version"], other["certificate_only"], other["confirmation"] = 2, true, map[string]any{"by": "typed"}
	_, err := files.ReadRecord(encode(t, other, nil))
	wantWords(t, "a record of another kind", err, "is only in the record of a company's birth")
	_, err = files.ReadRecord(encode(t, applyDoc(), set("certificate_only", false)))
	wantWords(t, "another record that says false", err, "certificate_only: is true or absent")
}

func TestARecordThatLostItsGPGHalfIsRefused(t *testing.T) {
	_, err := files.ReadRecord(encode(t, companyRecordDoc(), loseRecordGPG))
	wantWords(t, "version 1", err, "lists the four files")
	_, err = files.ReadRecord(encode(t, companyRecordDoc(), func(m map[string]any) {
		loseRecordGPG(m)
		confirmedBy(2, "name")(m)
	}))
	wantWords(t, "version 2", err, "lists the four files")
}

func TestTheRootFileOfAKeyOfACertificateRoot(t *testing.T) {
	const text = `{"certificate_only":true,"created_at":"2026-11-14T10:00:00Z","label":"A",` +
		`"removal_sha256":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",` +
		`"store":"piv","store_ref":{"row":3,"serial":"1234567"},"test":true,"version":2,"x509_spki_sha256":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"}`
	b, err := certificateRoot().Canonical()
	if err != nil || string(b) != text {
		t.Fatalf("Canonical = %s, %v", b, err)
	}
	r, err := files.ReadRootJSON(b)
	if err != nil || !reflect.DeepEqual(r, certificateRoot()) || !r.CompanyOnCard() {
		t.Fatalf("read back %+v, %v", r, err)
	}
	dir := "roots/A/attestation/"
	if got := files.CompanyAttestationPaths(r, true); !slices.Equal(got, []string{dir + "slot-86.pem", dir + "slot-89.pem", dir + "card.pem", dir + "result.json"}) {
		t.Errorf("attestation files %v", got)
	}
	var listed []files.FileRef
	for _, p := range files.CompanyAttestationPaths(r, false) {
		listed = append(listed, files.FileRef{Path: p})
	}
	if err := files.CheckCompanyArtifacts(r, listed); err != nil {
		t.Errorf("its files: %v", err)
	}
	err = files.CheckCompanyArtifacts(r, append(listed, files.FileRef{Path: dir + "slot-87.pem"}))
	wantWords(t, "the attestation of a primary", err, "its root is a certificate root")
	for name, c := range map[string]struct {
		change func(r *files.RootJSON)
		member string
	}{
		"version 1":            {func(r *files.RootJSON) { r.Version = 1 }, "member version: is 1"},
		"version 3":            {func(r *files.RootJSON) { r.Version = 3 }, "version 3 is not known"},
		"no marker, version 1": {func(r *files.RootJSON) { r.Version, r.CertificateOnly = 1, false }, "openpgp_fingerprint"},
		"no marker, version 2": {func(r *files.RootJSON) { r.CertificateOnly = false }, "member version: is 2"},
		"a primary": {func(r *files.RootJSON) {
			both := companyRoot()
			r.OpenPGPFingerprint, r.OpenPGPCreated, r.Revocations = both.OpenPGPFingerprint, both.OpenPGPCreated, both.Revocations
		}, "certificate_only"},
		"no pin":         {func(r *files.RootJSON) { r.X509SPKISHA256 = "" }, "x509_spki_sha256"},
		"no removal":     {func(r *files.RootJSON) { r.RemovalSHA256 = "" }, "removal_sha256"},
		"not on a card":  {func(r *files.RootJSON) { r.StoreRef = nil }, "is only in the file of a company's key on a card"},
		"a key in files": {func(r *files.RootJSON) { r.Store, r.StoreRef = files.StoreSoftware, nil }, "is only in the file of a company's key on a card"},
	} {
		r := certificateRoot()
		c.change(r)
		_, err := r.Canonical()
		wantWords(t, name, err, c.member)
	}
	_, err = files.ReadRootJSON([]byte(strings.Replace(companyText, `{"created_at"`, `{"certificate_only":false,"created_at"`, 1)))
	wantWords(t, "a marker that says false", err, "canonical form")
}

func TestThePlanOfARenewalOfACertificateRoot(t *testing.T) {
	doc := func() map[string]any {
		m := renewalDoc()
		m["version"] = 2
		r := m["renewal"].(map[string]any)
		items := r["items"].([]any)
		r["items"], r["certificate_only"] = []any{items[2], items[5]}, true
		r["certificate_serial"], r["card"], r["card_serial"], r["row"] = "1a", "root-a", "1234567", 3
		m["applies"] = []any{map[string]any{"change": "renew", "object": "roots/A"}, map[string]any{"change": "renew", "object": "root-list"}}
		return m
	}
	p, err := files.ReadPlan(encode(t, doc(), nil))
	if err != nil || !p.Renewal.CertificateOnly {
		t.Fatalf("%v", err)
	}
	for name, c := range map[string]struct {
		edit   func(map[string]any)
		member string
	}{
		"version 1": {set("version", 1), "member version: is 1"},
		"no marker": {func(m map[string]any) { delete(m["renewal"].(map[string]any), "certificate_only") }, "member version: is 2"},
		"false":     {setIn("renewal", "certificate_only", false), "renewal.certificate_only: is true or absent"},
		"a primary": {setIn("root", "openpgp", strings.Repeat("a", 40)), "names an OpenPGP primary"},
		"an item of it": {func(m map[string]any) {
			m["renewal"].(map[string]any)["items"].([]any)[0].(map[string]any)["key"] = strings.Repeat("a", 40)
		}, "names an OpenPGP primary"},
		"no card": {func(m map[string]any) {
			without("certificate_serial", "card", "card_serial", "row")(m["renewal"].(map[string]any))
		}, "renewal.certificate_serial"},
	} {
		_, err := files.ReadPlan(encode(t, doc(), c.edit))
		wantWords(t, name, err, c.member)
	}
}

func TestARecordAndItsPlanAgreeOnACertificateRoot(t *testing.T) {
	read := func(plan, record map[string]any) (*files.Plan, *files.Record) {
		p, err := files.ReadPlan(encode(t, plan, nil))
		if err != nil {
			t.Fatal(err)
		}
		r, err := files.ReadRecord(encode(t, record, nil))
		if err != nil {
			t.Fatal(err)
		}
		return p, r
	}
	line := func(label, purpose string, digest byte) *files.BirthLine {
		return &files.BirthLine{At: "2026-11-14T10:00:00Z", Label: label, Purpose: purpose, Store: "piv", Place: label + "/89", PublicKeySHA256: dg(digest)}
	}
	made, proven := "backup-recovery", files.PurposeRecoveryProven
	births := []*files.BirthLine{line("A", made, 'a'), line("A", proven, 'a'), line("B", made, 'b'), line("B", proven, 'b')}
	p, r := read(certificatePlanDoc(), certificateRecordDoc())
	if err := files.CheckCompanyProven(p, r, births); err != nil {
		t.Errorf("a certificate root: %v", err)
	}
	wantWords(t, "a primary in the journal", files.CheckCompanyProven(p, r, append(births, line("A", "openpgp-primary", 'c'))), "the root is a certificate root")
	bothPlan, bothRecord := read(companyPlanDoc(), companyRecordDoc())
	wantWords(t, "a plan of both halves", files.CheckCompanyProven(bothPlan, r, births), "does not agree with the plan")
	wantWords(t, "a record of both halves", files.CheckCompanyProven(p, bothRecord, births), "does not agree with the plan")
}
