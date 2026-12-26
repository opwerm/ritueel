package files_test

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/wanted"
)

func companyRoot() *files.RootJSON {
	return &files.RootJSON{
		Version: 1, Label: "A", Store: files.StorePIV, Test: true, CreatedAt: "2026-11-14T10:00:00Z",
		X509SPKISHA256: dg('d'), OpenPGPFingerprint: strings.Repeat("ab", 20), OpenPGPCreated: "2026-11-14T10:00:00Z",
		Revocations: map[string]string{"compromised": dg('a'), "superseded": dg('b')}, RemovalSHA256: dg('e'),
		StoreRef: &files.StoreRef{Serial: "1234567", Row: 3},
	}
}

const companyText = `{"created_at":"2026-11-14T10:00:00Z","label":"A","openpgp_created":"2026-11-14T10:00:00Z","openpgp_fingerprint":"abababababababababababababababababababab",` +
	`"removal_sha256":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",` +
	`"revocations":{"compromised":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","superseded":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},` +
	`"store":"piv","store_ref":{"row":3,"serial":"1234567"},"test":true,"version":1,"x509_spki_sha256":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"}`

func TestTheRootFileOfACompanyKeyOnACard(t *testing.T) {
	files.BornCardKeysForTest(t)
	b, err := companyRoot().Canonical()
	if err != nil || string(b) != companyText {
		t.Fatalf("Canonical = %s, %v", b, err)
	}
	r, err := files.ReadRootJSON(b)
	if err != nil || !reflect.DeepEqual(r, companyRoot()) || !r.CompanyOnCard() || r.Born() {
		t.Fatalf("read back %+v, %v", r, err)
	}
	if files.BornAttestationPaths(r) != nil {
		t.Error("a company key has the files of a person's key")
	}
	for name, c := range map[string]struct {
		change func(r *files.RootJSON)
		member string
	}{
		"another store":           {func(r *files.RootJSON) { r.Store = files.StoreSoftware }, "store"},
		"no pin":                  {func(r *files.RootJSON) { r.X509SPKISHA256 = "" }, "x509_spki_sha256"},
		"no primary":              {func(r *files.RootJSON) { r.OpenPGPFingerprint, r.OpenPGPCreated, r.Revocations = "", "", nil }, "openpgp_fingerprint"},
		"no removal":              {func(r *files.RootJSON) { r.RemovalSHA256 = "" }, "removal_sha256"},
		"adopted":                 {func(r *files.RootJSON) { r.Adopted = true }, "adopted"},
		"a serial that is a word": {func(r *files.RootJSON) { r.StoreRef.Serial = "abc" }, "store_ref.serial"},
		"row 2":                   {func(r *files.RootJSON) { r.StoreRef.Row = 2 }, "store_ref.row"},
		"row 7":                   {func(r *files.RootJSON) { r.StoreRef.Row = 7 }, "store_ref.row"},
		"a person's members": {func(r *files.RootJSON) {
			r.VouchedBy, r.Vouches = "B", &files.Vouches{OpenPGPSHA256: dg('c')}
		}, "x509_spki_sha256"},
	} {
		r := companyRoot()
		c.change(r)
		if b, err := r.Canonical(); err == nil || b != nil || !strings.Contains(err.Error(), c.member) {
			t.Errorf("%s: err = %v, want a fault of %s", name, err, c.member)
		}
	}
}

func TestTheRootFileOfACompanyKeyIsRefusedWithTheSwitchOff(t *testing.T) {
	if _, err := files.ReadRootJSON([]byte(companyText)); err == nil || !strings.Contains(err.Error(), "unknown member") {
		t.Errorf("read: %v, want an unknown member", err)
	}
	if r := companyRoot(); r.CompanyOnCard() || files.CompanyAttestationPaths(r, true) != nil || files.CheckCompanyArtifacts(r, nil) != nil {
		t.Error("a company key on a card with the switch off")
	}
}

func TestTheAttestationFilesOfACompanyKey(t *testing.T) {
	files.BornCardKeysForTest(t)
	r := companyRoot()
	dir := "roots/A/attestation/"
	with := []string{dir + "slot-86.pem", dir + "slot-87.pem", dir + "slot-89.pem", dir + "card.pem", dir + "result.json"}
	without := []string{dir + "slot-86.pem", dir + "slot-87.pem", dir + "card.pem", dir + "result.json"}
	if got := files.CompanyAttestationPaths(r, true); !slices.Equal(got, with) {
		t.Errorf("with recovery: %v", got)
	}
	if got := files.CompanyAttestationPaths(r, false); !slices.Equal(got, without) {
		t.Errorf("without recovery: %v", got)
	}
	refs := func(paths ...string) (out []files.FileRef) {
		for _, p := range paths {
			out = append(out, files.FileRef{Path: p})
		}
		return out
	}
	recovery := "roots/A/recovery.pub.pem"
	for name, c := range map[string]struct {
		artifacts []files.FileRef
		ok        bool
	}{
		"with":                         {refs(append(with, recovery)...), true},
		"without":                      {refs(without...), true},
		"a recovery file, no slot":     {refs(append(without, recovery)...), false},
		"a recovery slot, no file":     {refs(with...), false},
		"a slot of a key is not there": {refs(without[1:]...), false},
		"the card is not there":        {refs(without[0], without[1], without[3]), false},
	} {
		if err := files.CheckCompanyArtifacts(r, c.artifacts); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// companyKeyDoc is what a plan says of one label, as JSON.
func companyKeyDoc(label, card, serial, certificate string) map[string]any {
	return map[string]any{
		"label": label, "card": card, "serial": serial, "row": 3,
		"slots":              map[string]any{"x509_root": "86", "openpgp_primary": "87", "backup_recovery": "89"},
		"certificate_serial": certificate,
		"needs":              map[string]any{"pin_tries": 3, "pin": "not-factory", "firmware": "5.7.4", "row": "empty", "management_key": "from-answer"},
		"card_steps": []any{"check-management-key", "write-placeholder", "make-key", "write-placeholder", "make-key",
			"write-placeholder", "make-key", "prove-recovery-key"},
		"answer":  ref("requests/card-secrets-"+card+"/card-secrets-"+card+".card-secrets.age", '5'),
		"request": ref("requests/card-secrets-"+card+"/card-secrets-"+card+".card-secrets.json", '6'),
	}
}

func companyPlanDoc() map[string]any {
	change := func(l string) any { return map[string]any{"change": "make-company-key", "object": l} }
	return map[string]any{
		"version": 1, "ceremony": "20261114T100000Z-apply", "command": "apply", "trust_sequence": 1,
		"applies": []any{change("A"), change("B")},
		"company_birth": map[string]any{
			"keys":    []any{companyKeyDoc("A", "root-1", "1234567", "1a"), companyKeyDoc("B", "root-2", "7654321", "2b")},
			"reasons": []any{"compromised", "superseded"}, "writes": []any{"roots/A/root.json"}, "outside_files": []any{"*.removal.jws"},
		},
	}
}

// inKey changes what the plan says of the label at i.
func inKey(i int, edit func(k map[string]any)) func(map[string]any) {
	return func(m map[string]any) { edit(m["company_birth"].(map[string]any)["keys"].([]any)[i].(map[string]any)) }
}

func TestThePlanOfACompanyBirth(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(true))
	p, err := files.ReadPlan(encode(t, companyPlanDoc(), nil))
	if err != nil {
		t.Fatal(err)
	}
	k := p.CompanyBirth.Keys[1]
	if k.Slots != (files.CompanySlots{X509Root: "86", OpenPGPPrimary: "87", BackupRecovery: "89"}) || k.Needs != files.NeedsOfCompanyKey() ||
		!slices.Equal(k.CardSteps, files.StepsOfCompanyKey(0, true)) {
		t.Errorf("read %+v", k)
	}
	half := inKey(0, func(k map[string]any) {
		k["half_born"] = map[string]any{"openpgp_primary": map[string]any{"ceremony": "20261101T100000Z-apply", "label": "C"}}
		k["card_steps"] = []any{"check-management-key", "delete-half-born-key", "write-placeholder", "make-key", "write-placeholder",
			"make-key", "write-placeholder", "make-key", "prove-recovery-key"}
	})
	if _, err := files.ReadPlan(encode(t, companyPlanDoc(), half)); err != nil {
		t.Errorf("with a half-born key: %v", err)
	}
	change := func(word, object string) map[string]any { return map[string]any{"change": word, "object": object} }
	in := func(member string, v any) func(map[string]any) {
		return inKey(1, func(k map[string]any) { k[member] = v })
	}
	for name, c := range map[string]struct {
		edit   func(map[string]any)
		member string
	}{
		"no member":                    {without("company_birth"), "company_birth"},
		"one change":                   {set("applies", []any{change("make-company-key", "A")}), "applies"},
		"labels out of order":          {set("applies", []any{change("make-company-key", "B"), change("make-company-key", "A")}), "applies"},
		"a change of a person":         {set("applies", []any{change("make-company-key", "A"), change("make-main-key", "openpgp/B")}), "applies"},
		"the member of a person":       {set("main_key_birth", map[string]any{}), "main_key_birth"},
		"a root":                       {set("root", map[string]any{"label": "A"}), "root"},
		"no trust sequence":            {without("trust_sequence"), "trust_sequence"},
		"row 2":                        {in("row", 2), "keys.row:"},
		"a slot of another row":        {in("slots", map[string]any{"x509_root": "82", "openpgp_primary": "87", "backup_recovery": "89"}), "slots"},
		"a slot for another purpose":   {in("slots", map[string]any{"x509_root": "86", "openpgp_primary": "87", "backup_recovery": "88"}), "slots"},
		"one card twice":               {in("serial", "1234567"), "company_birth.keys:"},
		"one certificate serial twice": {in("certificate_serial", "1a"), "company_birth.keys:"},
		"a serial with a zero":         {in("certificate_serial", "0a"), "certificate_serial"},
		"other needs":                  {in("needs", map[string]any{"pin_tries": 1}), "needs"},
		"other steps":                  {in("card_steps", []any{"make-key"}), "card_steps"},
		"another request":              {in("request", ref("requests/x/x.card-secrets.json", '6')), "request"},
		"other reasons": {func(m map[string]any) {
			m["company_birth"].(map[string]any)["reasons"] = []any{"compromised"}
		}, "reasons"},
		"recovery for one label": {inKey(1, func(k map[string]any) {
			k["slots"] = map[string]any{"x509_root": "86", "openpgp_primary": "87"}
			k["card_steps"] = []any{"check-management-key", "write-placeholder", "make-key", "write-placeholder", "make-key"}
		}), "company_birth.keys:"},
		"a half-born key with no ceremony": {inKey(1, func(k map[string]any) {
			k["half_born"] = map[string]any{"x509_root": map[string]any{"label": "C"}}
			k["card_steps"] = []any{"check-management-key", "delete-half-born-key", "write-placeholder", "make-key", "write-placeholder",
				"make-key", "write-placeholder", "make-key", "prove-recovery-key"}
		}), "half_born.ceremony"},
	} {
		if _, err := files.ReadPlan(encode(t, companyPlanDoc(), c.edit)); err == nil || !strings.Contains(err.Error(), c.member) {
			t.Errorf("%s: err = %v, want a fault of %s", name, err, c.member)
		}
	}
	answer := encode(t, companyPlanDoc(), set("card_secrets_answer", map[string]any{}))
	if _, err := files.ReadPlan(answer); err == nil {
		t.Error("a birth with the member of an answer was taken")
	}
}

func TestThePlanOfACompanyBirthIsRefusedWithTheSwitchOff(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(false))
	if _, err := files.ReadPlan(encode(t, companyPlanDoc(), nil)); err == nil || !strings.Contains(err.Error(), "unknown member") {
		t.Errorf("read: %v, want an unknown member", err)
	}
}

func TestAnAttemptOfACompanyBirthNamesNoRoot(t *testing.T) {
	birth := &files.Plan{CompanyBirth: &files.CompanyBirthPlan{}}
	if err := files.CheckBirthAttempt(&files.Attempt{Root: "A"}, birth); err == nil {
		t.Error("an attempt of a company's birth that names a root was taken")
	}
	if err := files.CheckBirthAttempt(&files.Attempt{}, birth); err != nil {
		t.Errorf("an attempt with no root: %v", err)
	}
}

func companyRecordDoc() map[string]any {
	m := applyDoc()
	m["applied"] = []any{map[string]any{"change": "make-company-key", "object": "A"}, map[string]any{"change": "make-company-key", "object": "B"}}
	m["artifacts"] = []any{ref("roots/A/recovery.pub.pem", '5'), ref("roots/A/root.json", '6'), ref("roots/B/recovery.pub.pem", '7'),
		ref("roots/B/root.json", '8')}
	m["trust_sequence"], m["births_sha256"], m["signatures_sha256"] = 1, dg('a'), dg('b')
	return m
}

func TestTheRecordOfACompanyBirth(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(true))
	if _, err := files.ReadRecord(encode(t, companyRecordDoc(), nil)); err != nil {
		t.Fatal(err)
	}
	artifacts := companyRecordDoc()["artifacts"].([]any)
	declined := func(m map[string]any) {
		m["outcome"] = "declined"
		without("births_sha256", "signatures_sha256")(m)
	}
	for name, c := range map[string]struct {
		edit   func(map[string]any)
		member string
	}{
		"one label":                      {set("applied", []any{map[string]any{"change": "make-company-key", "object": "A"}}), "applied"},
		"a root file missing":            {set("artifacts", artifacts[:3]), "artifacts"},
		"a root file of another":         {set("artifacts", append(slices.Clone(artifacts), ref("roots/C/root.json", '9'))), "artifacts"},
		"a recovery file of one":         {set("artifacts", artifacts[1:]), "artifacts"},
		"no trust sequence":              {without("trust_sequence"), "trust_sequence"},
		"no digest of the births":        {without("births_sha256"), "births_sha256"},
		"no digest of the signatures":    {without("signatures_sha256"), "signatures_sha256"},
		"a root that signs":              {set("root", map[string]any{"label": "A"}), "root"},
		"a ceremony that was not ended":  {declined, "applied"},
		"an overlap, as a person's have": {set("overlap_until", "2027-05-26"), "overlap_until"},
	} {
		if _, err := files.ReadRecord(encode(t, companyRecordDoc(), c.edit)); err == nil || !strings.Contains(err.Error(), c.member) {
			t.Errorf("%s: err = %v, want a fault of %s", name, err, c.member)
		}
	}
}

func TestACompanyBirthNeedsTheProofOfItsRecoveryKeys(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(true))
	r, err := files.ReadRecord(encode(t, companyRecordDoc(), nil))
	if err != nil {
		t.Fatal(err)
	}
	line := func(label, purpose string, digest byte) *files.BirthLine {
		return &files.BirthLine{At: "2026-11-14T10:00:00Z", Label: label, Purpose: purpose, Store: "piv", Place: label + "/89", PublicKeySHA256: dg(digest)}
	}
	made, proven := "backup-recovery", files.PurposeRecoveryProven
	whole := []*files.BirthLine{line("B", made, 'b'), line("B", proven, 'b'), line("A", made, 'a'), line("A", proven, 'a')}
	if _, err := whole[1].Canonical(); err != nil {
		t.Errorf("the line of the proof: %v", err)
	}
	if err := files.CheckCompanyProven(r, whole); err != nil {
		t.Errorf("both proven: %v", err)
	}
	for name, lines := range map[string][]*files.BirthLine{
		"no line at all":         nil,
		"one label is missing":   whole[:2],
		"a key that is not said": whole[:3],
		"another key":            {whole[0], whole[1], whole[2], line("A", proven, 'c')},
		"proven before the key":  {whole[0], whole[1], whole[3], whole[2]},
	} {
		if err := files.CheckCompanyProven(r, lines); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	bare := *r
	bare.Artifacts = []files.FileRef{r.Artifacts[1], r.Artifacts[3]}
	if err := files.CheckCompanyProven(&bare, nil); err != nil {
		t.Errorf("a birth with no recovery keys: %v", err)
	}
	if err := files.CheckCompanyProven(&bare, whole); err == nil {
		t.Error("recovery keys that the record does not list were taken")
	}
	if err := files.CheckCompanyProven(&files.Record{}, nil); err != nil {
		t.Errorf("another record: %v", err)
	}
}
