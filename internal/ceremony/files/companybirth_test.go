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
		"a serial of zero":        {func(r *files.RootJSON) { r.StoreRef.Serial = "0" }, "store_ref.serial"},
		"a leading zero":          {func(r *files.RootJSON) { r.StoreRef.Serial = "0012345" }, "store_ref.serial"},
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
	recovery, pair := "roots/A/recovery.pub.pem", files.RecoveryPairPath("A")
	for name, c := range map[string]struct {
		artifacts []files.FileRef
		ok        bool
	}{
		"with":                         {refs(append(with, recovery, pair)...), true},
		"without":                      {refs(without...), true},
		"a recovery file, no pair":     {refs(append(with, recovery)...), false},
		"a pair, no recovery file":     {refs(append(with, pair)...), false},
		"a recovery file, no slot":     {refs(append(without, recovery, pair)...), false},
		"a recovery slot, no file":     {refs(with...), false},
		"a slot of a key is not there": {refs(without[1:]...), false},
		"the card is not there":        {refs(without[0], without[1], without[3]), false},
	} {
		if err := files.CheckCompanyArtifacts(r, c.artifacts); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func always() map[string]any { return map[string]any{"pin_policy": "always", "touch_policy": "always"} }

func companyNeeds(firmware string) map[string]any {
	return map[string]any{"pin_tries": 3, "pin": "not-factory", "firmware": firmware, "row": "empty", "management_key": "from-answer",
		"otp": "off", "puk": "proven"}
}

// inBirth changes a member of company_birth.
func inBirth(member string, v any) func(map[string]any) {
	return func(m map[string]any) { m["company_birth"].(map[string]any)[member] = v }
}

// companyKeyDoc is what a plan says of one label, as JSON.
func companyKeyDoc(label, card, serial, certificate string) map[string]any {
	return map[string]any{
		"label": label, "card": card, "serial": serial, "row": 3,
		"slots":              map[string]any{"x509_root": "86", "openpgp_primary": "87", "backup_recovery": "89"},
		"certificate_serial": certificate,
		"certificate_name":   "Example Root " + label,
		"user_id":            "Example Release Root " + label + " <release@example.org>",
		"rules":              map[string]any{"x509_root": always(), "openpgp_primary": always(), "backup_recovery": always()},
		"needs":              companyNeeds("5.7.4"),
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
			"name": "Example", "release_address": "release@example.org", "test": false, "ends": "2029-11-14T10:00:00Z",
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
	if k.Slots != (files.CompanySlots{X509Root: "86", OpenPGPPrimary: "87", BackupRecovery: "89"}) || k.Needs != files.NeedsOfCompanyKey("5.7.0") ||
		!slices.Equal(k.CardSteps, files.StepsOfCompanyKey(0, true)) {
		t.Errorf("read %+v", k)
	}
	newer := func(m map[string]any) {
		for i := range 2 {
			inKey(i, func(k map[string]any) { k["needs"] = companyNeeds("5.8.0") })(m)
		}
	}
	if _, err := files.ReadPlan(encode(t, companyPlanDoc(), newer)); err != nil {
		t.Errorf("a higher firmware: %v", err)
	}
	// The firmware is the higher of the floor of a root card and the policy of the bundle.
	for min, want := range map[string]string{"5.7.0": "5.7.4", "5.7.4": "5.7.4", "5.8.0": "5.8.0", "5.7.10": "5.7.10", "5.7.1000": "5.7.1000", "": "5.7.4"} {
		if got := files.NeedsOfCompanyKey(min).Firmware; got != want {
			t.Errorf("min_firmware %q: %s, want %s", min, got, want)
		}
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
		"no member":               {without("company_birth"), "company_birth"},
		"one change":              {set("applies", []any{change("make-company-key", "A")}), "applies"},
		"labels out of order":     {set("applies", []any{change("make-company-key", "B"), change("make-company-key", "A")}), "applies"},
		"a change of a person":    {set("applies", []any{change("make-company-key", "A"), change("make-main-key", "openpgp/B")}), "applies"},
		"no trust sequence":       {without("trust_sequence"), "trust_sequence"},
		"number 2 with no record": {set("trust_sequence", 2), "last_record_sha256"},
		"two rows": {inKey(1, func(k map[string]any) {
			row := files.RootCardSlots(4)
			k["row"], k["slots"] = 4, map[string]any{"x509_root": row[0], "openpgp_primary": row[1], "backup_recovery": row[3]}
		}), "two rows"},
		"one card by its name": {func(m map[string]any) {
			m["company_birth"].(map[string]any)["keys"].([]any)[1] = companyKeyDoc("B", "root-1", "7654321", "2b")
		}, "names one card"},
		"a half-born key of no label": {halfBorn(map[string]any{"ceremony": "20261101T100000Z-apply", "label": "c"}), "half_born.label"},
		"a half-born key of a short digest": {halfBorn(map[string]any{"ceremony": "20261101T100000Z-apply", "label": "C",
			"public_key_sha256": "abc"}), "half_born.public_key_sha256"},
		"row 2":                        {in("row", 2), "keys.row:"},
		"a slot of another row":        {in("slots", map[string]any{"x509_root": "82", "openpgp_primary": "87", "backup_recovery": "89"}), "slots"},
		"a slot for another purpose":   {in("slots", map[string]any{"x509_root": "86", "openpgp_primary": "87", "backup_recovery": "88"}), "slots"},
		"one card by its serial":       {in("serial", "1234567"), "names one card"},
		"one certificate serial twice": {in("certificate_serial", "1a"), "company_birth.keys:"},
		"a serial with a zero":         {in("certificate_serial", "0a"), "certificate_serial"},
		"other needs":                  {in("needs", map[string]any{"pin_tries": 1}), "needs"},
		"firmware below the floor":     {in("needs", companyNeeds("5.7.3")), "keys.needs:"},
		"two firmwares":                {in("needs", companyNeeds("5.8.0")), "two different things"},
		"a touch rule":                 {in("rules", map[string]any{"x509_root": always(), "openpgp_primary": map[string]any{"pin_policy": "always", "touch_policy": "never"}, "backup_recovery": always()}), "keys.rules:"},
		"a PIN rule":                   {in("rules", map[string]any{"x509_root": always(), "openpgp_primary": always(), "backup_recovery": map[string]any{"pin_policy": "once", "touch_policy": "always"}}), "keys.rules:"},
		"no rule of the recovery key":  {in("rules", map[string]any{"x509_root": always(), "openpgp_primary": always()}), "keys.rules:"},
		"no certificate name":          {in("certificate_name", ""), "certificate_name"},
		"no user ID":                   {in("user_id", ""), "user_id"},
		"no name":                      {inBirth("name", ""), "company_birth.name"},
		"no release address":           {inBirth("release_address", ""), "company_birth.release_address"},
		"no end":                       {inBirth("ends", ""), "company_birth.ends"},
		"other steps":                  {in("card_steps", []any{"make-key"}), "card_steps"},
		"another request":              {in("request", ref("requests/x/x.card-secrets.json", '6')), "request"},
		"other reasons": {func(m map[string]any) {
			m["company_birth"].(map[string]any)["reasons"] = []any{"compromised"}
		}, "reasons"},
		"recovery for one label": {inKey(1, func(k map[string]any) {
			k["slots"] = map[string]any{"x509_root": "86", "openpgp_primary": "87"}
			k["rules"] = map[string]any{"x509_root": always(), "openpgp_primary": always()}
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
	// A second birth after a record, at a number above 1, is read.
	later := func(m map[string]any) { m["trust_sequence"], m["last_record_sha256"] = 2, dg('a') }
	if _, err := files.ReadPlan(encode(t, companyPlanDoc(), later)); err != nil {
		t.Errorf("number 2 after a record: %v", err)
	}
	for _, member := range []string{"root", "root_reason", "requests", "adoption", "bindings", "card_setup", "encryption_key", "card_load",
		"card_adoption", "main_key_birth"} {
		var v any = map[string]any{}
		switch member {
		case "root_reason":
			v = "x"
		case "requests":
			v = []any{}
		}
		want := "plan: member " + member + ": is absent in the plan of a company's birth"
		if _, err := files.ReadPlan(encode(t, companyPlanDoc(), set(member, v))); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", member, err, want)
		}
	}
	// The rules of an answer come first, so they are the ones that refuse its member here.
	answer := encode(t, companyPlanDoc(), set("card_secrets_answer", map[string]any{}))
	if _, err := files.ReadPlan(answer); err == nil || !strings.Contains(err.Error(), "card_secrets_answer") {
		t.Errorf("a birth with the member of an answer: %v", err)
	}
	// And they name the member of a company's birth as one that an answer does not have.
	want := "plan: member company_birth: is absent in the plan of an answer"
	if _, err := files.ReadPlan(encode(t, answerPlanDoc(), set("company_birth", map[string]any{}))); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("an answer with the member of a birth: %v", err)
	}
}

// halfBorn gives the label A one half-born key, with the step that deletes it.
func halfBorn(key map[string]any) func(map[string]any) {
	return inKey(0, func(k map[string]any) {
		k["half_born"] = map[string]any{"x509_root": key}
		k["card_steps"] = []any{"check-management-key", "delete-half-born-key", "write-placeholder", "make-key", "write-placeholder",
			"make-key", "write-placeholder", "make-key", "prove-recovery-key"}
	})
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
	set := "trust/1-0a1b2c3d/"
	m["artifacts"] = []any{ref("roots/A/recovery-pair.json", '9'), ref("roots/A/recovery.pub.pem", '5'), ref("roots/A/root.json", '6'),
		ref("roots/B/recovery-pair.json", '0'), ref("roots/B/recovery.pub.pem", '7'), ref("roots/B/root.json", '8'),
		ref(set+"ca-bundle.pem", '1'), ref(set+"keyring.gpg", '2'), ref(set+"root-list.json", '3'), ref(set+"root-list.jws", '4'),
		ref(files.SoftwarePairPath("A"), 'c')}
	var revoked []any
	for i, label := range []string{"A", "B"} {
		for j, reason := range []string{"root-removal", "compromised", "superseded"} {
			revoked = append(revoked, map[string]any{"label": label, "reason": reason, "sha256": dg("123456789"[3*i+j])})
		}
	}
	m["revocations"] = revoked
	m["trust_sequence"], m["births_sha256"], m["signatures_sha256"] = 1, dg('a'), dg('b')
	return m
}

// The run writes the public halves of the pair in software under the first label, and only with recovery keys.
func TestTheRootFilesOfAPairInSoftware(t *testing.T) {
	slots := files.CompanySlots{X509Root: "86", OpenPGPPrimary: "87", BackupRecovery: "89"}
	b := &files.CompanyBirthPlan{Keys: []files.CompanyKeyPlan{{Label: "A", Slots: slots}, {Label: "B", Slots: slots}}}
	if !b.RootFile("roots/A/recovery-software-pair.json") || b.RootFile("roots/B/recovery-software-pair.json") {
		t.Error("the pair in software belongs under the first label only")
	}
	b.Keys[0].Slots.BackupRecovery, b.Keys[1].Slots.BackupRecovery = "", ""
	if b.RootFile("roots/A/recovery-software-pair.json") {
		t.Error("a birth without recovery keys writes no pair in software")
	}
}

func TestTheRecordOfACompanyBirth(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(true))
	if _, err := files.ReadRecord(encode(t, companyRecordDoc(), nil)); err != nil {
		t.Fatal(err)
	}
	artifacts := companyRecordDoc()["artifacts"].([]any)
	revoked := companyRecordDoc()["revocations"].([]any)
	of := func(label, reason string) any {
		return map[string]any{"label": label, "reason": reason, "sha256": dg('c')}
	}
	declined := func(m map[string]any) {
		m["outcome"] = "declined"
		without("births_sha256", "signatures_sha256", "revocations")(m)
	}
	for name, c := range map[string]struct {
		edit   func(map[string]any)
		member string
	}{
		"one label":                      {set("applied", []any{map[string]any{"change": "make-company-key", "object": "A"}}), "applied"},
		"a root file missing":            {set("artifacts", slices.Delete(slices.Clone(artifacts), 5, 6)), "artifacts: a company"},
		"no trust set":                   {set("artifacts", artifacts[:6]), "four files"},
		"a file of the set missing":      {set("artifacts", artifacts[:9]), "four files"},
		"a file more under trust/":       {set("artifacts", append(slices.Clone(artifacts), ref("trust/1-0a1b2c3d/x", '9'))), "four files"},
		"a set of another number":        {set("trust_sequence", 2), "four files"},
		"no revocations":                 {without("revocations"), "revocations: are not"},
		"a revocation missing":           {set("revocations", revoked[:5]), "revocations: are not"},
		"a revocation of another":        {set("revocations", append(slices.Clone(revoked[:5]), of("C", "superseded"))), "revocations: are not"},
		"one revocation more":            {set("revocations", append(slices.Clone(revoked), of("C", "superseded"))), "revocations: are not"},
		"a root file of another":         {set("artifacts", append(slices.Clone(artifacts), ref("roots/C/root.json", '9'))), "artifacts"},
		"a recovery file of one":         {set("artifacts", artifacts[2:]), "recovery file of one"},
		"pairs without public files":     {set("artifacts", slices.Delete(slices.Delete(slices.Clone(artifacts), 4, 5), 1, 2)), "without the other"},
		"a public file without its pair": {set("artifacts", artifacts[1:]), "without the other"},
		"no pair in software":            {set("artifacts", artifacts[:10]), "pair in software"},
		"a pair under the wrong label":   {set("artifacts", append(slices.Clone(artifacts[:10]), ref(files.SoftwarePairPath("B"), 'c'))), "pair in software"},
		"a pair under both labels":       {set("artifacts", append(slices.Clone(artifacts), ref(files.SoftwarePairPath("B"), 'c'))), "pair in software"},
		"a pair in software, no keys":    {set("artifacts", append(slices.Clone(artifacts[2:3]), append(slices.Clone(artifacts[5:6]), artifacts[6:]...)...)), "pair in software"},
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
	p, err := files.ReadPlan(encode(t, companyPlanDoc(), nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := files.CheckCompanyProven(p, r, whole); err != nil {
		t.Errorf("both proven: %v", err)
	}
	elsewhere := line("A", proven, 'a')
	elsewhere.Place = "A/85"
	for name, lines := range map[string][]*files.BirthLine{
		"no line at all":         nil,
		"one label is missing":   whole[:2],
		"a key that is not said": whole[:3],
		"another key":            {whole[0], whole[1], whole[2], line("A", proven, 'c')},
		"another place":          {whole[0], whole[1], whole[2], elsewhere},
		"proven before the key":  {whole[0], whole[1], whole[3], whole[2]},
	} {
		if err := files.CheckCompanyProven(p, r, lines); err == nil || !strings.Contains(err.Error(), "made and then proven") {
			t.Errorf("%s: %v", name, err)
		}
	}
	bare := *r
	bare.Artifacts = []files.FileRef{r.Artifacts[2], r.Artifacts[5]}
	if err := files.CheckCompanyProven(p, &bare, whole); err == nil || !strings.Contains(err.Error(), "does not list the recovery file") {
		t.Errorf("recovery keys that the record does not list: %v", err)
	}
	if err := files.CheckCompanyProven(p, &bare, nil); err == nil || !strings.Contains(err.Error(), "made and then proven") {
		t.Errorf("no recovery file and no lines, with recovery planned: %v", err)
	}
	// A plan with no recovery keys.
	none := *p.CompanyBirth
	none.Keys = slices.Clone(none.Keys)
	for i := range none.Keys {
		none.Keys[i].Slots.BackupRecovery = ""
	}
	without := &files.Plan{CompanyBirth: &none}
	if err := files.CheckCompanyProven(without, &bare, nil); err != nil {
		t.Errorf("a birth with no recovery keys: %v", err)
	}
	for name, err := range map[string]error{
		"a file":  files.CheckCompanyProven(without, r, nil),
		"a line":  files.CheckCompanyProven(without, &bare, whole[:1]),
		"no plan": files.CheckCompanyProven(&files.Plan{}, r, whole),
	} {
		if err == nil || !strings.Contains(err.Error(), "plan") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := files.CheckCompanyProven(nil, &files.Record{}, nil); err != nil {
		t.Errorf("another record: %v", err)
	}
}
