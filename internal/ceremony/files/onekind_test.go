package files_test

import (
	"bytes"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// kindMembers are the members that say of which kind a plan is, each with a value that a plan of its kind can hold.
func kindMembers() map[string]any {
	return map[string]any{
		"adoption": map[string]any{}, "bindings": map[string]any{}, "main_key_birth": map[string]any{"no_earlier_key": true},
		"card_setup": setupPlanDoc()["card_setup"], "encryption_key": makePlanDoc()["encryption_key"], "card_load": loadPlanDoc()["card_load"],
		"card_adoption": rootCardPlanDoc()["card_adoption"], "card_secrets_answer": answerPlanDoc()["card_secrets_answer"],
		"company_birth": certificatePlanDoc()["company_birth"], "cloud_birth": cloudPlan()["cloud_birth"],
		"card_revocation": cardRevocationDoc()["card_revocation"], "renewal": cloudRenewalDoc()["renewal"], "intermediate": intermediatePlanDoc()["intermediate"],
		"subkey_changes": subkeyChangesDoc()["subkey_changes"], "company_add": addPlanDoc()["company_add"], "company_retire": retireDoc()["company_retire"],
		"cloud_signing_key": cloudSigningPlan()["cloud_signing_key"],
	}
}

// Every kind of a plan refuses the member of every other kind, in both versions of the file. An intermediate beside the renewal of the key that signs it
// is one kind.
func TestAPlanIsOfOneKind(t *testing.T) {
	adoption := planDoc()
	adoption["adoption"] = map[string]any{}
	hosts := map[string]map[string]any{
		"an adoption": adoption, "a set-up": setupPlanDoc(), "an encryption key": makePlanDoc(), "a load": loadPlanDoc(), "a root card": rootCardPlanDoc(),
		"an answer": answerPlanDoc(), "a company": companyPlanDoc(), "a certificate root": certificatePlanDoc(), "a cloud root": cloudPlan(),
		"a lost card": cardRevocationDoc(), "a renewal": renewalDoc(), "a renewal of a cloud root": cloudRenewalDoc(), "an intermediate": intermediatePlanDoc(),
		"an intermediate of a cloud root": cloudIntermediateDoc(), "named keys": subkeyChangesDoc(), "added keys": addedKeysDoc(),
		"an added root key": addPlanDoc(), "a root key that ends": retireDoc(),
		"a signing key in the cloud": cloudSigningPlan(),
	}
	for host, doc := range hosts {
		if _, err := files.ReadPlan(canonicalDoc(t, doc, nil)); err != nil {
			t.Errorf("%s: %v", host, err)
		}
		pairs := 0
		for member, value := range kindMembers() {
			if _, own := doc[member]; own {
				continue
			}
			pairs++
			for _, version := range []int{1, 2} {
				both := canonicalDoc(t, doc, func(m map[string]any) { m[member], m["version"] = value, version })
				if _, err := files.ReadPlan(both); err == nil {
					t.Errorf("%s takes the member %s in version %d", host, member, version)
				}
			}
		}
		if pairs < 11 {
			t.Errorf("%s was tried with %d members only", host, pairs)
		}
	}
}

// cloudIntermediateDoc is the plan of a root in the cloud key service that signs an intermediate.
func cloudIntermediateDoc() map[string]any {
	m, signs := cloudRenewalDoc(), intermediatePlanDoc()
	m["applies"] = append([]any{signs["applies"].([]any)[0]}, m["applies"].([]any)...)
	m["inputs"], m["intermediate"] = signs["inputs"], signs["intermediate"]
	return m
}

func TestThePlanOfACloudRootThatSignsAnIntermediate(t *testing.T) {
	data := canonicalDoc(t, cloudIntermediateDoc(), nil)
	p, err := files.ReadPlan(data)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := p.Canonical(); err != nil || !bytes.Equal(again, data) || p.Intermediate == nil || p.Renewal.Cloud == nil || p.LowestVersion() != 2 {
		t.Errorf("written back as %s, %v", again, err)
	}
	for name, c := range map[string]struct {
		edit func(map[string]any)
		says string
	}{
		"no keys":               {func(m map[string]any) { delete(m["renewal"].(map[string]any), "cloud") }, "root.store"},
		"a card beside":         {setIn("renewal", "card", "root-a"), "renewal.cloud: stands beside a root card"},
		"no request":            {without("inputs"), "inputs"},
		"the renewal is absent": {without("renewal"), "renewal"},
	} {
		_, err := files.ReadPlan(canonicalDoc(t, cloudIntermediateDoc(), c.edit))
		wantWords(t, name, err, c.says)
	}
}

// cloudSignedDoc is the record of a root in the cloud key service that signed an intermediate, with its CRL.
func cloudSignedDoc() map[string]any {
	m, signs := cloudRenewedDoc(), intermediateRecordDoc("typed")
	m["applied"] = append([]any{signs["applied"].([]any)[0]}, m["applied"].([]any)...)
	list := m["artifacts"].([]any)
	set := "trust/2-0a1b2c3d/"
	m["artifacts"] = []any{signs["artifacts"].([]any)[0], signs["artifacts"].([]any)[1], list[0], ref(set+"crl-A.pem", '5'), list[1], list[2], list[3]}
	m["requests"] = signs["requests"]
	return m
}

func TestTheRecordOfACloudRootThatSignedAnIntermediate(t *testing.T) {
	data := canonicalDoc(t, cloudSignedDoc(), nil)
	r, err := files.ReadRecord(data)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := r.Canonical(); err != nil || !bytes.Equal(again, data) || r.LowestVersion() != 2 || r.CloudRoot == nil || len(r.Requests) != 1 {
		t.Errorf("written back as %s, %v", again, err)
	}
	// a renewal after it signs the CRL again
	after := cloudSignedDoc()
	after["artifacts"], after["applied"] = after["artifacts"].([]any)[2:], after["applied"].([]any)[1:]
	delete(after, "requests")
	if _, err := files.ReadRecord(canonicalDoc(t, after, nil)); err != nil {
		t.Errorf("a renewal with a CRL: %v", err)
	}
	files := func(edit func(list []any) []any) func(map[string]any) {
		return func(m map[string]any) { m["artifacts"] = edit(m["artifacts"].([]any)) }
	}
	for name, c := range map[string]struct {
		edit func(map[string]any)
		says string
	}{
		"no CRL":               {files(func(l []any) []any { return append(append([]any{}, l[:3]...), l[4:]...) }), "no CRL of the key that signed"},
		"the CRL of another":   {files(func(l []any) []any { l[3] = ref("trust/2-0a1b2c3d/crl-B.pem", '5'); return l }), "no CRL of the key that signed"},
		"no answer":            {files(func(l []any) []any { return l[1:] }), "requests[0].artifacts"},
		"no keyring":           {files(func(l []any) []any { return append(append([]any{}, l[:4]...), l[5:]...) }), "artifacts"},
		"a file more":          {files(func(l []any) []any { return append(l, ref("trust/2-0a1b2c3d/z.pem", '6')) }), "artifacts"},
		"a root.json beside":   {files(func(l []any) []any { return append([]any{ref("roots/A/root.json", '6')}, l...) }), "artifacts"},
		"no request":           {without("requests"), "requests"},
		"no keys":              {without("cloud_root"), "cloud_root: is required"},
		"a reason of a card":   {set("root_reason", "the other card is away"), "root_reason"},
		"a request, no change": {func(m map[string]any) { m["applied"] = m["applied"].([]any)[1:] }, "requests"},
	} {
		wantWords(t, name, readRecordError(t, c.edit), c.says)
	}
}

// The answer to a plain request is one file, so the record of a cloud root that signed one lists one file less.
func TestTheRecordOfACloudRootThatSignedAPlainRequest(t *testing.T) {
	plain := func() map[string]any {
		m := cloudSignedDoc()
		m["requests"] = plainRecordDoc("typed")["requests"]
		m["artifacts"] = append([]any{m["artifacts"].([]any)[0]}, m["artifacts"].([]any)[2:]...)
		return m
	}
	data := canonicalDoc(t, plain(), nil)
	r, err := files.ReadRecord(data)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := r.Canonical(); err != nil || !bytes.Equal(again, data) || r.CloudRoot == nil || !r.Requests[0].Plain {
		t.Errorf("written back as %s, %v", again, err)
	}
	_, err = files.ReadRecord(canonicalDoc(t, plain(), func(m map[string]any) { m["artifacts"] = cloudSignedDoc()["artifacts"] }))
	wantWords(t, "a result beside it", err, "those of the answer that it signed, and no other")

	plan := cloudIntermediateDoc()
	plan["inputs"], plan["intermediate"] = plainPlanDoc()["inputs"], plainPlanDoc()["intermediate"]
	if p, err := files.ReadPlan(canonicalDoc(t, plan, nil)); err != nil || !p.Intermediate.Plain || p.Renewal.Cloud == nil {
		t.Errorf("the plan: %v", err)
	}
}

func readRecordError(t *testing.T, edit func(map[string]any)) error {
	t.Helper()
	_, err := files.ReadRecord(canonicalDoc(t, cloudSignedDoc(), edit))
	return err
}
