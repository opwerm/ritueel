package files_test

import (
	"encoding/json"
	"errors"
	"testing"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/files"
)

// firstKeysPlanDoc is a plan of the first two main keys of a person, with every member that ritueel writes.
func firstKeysPlanDoc() map[string]any {
	version, sequence := int64(2), int64(2)
	key := func(label string) files.MainKeyPlan {
		return files.MainKeyPlan{Label: label, UserIDs: []string{}, CardSteps: []string{}}
	}
	p := &files.Plan{Version: version, Ceremony: "20261127T150000Z-apply", Command: "apply", TrustSequence: &sequence,
		Applies: []any{map[string]any{"change": "make-main-key", "object": "openpgp/B"}, map[string]any{"change": "make-main-key", "object": "openpgp/C"}},
		MainKeyBirth: &files.MainKeyBirthPlan{NoEarlierKey: true, Keys: []files.MainKeyPlan{key("B"), key("C")}, Reasons: []string{}, Writes: []string{},
			RevocationFiles: []string{}}}
	data, err := p.Canonical()
	if err != nil {
		panic(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		panic(err)
	}
	return m
}

// A plan has one kind: a plan that holds the member of a second kind is refused, whichever of the two is read first.
func TestAPlanOfTwoKindsIsRefused(t *testing.T) {
	read := func(doc map[string]any) error {
		data, err := canonjson.Canonicalize(encode(t, doc, nil))
		if err != nil {
			t.Fatal(err)
		}
		_, err = files.ReadPlan(data)
		return err
	}
	kinds := []struct {
		member string
		doc    func() map[string]any
	}{
		{"cloud_birth", cloudPlan},
		{"company_add", addPlanDoc},
		{"company_retire", retireDoc},
		{"intermediate", intermediatePlanDoc},
		{"renewal", renewalDoc},
		{"card_revocation", cardRevocationDoc},
		{"card_secrets_answer", answerPlanDoc},
		{"company_birth", companyPlanDoc},
		{"company_birth", certificatePlanDoc},
		{"main_key_birth", firstKeysPlanDoc},
		{"card_adoption", rootCardPlanDoc},
		{"card_setup", setupPlanDoc},
		{"encryption_key", makePlanDoc},
		{"card_load", loadPlanDoc},
	}
	for _, a := range kinds {
		if a.doc()[a.member] == nil {
			t.Fatalf("the plan of the test has no member %s", a.member)
		}
		if err := read(a.doc()); err != nil {
			t.Fatalf("the plan of %s alone: %v", a.member, err)
		}
		for _, b := range kinds {
			// A plan that signs an intermediate holds the renewal of the key that signs it.
			if a.member == b.member || a.member == "intermediate" && b.member == "renewal" {
				continue
			}
			named := false
			for _, version := range []int{1, 2} {
				doc := a.doc()
				doc["version"], doc[b.member] = version, b.doc()[b.member]
				var fe *files.FormatError
				err := read(doc)
				if !errors.As(err, &fe) {
					t.Errorf("a plan of %s with the member %s in version %d: %v", a.member, b.member, version, err)
					continue
				}
				// The version and the canonical form are not what is wrong with it.
				named = named || fe.Member != "version" && fe.Member != "file"
			}
			if !named {
				t.Errorf("a plan of %s with the member %s is refused for its version alone", a.member, b.member)
			}
		}
	}
}
