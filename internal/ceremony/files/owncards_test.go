package files_test

import (
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// A certificate root may prepare its own two root cards (record 0019, rule 3). The plan of its birth then names the sealed
// file of each adoption in the place of a request and an answer, and the cards are in row 2.

// ownPlanDoc is the plan of the birth of a certificate root whose cards it adopted itself.
func ownPlanDoc() map[string]any {
	m := certificatePlanDoc()
	for i := range 2 {
		inKey(i, func(k map[string]any) {
			card := k["card"].(string)
			delete(k, "answer")
			delete(k, "request")
			k["sealed"] = ref("sealed/cards/"+card+"-55555555.age", '5')
			row := files.RootCardSlots(2)
			k["row"], k["slots"] = 2, map[string]any{"x509_root": row[0], "backup_recovery": row[3]}
			k["needs"].(map[string]any)["management_key"] = files.CompanyManagementSealed
		})(m)
	}
	return m
}

func TestThePlanOfABirthOnCardsOfTheBundle(t *testing.T) {
	p, err := files.ReadPlan(encode(t, ownPlanDoc(), nil))
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range p.CompanyBirth.Keys {
		if k.Sealed == nil || k.Answer != nil || k.Request != nil || k.Row != 2 || k.Needs != k.WantedNeeds() {
			t.Errorf("read %+v", k)
		}
	}
	in := func(member string, v any) func(map[string]any) {
		return inKey(1, func(k map[string]any) { k[member] = v })
	}
	for name, c := range map[string]struct {
		edit   func(map[string]any)
		member string
	}{
		"a request beside it":  {in("request", ref("requests/card-secrets-root-2/card-secrets-root-2.card-secrets.json", '6')), "request"},
		"an answer beside it":  {in("answer", ref("requests/card-secrets-root-2/card-secrets-root-2.card-secrets.age", '5')), "answer"},
		"the file of another":  {in("sealed", ref("sealed/cards/root-1-55555555.age", '5')), "sealed"},
		"a file elsewhere":     {in("sealed", ref("sealed/root-2.age", '5')), "sealed"},
		"no digest":            {in("sealed", map[string]any{"path": "sealed/cards/root-2-55555555.age", "sha256": "x"}), "sealed"},
		"a row of an answer":   {in("row", 3), "row"},
		"the needs of another": {in("needs", companyNeeds("5.7.4")), "needs"},
	} {
		_, err := files.ReadPlan(encode(t, ownPlanDoc(), c.edit))
		wantWords(t, name, err, c.member)
	}
	// Only a certificate root prepares its own cards.
	both := inKey(1, func(k map[string]any) {
		delete(k, "answer")
		delete(k, "request")
		k["sealed"] = ref("sealed/cards/root-2-55555555.age", '5')
	})
	_, err = files.ReadPlan(encode(t, companyPlanDoc(), both))
	wantWords(t, "a sealed file in a birth with a GPG key", err, "sealed")
}
