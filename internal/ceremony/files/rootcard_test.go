package files_test

import (
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/wanted"
)

func rootCardPlanDoc() map[string]any {
	return map[string]any{
		"version":  1,
		"ceremony": "20261114T100000Z-apply",
		"command":  "apply",
		"applies":  []any{map[string]any{"change": "adopt-card", "object": "cards/root-a"}},
		"card_adoption": map[string]any{
			"card": "root-a", "serial": "123", "generation": 1, "row": 2, "writes": "sealed/cards/root-a-*.age",
			"needs": map[string]any{"puk_tries": 3, "pin": "not-factory", "firmware": "5.7.4", "empty_slots": []any{"82", "83", "84", "85"}},
		},
	}
}

func rootCardRecordDoc() map[string]any {
	m := applyDoc()
	m["applied"] = []any{map[string]any{"change": "adopt-card", "object": "cards/root-a"}}
	m["artifacts"] = []any{sealedRef("root-a", 'a')}
	m["card_adoption"] = map[string]any{"card": "root-a", "serial": "123", "firmware": "5.7.4", "generation": 1, "row": 2}
	for _, name := range []string{"root", "root_reason", "trust_sequence", "births_sha256", "signatures_sha256", "signatures", "requests", "revocations"} {
		delete(m, name)
	}
	return m
}

func TestThePlanOfARootCardRefuses(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(true))
	if _, err := files.ReadPlan(encode(t, rootCardPlanDoc(), nil)); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(map[string]any){
		"trust_sequence":   set("trust_sequence", 1),
		"card_setup":       set("card_setup", setupPlanDoc()["card_setup"]),
		"no card_adoption": without("card_adoption"),
		"another card":     set("applies", []any{map[string]any{"change": "adopt-card", "object": "cards/root-b"}}),
		"a bad serial":     setIn("card_adoption", "serial", "12a"),
		"a leading zero":   setIn("card_adoption", "serial", "0101"),
		"generation 0":     setIn("card_adoption", "generation", 0),
		"row 1":            setIn("card_adoption", "row", 1),
		"row 7":            setIn("card_adoption", "row", 7),
		"other slots":      setIn("card_adoption", "row", 3),
		"no writes":        setIn("card_adoption", "writes", "sealed/cards/root-b-*.age"),
		"writes and finishes": func(m map[string]any) {
			setIn("card_adoption", "finishes", sealedRef("root-a", 'a'))(m)
		},
		"finishes another": func(m map[string]any) {
			delete(m["card_adoption"].(map[string]any), "writes")
			setIn("card_adoption", "finishes", sealedRef("root-b", 'a'))(m)
		},
	}
	for name, edit := range cases {
		if _, err := files.ReadPlan(encode(t, rootCardPlanDoc(), edit)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A plan of another kind with card_adoption is refused.
	if _, err := files.ReadPlan(encode(t, setupPlanDoc(), set("card_adoption", rootCardPlanDoc()["card_adoption"]))); err == nil {
		t.Error("card_adoption in the plan of a set-up is accepted")
	}
}

func TestTheRecordOfARootCard(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(true))
	r, err := files.ReadRecord(encode(t, rootCardRecordDoc(), nil))
	if err != nil {
		t.Fatal(err)
	}
	if name, ok := r.AdoptedCard(); !ok || name != "root-a" {
		t.Errorf("AdoptedCard = %q, %v", name, ok)
	}
	for name, edit := range map[string]func(map[string]any){
		"root":             set("root", map[string]any{"label": "A"}),
		"trust_sequence":   set("trust_sequence", 1),
		"signatures":       set("signatures", []any{}),
		"no card_adoption": without("card_adoption"),
		"another card":     setIn("card_adoption", "card", "root-b"),
		"old firmware":     setIn("card_adoption", "firmware", "5.7.3"),
		"no firmware":      setIn("card_adoption", "firmware", "5.7"),
		"row 1":            setIn("card_adoption", "row", 1),
		"generation 0":     setIn("card_adoption", "generation", 0),
		"a leading zero":   setIn("card_adoption", "serial", "0101"),
	} {
		if _, err := files.ReadRecord(encode(t, rootCardRecordDoc(), edit)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestARootCardIsNotReadWithTheSwitchOff(t *testing.T) {
	for name, err := range map[string]error{
		"plan":   func() error { _, err := files.ReadPlan(encode(t, rootCardPlanDoc(), nil)); return err }(),
		"record": func() error { _, err := files.ReadRecord(encode(t, rootCardRecordDoc(), nil)); return err }(),
	} {
		if err == nil || !strings.Contains(err.Error(), "card_adoption: unknown member") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestRootCardSlots(t *testing.T) {
	for row, want := range map[int64][]string{1: {"9a", "9c", "9d", "9e"}, 2: {"82", "83", "84", "85"}, 3: {"86", "87", "88", "89"}, 6: {"92", "93", "94", "95"}, 7: nil, 0: nil} {
		if got := files.RootCardSlots(row); !slices.Equal(got, want) {
			t.Errorf("row %d: %v", row, got)
		}
	}
}
