package files_test

import (
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

func sealedRef(card string, c byte) map[string]any {
	return ref(files.SealedCardPath(card, dg(c)), c)
}

func setupPlanDoc() map[string]any {
	return map[string]any{
		"version":  1,
		"ceremony": "20261114T100000Z-apply",
		"command":  "apply",
		"applies":  []any{map[string]any{"change": "set-card-secret", "object": "cards/daily"}},
		"card_setup": map[string]any{
			"card": "daily", "serial": "123", "generation": 1,
			"secrets": []any{"openpgp-admin-pin"},
		},
	}
}

func setupRecordDoc() map[string]any {
	m := applyDoc()
	m["applied"] = []any{map[string]any{"change": "set-card-secret", "object": "cards/daily"}}
	m["artifacts"] = []any{sealedRef("daily", 'a')}
	return m
}

func TestThePlanOfASetUpIsReadAndWritten(t *testing.T) {
	for name, edit := range map[string]func(map[string]any){
		"a first set-up":     nil,
		"a finishing run":    setIn("card_setup", "finishes", sealedRef("daily", 'a')),
		"with what is left":  set("leaves_out", []any{"a birth"}),
		"a later generation": setIn("card_setup", "generation", 7),
	} {
		p, err := files.ReadPlan(encode(t, setupPlanDoc(), edit))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if p.TrustSequence != nil || p.CardSetup == nil || p.CardSetup.Card != "daily" {
			t.Errorf("%s: %+v", name, p)
		}
		b, err := p.Canonical()
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if _, err := files.ReadPlan(b); err != nil {
			t.Errorf("%s: the written plan is refused: %v\n%s", name, err, b)
		}
	}
}

func TestThePlanOfASetUpRefuses(t *testing.T) {
	change := func(c, o string) map[string]any { return map[string]any{"change": c, "object": o} }
	cases := map[string]func(map[string]any){
		"trust_sequence":   set("trust_sequence", 1),
		"trust_sequence 0": set("trust_sequence", 0),
		"base_sequence":    set("base_sequence", 1),
		"root":             set("root", map[string]any{"label": "A"}),
		"an empty root":    set("root", map[string]any{}),
		"root_reason":      set("root_reason", "x"),
		"signatures":       set("signatures", []any{}),
		"births":           set("births", []any{}),
		"touches":          set("touches", 0),
		"requests":         set("requests", []any{}),
		"adoption":         set("adoption", map[string]any{}),
		"bindings":         set("bindings", map[string]any{}),
		"encryption_key":   set("encryption_key", makePlanDoc()["encryption_key"]),
		"card_load":        set("card_load", loadPlanDoc()["card_load"]),
		"no card_setup":    without("card_setup"),
		"no applies":       without("applies"),
		"another change":   set("applies", []any{change("adopt", "cards/daily")}),
		"another card":     set("applies", []any{change("set-card-secret", "cards/other")}),
		"not a card":       set("applies", []any{change("set-card-secret", "daily")}),
		"two changes":      set("applies", []any{change("set-card-secret", "cards/daily"), change("adopt", "openpgp/A")}),
		"a bad card name": func(m map[string]any) {
			setIn("card_setup", "card", "Daily")(m)
			set("applies", []any{change("set-card-secret", "cards/Daily")})(m)
		},
		"a bad serial":       setIn("card_setup", "serial", "12a"),
		"no serial":          func(m map[string]any) { delete(m["card_setup"].(map[string]any), "serial") },
		"generation 0":       setIn("card_setup", "generation", 0),
		"generation too big": setIn("card_setup", "generation", files.MaxGeneration+1),
		"no secrets":         setIn("card_setup", "secrets", []any{}),
		"another secret":     setIn("card_setup", "secrets", []any{"piv-puk"}),
		"a secret twice":     setIn("card_setup", "secrets", []any{"openpgp-admin-pin", "openpgp-admin-pin"}),
		"an unknown member":  setIn("card_setup", "pin", "x"),
		"finishes empty":     setIn("card_setup", "finishes", map[string]any{}),
		"finishes another":   setIn("card_setup", "finishes", sealedRef("other", 'a')),
		"finishes unfit":     setIn("card_setup", "finishes", ref(files.SealedCardPath("daily", dg('a')), 'b')),
	}
	for name, edit := range cases {
		if _, err := files.ReadPlan(encode(t, setupPlanDoc(), edit)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A plan of another kind with card_setup is refused.
	other := setupPlanDoc()["card_setup"]
	if _, err := files.ReadPlan(encode(t, planDoc(), set("card_setup", other))); err == nil {
		t.Error("card_setup in a plan of another kind is accepted")
	}
	if _, err := files.ReadPlan(encode(t, planDoc(), without("trust_sequence"))); err == nil {
		t.Error("a plan of another kind with no trust_sequence is accepted")
	}
}

func TestTheRecordOfASetUp(t *testing.T) {
	r, err := files.ReadRecord(encode(t, setupRecordDoc(), nil))
	if err != nil {
		t.Fatal(err)
	}
	if name, ok := r.SetupCard(); !ok || name != "daily" {
		t.Errorf("SetupCard = %q, %v", name, ok)
	}
	for name, edit := range map[string]func(map[string]any){
		"root":              set("root", map[string]any{"label": "A"}),
		"root_reason":       set("root_reason", "x"),
		"trust_sequence":    set("trust_sequence", 0),
		"signatures":        set("signatures", []any{}),
		"requests":          set("requests", []any{}),
		"revocations":       set("revocations", []any{}),
		"births_sha256":     set("births_sha256", dg('b')),
		"signatures_sha256": set("signatures_sha256", dg('b')),
		"two changes": set("applied", []any{
			map[string]any{"change": "set-card-secret", "object": "cards/daily"},
			map[string]any{"change": "adopt", "object": "openpgp/A"},
		}),
		"not a card":      set("applied", []any{map[string]any{"change": "set-card-secret", "object": "daily"}}),
		"an extra member": set("applied", []any{map[string]any{"change": "set-card-secret", "object": "cards/daily", "x": 1}}),
	} {
		if _, err := files.ReadRecord(encode(t, setupRecordDoc(), edit)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestTheAttemptOfASetUpNamesNoRoot(t *testing.T) {
	if files.CheckSetupAttempt(&files.Attempt{}) != nil || files.CheckSetupAttempt(&files.Attempt{Root: "root-a"}) == nil {
		t.Error("an attempt of a set-up names no root")
	}
}

func TestSealedCardPaths(t *testing.T) {
	path := files.SealedCardPath("day-card", dg('a'))
	if path != "sealed/cards/day-card-aaaaaaaa.age" {
		t.Fatal(path)
	}
	if name, eight, ok := files.ParseSealedCardPath(path); !ok || name != "day-card" || eight != "aaaaaaaa" {
		t.Errorf("%q %q %v", name, eight, ok)
	}
	for _, p := range []string{
		"", "sealed/cards/x.age", "sealed/cards/x-aaaaaaa.age", "sealed/cards/x-AAAAAAAA.age", "sealed/cards/X-aaaaaaaa.age",
		"sealed/cards/-aaaaaaaa.age", "sealed/cards/x-aaaaaaaa", "sealed/x-aaaaaaaa.age", "sealed/cards/d/x-aaaaaaaa.age",
	} {
		if _, _, ok := files.ParseSealedCardPath(p); ok {
			t.Errorf("%q is read", p)
		}
	}
}
