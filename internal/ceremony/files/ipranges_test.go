package files_test

import (
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// The ranges of addresses in a plan and in a record have one written form. Those of a plain request are the person's and are
// held to the whole rule (pki.CheckIPRanges). Those of a request with a proof are the request's own, so only each range is.
func TestTheRangesOfAPlanAndOfARecordHaveOneForm(t *testing.T) {
	refused := map[string][]any{
		"host bits":            {"192.0.2.1/24"},
		"capitals":             {"2001:DB8::/32"},
		"a long form":          {"2001:0db8::/32"},
		"IPv4 written as IPv6": {"::ffff:192.0.2.0/120"},
		"no length":            {"192.0.2.0"},
		"an empty text":        {""},
	}
	refusedOfAPerson := map[string][]any{
		"every address":    {"0.0.0.0/0"},
		"out of order":     {"2001:db8::/32", "192.0.2.0/24"},
		"inside another":   {"192.0.2.0/24", "192.0.2.0/25"},
		"the same twice":   {"192.0.2.0/24", "192.0.2.0/24"},
		"every IPv6 range": {"::/0"},
	}
	ranged := func(ranges []any) func(map[string]any) {
		return func(doc map[string]any) {
			in := doc["intermediate"].(map[string]any)
			delete(in, "excludes_every_ip")
			in["permitted_ip_ranges"] = ranges
		}
	}
	recorded := func(ranges []any) func(map[string]any) {
		return func(m map[string]any) {
			q := m["requests"].([]any)[0].(map[string]any)
			q["policy"].(map[string]any)["delegation"].(map[string]any)["permitted_ip_ranges"] = ranges
		}
	}
	good := []any{"192.0.2.0/24", "2001:db8::/32"}
	for kind, docs := range map[string]struct {
		plan, record map[string]any
	}{
		"plain": {plainPlanDoc(), plainRecordDoc("typed")},
		"proof": {intermediatePlanDoc(), intermediateRecordDoc("typed")},
	} {
		if _, err := files.ReadPlan(encode(t, docs.plan, ranged(good))); err != nil {
			t.Errorf("%s: a plan with ranges: %v", kind, err)
		}
		if _, err := files.ReadRecord(encode(t, docs.record, recorded(good))); err != nil {
			t.Errorf("%s: a record with ranges: %v", kind, err)
		}
	}
	check := func(kind, name string, plan, record map[string]any, ranges []any, want bool) {
		_, err := files.ReadPlan(encode(t, plan, ranged(ranges)))
		if want {
			if err == nil {
				t.Errorf("%s, %s: the plan was read", kind, name)
			} else {
				wantMember(t, err, "intermediate.permitted_ip_ranges")
			}
		} else if err != nil {
			t.Errorf("%s, %s: the plan: %v", kind, name, err)
		}
		_, err = files.ReadRecord(encode(t, record, recorded(ranges)))
		if want {
			if err == nil {
				t.Errorf("%s, %s: the record was read", kind, name)
			} else {
				wantMember(t, err, "requests[0].policy.delegation.permitted_ip_ranges")
			}
		} else if err != nil {
			t.Errorf("%s, %s: the record: %v", kind, name, err)
		}
	}
	for name, ranges := range refused {
		check("plain", name, plainPlanDoc(), plainRecordDoc("typed"), ranges, true)
		check("proof", name, intermediatePlanDoc(), intermediateRecordDoc("typed"), ranges, true)
	}
	for name, ranges := range refusedOfAPerson {
		check("plain", name, plainPlanDoc(), plainRecordDoc("typed"), ranges, true)
		check("proof", name, intermediatePlanDoc(), intermediateRecordDoc("typed"), ranges, false)
	}
}
