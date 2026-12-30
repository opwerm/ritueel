package files_test

import (
	"bytes"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// endedKeysDoc is a plan of the published key that ends the key of a delegation and an encryption key, each with its reason.
func endedKeysDoc() map[string]any {
	doc := cardRevocationDoc()
	was := doc["card_revocation"].(map[string]any)
	delete(doc, "card_revocation")
	doc["version"] = 2
	doc["root"] = map[string]any{"label": "B", "store": "piv", "openpgp": was["fingerprint"]}
	doc["ended_keys"] = map[string]any{
		"label": "B", "fingerprint": was["fingerprint"], "published": was["published"], "certificate_sha256": was["certificate_sha256"],
		"root_card": was["root_card"], "writes": was["writes"], "leaves_without": []any{"encrypt"},
		"subkeys": []any{
			map[string]any{"fingerprint": strings.Repeat("1", 40), "reason": "compromised", "capabilities": []any{"sign"}, "delegation": "work", "card": "day"},
			map[string]any{"fingerprint": strings.Repeat("2", 40), "reason": "superseded", "capabilities": []any{"encrypt"}},
		},
	}
	return doc
}

func TestThePlanOfEndedKeysIsHeldToItsShape(t *testing.T) {
	data := canonicalDoc(t, endedKeysDoc(), nil)
	p, err := files.ReadPlan(data)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := p.Canonical(); err != nil || !bytes.Equal(again, data) || p.LowestVersion() != 2 {
		t.Errorf("written back as %s, %v", again, err)
	}
	r := p.RevokesSubkeys()
	if r == nil || r.DayCard != "" || len(r.Subkeys) != 2 || r.Subkeys[0].Reason != "compromised" || r.Subkeys[0].Delegation != "work" || r.Subkeys[1].Reason != "superseded" {
		t.Errorf("the common form: %+v", r)
	}
	at := func(i int, name string, value any) func(map[string]any) {
		return func(m map[string]any) {
			m["ended_keys"].(map[string]any)["subkeys"].([]any)[i].(map[string]any)[name] = value
		}
	}
	entry := func(list, name string, value any) func(map[string]any) {
		return func(m map[string]any) { m[list].([]any)[0].(map[string]any)[name] = value }
	}
	of := func(name string, value any) func(map[string]any) { return setIn("ended_keys", name, value) }
	for name, c := range map[string]struct {
		edit func(map[string]any)
		says string
	}{
		"version 1":                    {set("version", 1), "version"},
		"a label":                      {of("label", "BB"), "ended_keys.label"},
		"a fingerprint":                {of("fingerprint", "x"), "ended_keys.fingerprint"},
		"another published key":        {of("published", strings.Repeat("b", 40)), "ended_keys.root_card"},
		"a certificate digest":         {of("certificate_sha256", "x"), "ended_keys.certificate_sha256"},
		"no root card":                 {func(m map[string]any) { delete(m["ended_keys"].(map[string]any), "root_card") }, "ended_keys.root_card"},
		"no subkeys":                   {of("subkeys", []any{}), "ended_keys.subkeys"},
		"no writes":                    {of("writes", []any{}), "ended_keys.writes"},
		"an unknown member":            {of("card", "7000002"), "card"},
		"no reason":                    {at(0, "reason", ""), "ended_keys.subkeys"},
		"another reason":               {at(0, "reason", "retired"), "ended_keys.subkeys"},
		"another capability":           {at(0, "capabilities", []any{"fly"}), "ended_keys.subkeys"},
		"capabilities out of order":    {at(0, "capabilities", []any{"authenticate", "sign"}), "ended_keys.subkeys"},
		"no capability, as a list":     {at(0, "capabilities", []any{}), "canonical"},
		"a delegation that is no name": {at(0, "delegation", "Work/1"), "ended_keys.subkeys"},
		"a card with no delegation":    {at(1, "card", "day"), "ended_keys.subkeys"},
		"a subkey twice":               {at(1, "fingerprint", strings.Repeat("1", 40)), "signatures"},
		"without what none had":        {of("leaves_without", []any{"authenticate"}), "ended_keys.leaves_without"},
		"without certify":              {of("leaves_without", []any{"certify"}), "ended_keys.leaves_without"},
		"another change":               {entry("applies", "change", "bind-subkey"), "applies"},
		"another object":               {entry("applies", "object", "openpgp/C"), "applies"},
		"another signing key":          {entry("signatures", "key", strings.Repeat("b", 40)), "signatures"},
		"another subject":              {entry("signatures", "subject", strings.Repeat("3", 40)), "signatures"},
		"nothing left out is said":     {set("leaves_out", []any{}), "leaves_out"},
		"no trust set":                 {without("trust_sequence"), "trust_sequence"},
		"no record before it":          {without("last_record_sha256"), "last_record_sha256"},
	} {
		_, err := files.ReadPlan(canonicalDoc(t, endedKeysDoc(), c.edit))
		wantWords(t, name, err, c.says)
	}
}
