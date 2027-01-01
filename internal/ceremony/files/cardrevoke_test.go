package files_test

import (
	"encoding/json"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// cardRevocationDoc is a plan of the revocation of two subkeys by the published key.
func cardRevocationDoc() map[string]any {
	key, sub1, sub2, digest := strings.Repeat("a", 40), strings.Repeat("1", 40), strings.Repeat("2", 40), strings.Repeat("d", 64)
	sig := func(n int, sub string) map[string]any {
		return map[string]any{"n": n, "kind": "subkey-revocation", "subject": sub, "key": key, "sig_type": 40, "not_before": "2026-12-01T10:00:00Z", "tbs_sha256": digest}
	}
	change := map[string]any{"change": "revoke-subkey", "object": "openpgp/B"}
	return map[string]any{
		"version": 1, "ceremony": "20261201T100000Z-apply", "command": "apply", "last_record_sha256": digest, "trust_sequence": 4,
		"root":    map[string]any{"label": "B", "store": "piv", "openpgp": key, "test": false, "copyable": false},
		"applies": []any{change, change}, "signatures": []any{sig(1, sub1), sig(2, sub2)},
		"card_revocation": map[string]any{
			"card": "7000002", "reason": "compromised", "label": "B", "fingerprint": key, "published": key, "certificate_sha256": digest,
			"root_card": map[string]any{"card": "root-a", "serial": "101", "row": 1, "slot": "82"},
			"subkeys": []any{
				map[string]any{"capability": "sign", "delegation": "work", "fingerprint": sub1},
				map[string]any{"capability": "authenticate", "delegation": "ssh", "fingerprint": sub2},
			},
			"writes": []any{"trust/4-*/" + key + ".asc", "trust/4-*/" + key + ".pgp"},
		},
	}
}

func TestACardRevocationPlanIsHeldToItsShape(t *testing.T) {
	read := func(change func(doc, r map[string]any)) error {
		t.Helper()
		doc := cardRevocationDoc()
		if change != nil {
			change(doc, doc["card_revocation"].(map[string]any))
		}
		data, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		_, err = files.ReadPlan(data)
		return err
	}
	if err := read(nil); err != nil {
		t.Fatalf("the plan itself: %v", err)
	}
	first := func(doc map[string]any, list string) map[string]any { return doc[list].([]any)[0].(map[string]any) }
	member := func(name string, value any) func(_, r map[string]any) {
		return func(_, r map[string]any) { r[name] = value }
	}
	for name, change := range map[string]func(doc, r map[string]any){
		"another reason":           member("reason", "retired"),
		"a card that is no serial": member("card", "day-old"),
		"a label":                  member("label", "BB"),
		"a fingerprint":            member("fingerprint", "x"),
		"a published key":          member("published", "x"),
		"version 1 of another key": member("published", strings.Repeat("b", 40)),
		"a certificate digest":     member("certificate_sha256", "x"),
		"no root card":             func(_, r map[string]any) { delete(r, "root_card") },
		"no subkeys":               member("subkeys", []any{}),
		"no writes":                member("writes", []any{}),
		"an unknown member":        member("more", 1),
		"a capability":             func(_, r map[string]any) { first(r, "subkeys")["capability"] = "encrypt" },
		"a delegation":             func(_, r map[string]any) { first(r, "subkeys")["delegation"] = "" },
		"a subkey twice": func(_, r map[string]any) {
			r["subkeys"].([]any)[1] = r["subkeys"].([]any)[0]
		},
		"another change":      func(doc, _ map[string]any) { first(doc, "applies")["change"] = "bind-subkey" },
		"another object":      func(doc, _ map[string]any) { first(doc, "applies")["object"] = "openpgp/C" },
		"another kind":        func(doc, _ map[string]any) { first(doc, "signatures")["kind"] = "subkey-binding" },
		"another subject":     func(doc, _ map[string]any) { first(doc, "signatures")["subject"] = strings.Repeat("3", 40) },
		"another signing key": func(doc, _ map[string]any) { first(doc, "signatures")["key"] = strings.Repeat("b", 40) },
		"another type":        func(doc, _ map[string]any) { first(doc, "signatures")["sig_type"] = 24 },
		"no digest to sign":   func(doc, _ map[string]any) { delete(first(doc, "signatures"), "tbs_sha256") },
		"one signature short": func(doc, _ map[string]any) { doc["signatures"] = doc["signatures"].([]any)[:1] },
		"a birth":             func(doc, _ map[string]any) { doc["births"] = []any{} },
		"no trust set":        func(doc, _ map[string]any) { delete(doc, "trust_sequence") },
		"no record before it": func(doc, _ map[string]any) { delete(doc, "last_record_sha256") },
	} {
		if read(change) == nil {
			t.Errorf("%s was taken", name)
		}
	}
	// the key that a new pair of main keys replaces signs on its own root card: no new member, and version 2
	replaced := cardRevocationDoc()
	replaced["version"] = 2
	replaced["root"] = map[string]any{"label": "B", "store": "piv", "openpgp": strings.Repeat("a", 40)}
	replaced["card_revocation"].(map[string]any)["published"] = strings.Repeat("b", 40)
	if p := planBack(t, replaced); p.Version != 2 || p.CardRevocation.RootCard == nil {
		t.Errorf("the plan of a replaced key: %+v", p)
	}
}
