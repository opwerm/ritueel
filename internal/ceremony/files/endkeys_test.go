package files_test

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// subkeyChangesDoc is a plan of the published key that ends the key of a delegation and an encryption key, each with its
// reason.
func subkeyChangesDoc() map[string]any {
	doc := cardRevocationDoc()
	was := doc["card_revocation"].(map[string]any)
	delete(doc, "card_revocation")
	doc["version"] = 2
	doc["root"] = map[string]any{"label": "B", "store": "piv", "openpgp": was["fingerprint"]}
	doc["subkey_changes"] = map[string]any{
		"label": "B", "fingerprint": was["fingerprint"], "published": was["published"], "certificate_sha256": was["certificate_sha256"],
		"root_card": was["root_card"], "writes": was["writes"], "leaves_without": []any{"encrypt"},
		"ended": []any{
			map[string]any{"fingerprint": strings.Repeat("1", 40), "reason": "compromised", "capabilities": []any{"sign"}, "delegation": "work", "card": "day"},
			map[string]any{"fingerprint": strings.Repeat("2", 40), "reason": "superseded", "capabilities": []any{"encrypt"}},
		},
	}
	return doc
}

// addedKeysDoc is a plan that only adds: a valid key with an end, and one that its main key ended already. It has no
// signature, and so no root card.
func addedKeysDoc() map[string]any {
	doc := subkeyChangesDoc()
	r := doc["subkey_changes"].(map[string]any)
	for _, name := range []string{"root_card", "ended", "leaves_without"} {
		delete(r, name)
	}
	r["added"] = []any{
		map[string]any{"fingerprint": strings.Repeat("3", 40), "capabilities": []any{"sign"}, "ends": "2028-01-01T00:00:00Z", "packets_sha256": strings.Repeat("a", 64)},
		map[string]any{"fingerprint": strings.Repeat("4", 40), "revoked": true, "packets_sha256": strings.Repeat("b", 64)},
	}
	add := map[string]any{"change": "add-subkey", "object": "openpgp/B"}
	doc["applies"] = []any{add, add}
	delete(doc, "signatures")
	return doc
}

// addedAndEndedDoc is a plan that adds a key and ends it with the two others.
func addedAndEndedDoc() map[string]any {
	doc, add := subkeyChangesDoc(), addedKeysDoc()
	r := doc["subkey_changes"].(map[string]any)
	added := add["subkey_changes"].(map[string]any)["added"].([]any)[0].(map[string]any)
	added["fingerprint"] = strings.Repeat("1", 40)
	r["added"] = []any{added}
	doc["applies"] = append([]any{add["applies"].([]any)[0]}, doc["applies"].([]any)...)
	return doc
}

func planBack(t *testing.T, doc map[string]any) *files.Plan {
	t.Helper()
	data := canonicalDoc(t, doc, nil)
	p, err := files.ReadPlan(data)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := p.Canonical(); err != nil || !bytes.Equal(again, data) || p.LowestVersion() != 2 {
		t.Errorf("written back as %s, %v", again, err)
	}
	return p
}

func TestThePlanOfEndedKeysIsHeldToItsShape(t *testing.T) {
	r := planBack(t, subkeyChangesDoc()).ChangesSubkeys()
	if r == nil || r.DayCard != "" || len(r.Subkeys) != 2 || r.Subkeys[0].Reason != "compromised" || r.Subkeys[0].Delegation != "work" || r.Subkeys[1].Reason != "superseded" || len(r.Added) != 0 {
		t.Errorf("the common form: %+v", r)
	}
	// the key that a new pair of main keys replaces ends its keys on its own root card, beside the published key
	replaced := subkeyChangesDoc()
	replaced["subkey_changes"].(map[string]any)["published"] = strings.Repeat("b", 40)
	if r := planBack(t, replaced).ChangesSubkeys(); r.RootCard == nil || r.Fingerprint == r.Published {
		t.Errorf("the plan of a replaced key: %+v", r)
	}
	at := func(i int, name string, value any) func(map[string]any) {
		return func(m map[string]any) {
			m["subkey_changes"].(map[string]any)["ended"].([]any)[i].(map[string]any)[name] = value
		}
	}
	entry := func(list, name string, value any) func(map[string]any) {
		return func(m map[string]any) { m[list].([]any)[0].(map[string]any)[name] = value }
	}
	of := func(name string, value any) func(map[string]any) { return setIn("subkey_changes", name, value) }
	for name, c := range map[string]struct {
		edit func(map[string]any)
		says string
	}{
		"version 1":                    {set("version", 1), "version"},
		"a label":                      {of("label", "BB"), "subkey_changes.label"},
		"a fingerprint":                {of("fingerprint", "x"), "subkey_changes.fingerprint"},
		"a published key":              {of("published", "x"), "subkey_changes.published"},
		"a certificate digest":         {of("certificate_sha256", "x"), "subkey_changes.certificate_sha256"},
		"no root card":                 {func(m map[string]any) { delete(m["subkey_changes"].(map[string]any), "root_card") }, "subkey_changes.root_card"},
		"no subkeys":                   {of("ended", []any{}), "subkey_changes.ended"},
		"no writes":                    {of("writes", []any{}), "subkey_changes.writes"},
		"an unknown member":            {of("card", "7000002"), "card"},
		"no reason":                    {at(0, "reason", ""), "subkey_changes.ended"},
		"another reason":               {at(0, "reason", "retired"), "subkey_changes.ended"},
		"another capability":           {at(0, "capabilities", []any{"fly"}), "subkey_changes.ended"},
		"capabilities out of order":    {at(0, "capabilities", []any{"authenticate", "sign"}), "subkey_changes.ended"},
		"no capability, as a list":     {at(0, "capabilities", []any{}), "canonical"},
		"nothing added, as a list":     {of("added", []any{}), "canonical"},
		"a delegation that is no name": {at(0, "delegation", "Work/1"), "subkey_changes.ended"},
		"a card with no delegation":    {at(1, "card", "day"), "subkey_changes.ended"},
		"a subkey twice":               {at(1, "fingerprint", strings.Repeat("1", 40)), "signatures"},
		"without what none had":        {of("leaves_without", []any{"authenticate"}), "subkey_changes.leaves_without"},
		"without certify":              {of("leaves_without", []any{"certify"}), "subkey_changes.leaves_without"},
		"another change":               {entry("applies", "change", "bind-subkey"), "applies"},
		"a change of an added key":     {entry("applies", "change", "add-subkey"), "applies"},
		"another object":               {entry("applies", "object", "openpgp/C"), "applies"},
		"another signing key":          {entry("signatures", "key", strings.Repeat("b", 40)), "signatures"},
		"another subject":              {entry("signatures", "subject", strings.Repeat("3", 40)), "signatures"},
		"nothing left out is said":     {set("leaves_out", []any{}), "leaves_out"},
		"no trust set":                 {without("trust_sequence"), "trust_sequence"},
		"no record before it":          {without("last_record_sha256"), "last_record_sha256"},
	} {
		_, err := files.ReadPlan(canonicalDoc(t, subkeyChangesDoc(), c.edit))
		wantWords(t, name, err, c.says)
	}
}

func TestThePlanOfAddedKeysIsHeldToItsShape(t *testing.T) {
	r := planBack(t, addedKeysDoc()).ChangesSubkeys()
	if r == nil || len(r.Added) != 2 || len(r.Subkeys) != 0 || r.Added[0].PacketsSHA256 != strings.Repeat("a", 64) ||
		!slices.Equal(r.Changes(), slices.Repeat([]files.AppliedChange{{Change: files.ChangeAddSubkey, Object: "openpgp/B"}}, 2)) {
		t.Errorf("the common form: %+v", r)
	}
	if r := planBack(t, addedAndEndedDoc()).ChangesSubkeys(); len(r.Added) != 1 || len(r.Subkeys) != 2 || r.Changes()[0].Change != files.ChangeAddSubkey {
		t.Errorf("the common form of both: %+v", r)
	}
	at := func(i int, name string, value any) func(map[string]any) {
		return func(m map[string]any) {
			m["subkey_changes"].(map[string]any)["added"].([]any)[i].(map[string]any)[name] = value
		}
	}
	many := make([]any, files.MaxNamedKeys+1)
	for i := range many {
		many[i] = map[string]any{"change": "add-subkey", "object": "openpgp/B"}
	}
	for name, c := range map[string]struct {
		edit func(map[string]any)
		says string
	}{
		"version 1":                {set("version", 1), "version"},
		"no member":                {without("subkey_changes"), "subkey_changes"},
		"a root card":              {setIn("subkey_changes", "root_card", subkeyChangesDoc()["subkey_changes"].(map[string]any)["root_card"]), "subkey_changes.root_card"},
		"a signature":              {set("signatures", subkeyChangesDoc()["signatures"]), "applies"},
		"a fingerprint":            {at(0, "fingerprint", "x"), "subkey_changes.added"},
		"a key twice":              {at(1, "fingerprint", strings.Repeat("3", 40)), "subkey_changes.added"},
		"another capability":       {at(0, "capabilities", []any{"fly"}), "subkey_changes.added"},
		"an end that is no time":   {at(0, "ends", "soon"), "subkey_changes.added"},
		"no digest":                {at(0, "packets_sha256", ""), "subkey_changes.added"},
		"not revoked, as a word":   {at(0, "revoked", false), "canonical"},
		"more than a key can have": {func(m map[string]any) { m["applies"] = many; setIn("subkey_changes", "added", many)(m) }, "added"},
		"no signature, as a list":  {set("signatures", []any{}), "canonical"},
		"another change":           {func(m map[string]any) { m["applies"].([]any)[0].(map[string]any)["change"] = "revoke-subkey" }, "applies"},
		"without what nobody ends": {setIn("subkey_changes", "leaves_without", []any{"sign"}), "subkey_changes.leaves_without"},
	} {
		_, err := files.ReadPlan(canonicalDoc(t, addedKeysDoc(), c.edit))
		wantWords(t, name, err, c.says)
	}
	_, err := files.ReadPlan(canonicalDoc(t, addedAndEndedDoc(), at(0, "revoked", true)))
	wantWords(t, "the end of a key that ended", err, "subkey_changes.ended")
}

// The change of an added key is a word of version 2, so a record that holds it is one of version 2, and a record of ended
// keys alone stays as version 0.2.0 wrote it.
func TestTheRecordOfAnAddedKeyIsOfVersion2(t *testing.T) {
	change := func(word string) []any { return []any{map[string]any{"change": word, "object": "openpgp/B"}} }
	if v := (&files.Record{Applied: change(files.ChangeAddSubkey)}).LowestVersion(); v != files.ExtendedVersion {
		t.Errorf("an added key: version %d", v)
	}
	if v := (&files.Record{Applied: change(files.ChangeRevokeSubkey)}).LowestVersion(); v != files.FormatVersion {
		t.Errorf("an ended key: version %d", v)
	}
}
