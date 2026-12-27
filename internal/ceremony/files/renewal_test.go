package files_test

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/wanted"
)

const (
	renewBefore = "2027-12-01T10:00:00Z"
	renewAfter  = "2028-09-01T10:00:00Z"
)

// renewalDoc is a plan of a renewal with one object of each form, and two keys under roots/A.
func renewalDoc() map[string]any {
	key, pin, digest := strings.Repeat("a", 40), strings.Repeat("b", 64), strings.Repeat("d", 64)
	var items, applies []any
	for _, it := range [][2]string{
		{"delegations/work", key}, {"me/encryption", key}, {"roots/A", pin}, {"roots/A", key}, {"vouches/openpgp-C-by-B.pgp", key}, {"root-list", pin},
	} {
		items = append(items, map[string]any{"object": it[0], "key": it[1], "ends_before": renewBefore, "ends": renewAfter})
		change := map[string]any{"change": "renew", "object": it[0]}
		if len(applies) == 0 || applies[len(applies)-1].(map[string]any)["object"] != it[0] {
			applies = append(applies, change)
		}
	}
	return map[string]any{
		"version": 1, "ceremony": "20271001T100000Z-apply", "command": "apply", "last_record_sha256": digest, "trust_sequence": 4,
		"root": map[string]any{"label": "A"}, "applies": applies,
		"renewal": map[string]any{"previous_set": "trust/3-3fa9c1d2", "items": items, "writes": []any{"trust/4-*/root-list.json"}},
	}
}

func renewRecordDoc() map[string]any {
	m := applyDoc()
	m["trust_sequence"] = 4
	m["applied"] = []any{
		map[string]any{"change": "renew", "object": "delegations/work"},
		map[string]any{"change": "renew", "object": "delegations/ssh"},
		map[string]any{"change": "renew", "object": "root-list"},
	}
	return m
}

func TestARenewalPlanIsHeldToItsShape(t *testing.T) {
	read := func(change func(doc, r map[string]any)) (*files.Plan, error) {
		t.Helper()
		doc := renewalDoc()
		if change != nil {
			change(doc, doc["renewal"].(map[string]any))
		}
		data, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return files.ReadPlan(data)
	}
	p, err := read(nil)
	if err != nil {
		t.Fatalf("the plan itself: %v", err)
	}
	first, err := p.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	back, err := files.ReadPlan(first)
	if err != nil {
		t.Fatalf("the canonical bytes are not read back: %v", err)
	}
	if second, err := back.Canonical(); err != nil || !bytes.Equal(first, second) || len(back.Renewal.Items) != 6 {
		t.Fatalf("the plan changes in a round trip: %v\n%s\n%s", err, first, second)
	}
	item := func(r map[string]any, i int) map[string]any { return r["items"].([]any)[i].(map[string]any) }
	// object changes the object of the item and of its change together, so that only the form of the object is wrong
	object := func(name string) func(doc, r map[string]any) {
		return func(doc, r map[string]any) {
			item(r, 0)["object"] = name
			doc["applies"].([]any)[0].(map[string]any)["object"] = name
		}
	}
	items := func(f func([]any) []any) func(doc, r map[string]any) {
		return func(_, r map[string]any) { r["items"] = f(r["items"].([]any)) }
	}
	member := func(name string, value any) func(doc, r map[string]any) {
		return func(_, r map[string]any) { r[name] = value }
	}
	top := func(name string, value any) func(doc, r map[string]any) {
		return func(doc, _ map[string]any) { doc[name] = value }
	}
	for name, c := range map[string]struct {
		change func(doc, r map[string]any)
		member string
	}{
		"no renewal":                {func(doc, _ map[string]any) { delete(doc, "renewal") }, "renewal"},
		"another kind beside":       {top("bindings", map[string]any{}), "bindings"},
		"births beside":             {top("births", []any{}), "births"},
		"no root":                   {func(doc, _ map[string]any) { delete(doc, "root") }, "root.label"},
		"no trust sequence":         {func(doc, _ map[string]any) { delete(doc, "trust_sequence") }, "trust_sequence"},
		"no last record":            {func(doc, _ map[string]any) { delete(doc, "last_record_sha256") }, "last_record_sha256"},
		"no previous set":           {func(_, r map[string]any) { delete(r, "previous_set") }, "renewal.previous_set"},
		"a previous set not before": {member("previous_set", "trust/4-3fa9c1d2"), "renewal.previous_set"},
		"no items":                  {member("items", []any{}), "renewal.items"},
		"a delegation that is none": {object("delegations/A B"), "renewal.items.object"},
		"a root label that is none": {object("roots/AA"), "renewal.items.object"},
		"a vouch path":              {object("vouches/a/b"), "renewal.items.object"},
		"an empty vouch":            {object("vouches/"), "renewal.items.object"},
		"an encryption of no root":  {object("/encryption"), "renewal.items.object"},
		"an unknown object":         {object("crl"), "renewal.items.object"},
		"a key":                     {func(_, r map[string]any) { item(r, 0)["key"] = "x" }, "renewal.items.key"},
		"no end before":             {func(_, r map[string]any) { delete(item(r, 0), "ends_before") }, "renewal.items.ends_before"},
		"no end":                    {func(_, r map[string]any) { delete(item(r, 0), "ends") }, "renewal.items.ends"},
		"an end that is no time":    {func(_, r map[string]any) { item(r, 0)["ends"] = "later" }, "renewal.items.ends"},
		"an end that is not later":  {func(_, r map[string]any) { item(r, 0)["ends"] = renewBefore }, "renewal.items.ends"},
		"an item twice":             {items(func(l []any) []any { return append(l, l[len(l)-1]) }), "renewal.items"},
		"an object apart":           {items(func(l []any) []any { l[1], l[2] = l[2], l[1]; return l }), "renewal.items"},
		"a change short":            {func(doc, _ map[string]any) { doc["applies"] = doc["applies"].([]any)[1:] }, "applies"},
		"a change of another word": {func(doc, _ map[string]any) {
			doc["applies"].([]any)[0].(map[string]any)["change"] = "bind-subkey"
		}, "applies"},
		"changes in another order": {func(doc, _ map[string]any) { slices.Reverse(doc["applies"].([]any)) }, "applies"},
		"no writes":                {member("writes", []any{}), "renewal.writes"},
		"a write twice":            {member("writes", []any{"a", "a"}), "renewal.writes"},
	} {
		if _, err := read(c.change); err == nil {
			t.Errorf("%s: the plan was read", name)
		} else {
			wantMember(t, err, c.member)
		}
	}
	// With the switch of the born keys on, the revocation of a card is read too, and its rules do not come before these.
	restore := wanted.SetCardBornKeys(true)
	if _, err := read(top("card_revocation", map[string]any{})); err == nil {
		t.Error("a plan of a renewal with card_revocation was read")
	} else {
		wantMember(t, err, "card_revocation")
	}
	restore()
	for name, change := range map[string]func(doc, r map[string]any){
		"an unknown member of renewal": member("more", 1),
		"an unknown member of an item": func(_, r map[string]any) { item(r, 0)["more"] = 1 },
	} {
		if _, err := read(change); err == nil {
			t.Errorf("%s: the plan was read", name)
		} else {
			refused(t, err)
		}
	}
}

func TestARecordOfARenewalHasRenewOnly(t *testing.T) {
	rec, err := files.ReadRecord(encode(t, renewRecordDoc(), nil))
	if err != nil {
		t.Fatalf("the record itself: %v", err)
	}
	first, err := rec.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if back, err := files.ReadRecord(first); err != nil {
		t.Fatal(err)
	} else if second, err := back.Canonical(); err != nil || !bytes.Equal(first, second) {
		t.Fatalf("the record changes in a round trip: %v", err)
	}
	one := func(change, object string) any { return map[string]any{"change": change, "object": object} }
	for name, c := range map[string]struct {
		edit   func(map[string]any)
		member string
	}{
		"beside another change": {set("applied", []any{one("renew", "root-list"), one("bind-subkey", "delegations/work")}), "applied"},
		"an object twice":       {set("applied", []any{one("renew", "root-list"), one("renew", "root-list")}), "applied"},
		"an unknown object":     {set("applied", []any{one("renew", "crl")}), "applied"},
		"a closing record": {func(m map[string]any) {
			clear(m)
			maps.Copy(m, closeDoc())
			m["applied"] = []any{one("renew", "root-list")}
		}, "command"},
		"no trust sequence":       {without("trust_sequence"), "trust_sequence"},
		"a births journal":        {set("births_sha256", dg('1')), "births_sha256"},
		"the member of an answer": {set("overlap_until", "2027-01-01"), "overlap_until"},
	} {
		if _, err := files.ReadRecord(encode(t, renewRecordDoc(), c.edit)); err == nil {
			t.Errorf("%s: the record was read", name)
		} else {
			wantMember(t, err, c.member)
		}
	}
}

func TestTheDelegationOfARequest(t *testing.T) {
	named := requestDoc("work-2027")
	named["delegation"] = "work"
	plain := requestDoc("ssh")
	rec, err := files.ReadRecord(encode(t, renewRecordDoc(), set("requests", []any{named, plain})))
	if err != nil {
		t.Fatalf("a renewal with requests: %v", err)
	}
	if a, b := rec.Requests[0].DelegationName(), rec.Requests[1].DelegationName(); a != "work" || b != "ssh" {
		t.Errorf("delegations %q and %q, want work and, for a request without the member, its stem", a, b)
	}
	changes, err := rec.Changes()
	if err != nil {
		t.Fatal(err)
	}
	if err := files.CheckRequestsFit(changes, rec.Requests); err != nil {
		t.Errorf("the requests fit the renewal: %v", err)
	}
	if err := files.CheckRequestsFit(changes, rec.Requests[1:]); err != nil {
		t.Errorf("a key that ritueel made needs no request: %v", err)
	}
	first, err := rec.Canonical()
	if err != nil || bytes.Count(first, []byte(`"delegation":"work"`)) != 1 {
		t.Fatalf("the member is written once, and not for the other request: %v\n%s", err, first)
	}
	name := func(s string) *string { return &s }
	req := func(stem string, delegation *string) files.RecordRequest {
		r := fileRequest(stem)
		r.Delegation = delegation
		return r
	}
	for what, list := range map[string][]files.RecordRequest{
		"not renewed":       {req("other", nil)},
		"two for one":       {req("work", nil), req("work-2", name("work"))},
		"out of the order":  {req("ssh", nil), req("work", nil)},
		"stem of one, name": {req("work", name("nothing"))},
	} {
		if err := files.CheckRequestsFit(changes, list); err == nil {
			t.Errorf("%s: the requests fit", what)
		}
	}
	bind := []files.AppliedChange{{Change: files.ChangeBindSubkey, Object: "delegations/work"}}
	if err := files.CheckRequestsFit(bind, []files.RecordRequest{req("work", name("work"))}); err == nil {
		t.Error("a binding takes the member delegation")
	}
	named["delegation"] = "work"
	if _, err := files.ReadRecord(encode(t, applyDoc(), set("requests", []any{named}))); err == nil {
		t.Error("a record that renews nothing was read with the member delegation")
	} else {
		wantMember(t, err, "requests.delegation")
	}
	for what, v := range map[string]any{"empty": "", "no name": "A B", "the stem again": "work-2027"} {
		named["delegation"] = v
		if _, err := files.ReadRecord(encode(t, renewRecordDoc(), set("requests", []any{named}))); err == nil {
			t.Errorf("%s: the record was read", what)
		} else {
			wantMember(t, err, "requests[0].delegation")
		}
	}
}
