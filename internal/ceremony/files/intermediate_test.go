package files_test

import (
	"encoding/json"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// The formats of a ceremony that signs an intermediate, and version 2 that holds them.

func intermediatePlanDoc() map[string]any {
	pin, key := strings.Repeat("b", 64), strings.Repeat("a", 40)
	item := func(object, key string) any {
		return map[string]any{"object": object, "key": key, "ends_before": renewBefore, "ends": renewAfter}
	}
	return map[string]any{
		"version": 2, "ceremony": "20271001T100000Z-apply", "command": "apply", "last_record_sha256": dg('d'), "trust_sequence": 4,
		"root": map[string]any{"label": "A"},
		"applies": []any{
			map[string]any{"change": "sign-intermediate", "object": "delegations/mesh"},
			map[string]any{"change": "renew", "object": "roots/A"},
			map[string]any{"change": "renew", "object": "root-list"},
		},
		"inputs": []any{ref("requests/mesh/mesh.csr.pem", '1'), ref("requests/mesh/mesh.proof.json", '2')},
		"renewal": map[string]any{"previous_set": "trust/3-3fa9c1d2", "items": []any{item("roots/A", pin), item("roots/A", key), item("root-list", pin)},
			"writes": []any{"trust/4-*/root-list.json"}, "certificate_serial": "1f", "card": "root-1", "card_serial": "1234567", "row": 3},
		"intermediate": map[string]any{"stem": "mesh", "store": "piv", "key": dg('c'), "subject": "CN=Mesh CA", "permitted_dns_names": []any{"mesh.example.org"},
			"certificate_serial": "2f", "valid_until": renewAfter, "writes": []any{"requests/mesh/mesh.cert.pem", "requests/mesh/mesh.result.json"}},
	}
}

func intermediateRecordDoc(by string) map[string]any {
	m := applyDoc()
	confirmedBy(2, by)(m)
	m["trust_sequence"] = 4
	m["applied"] = intermediatePlanDoc()["applies"]
	answer := []any{ref("requests/mesh/mesh.cert.pem", '8'), ref("requests/mesh/mesh.result.json", '9')}
	m["artifacts"] = append(append([]any{}, answer...), ref("trust/4-3fa9c1d2/root-list.json", '5'))
	m["requests"] = []any{map[string]any{
		"stem": "mesh", "type": "x509-intermediate", "request_sha256": dg('1'), "proof_sha256": dg('2'), "store": "software", "key": dg('c'),
		"evidence": map[string]any{"unprotected": true},
		"policy": map[string]any{
			"policy":     map[string]any{"stores": []any{"software"}, "min_firmware": "5.7.4", "pin_policy": []any{"once"}, "require_name_constraints": true, "validity_months": 13},
			"delegation": map[string]any{"type": "x509-intermediate", "root": "ca", "permitted_dns_names": []any{"mesh.example.org"}},
		},
		"outcome": "issued", "artifacts": answer,
	}}
	return m
}

func TestAPlanThatSignsAnIntermediateIsHeldToItsShape(t *testing.T) {
	read := func(change func(doc, in map[string]any)) (*files.Plan, error) {
		doc := intermediatePlanDoc()
		if change != nil {
			change(doc, doc["intermediate"].(map[string]any))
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
	if p.Version != 2 || p.Intermediate == nil || p.Intermediate.Stem != "mesh" {
		t.Errorf("%+v", p.Intermediate)
	}
	in := func(name string, value any) func(_, in map[string]any) {
		return func(_, in map[string]any) { in[name] = value }
	}
	top := func(name string, value any) func(doc, _ map[string]any) {
		return func(doc, _ map[string]any) { doc[name] = value }
	}
	for name, c := range map[string]struct {
		change func(doc, in map[string]any)
		member string
	}{
		"version 1":                 {top("version", 1), "version"},
		"no member":                 {func(doc, _ map[string]any) { delete(doc, "intermediate") }, "intermediate"},
		"no renewal":                {func(doc, _ map[string]any) { delete(doc, "renewal") }, "renewal"},
		"another kind beside":       {top("bindings", map[string]any{}), "bindings"},
		"no change":                 {func(doc, _ map[string]any) { doc["applies"] = doc["applies"].([]any)[1:] }, "applies"},
		"the change is not first":   {func(doc, _ map[string]any) { l := doc["applies"].([]any); l[0], l[1] = l[1], l[0] }, "applies"},
		"a stem of another":         {in("stem", "other"), "inputs"}, // a renewal has another stem, and its inputs with it
		"a stem that is none":       {in("stem", "A b"), "intermediate.stem"},
		"no input":                  {func(doc, _ map[string]any) { delete(doc, "inputs") }, "inputs"},
		"an input of another":       {top("inputs", []any{ref("requests/a/a.csr.pem", '1'), ref("requests/mesh/mesh.proof.json", '2')}), "inputs"},
		"an unknown store":          {in("store", "paper"), "intermediate.store"},
		"a key that is none":        {in("key", "x"), "intermediate.key"},
		"no subject":                {in("subject", ""), "intermediate.subject"},
		"a serial that is none":     {in("certificate_serial", "0F"), "intermediate.certificate_serial"},
		"an end that is no time":    {in("valid_until", "later"), "intermediate.valid_until"},
		"other files of the answer": {in("writes", []any{"requests/mesh/mesh.cert.pem"}), "intermediate.writes"},
	} {
		if _, err := read(c.change); err == nil {
			t.Errorf("%s: the plan was read", name)
		} else {
			wantMember(t, err, c.member)
		}
	}
}

func TestVersion2OfAPlanHoldsOnlyWhatVersion1CannotHold(t *testing.T) {
	_, err := files.ReadPlan(encode(t, planDoc(), set("version", 2)))
	wantMember(t, err, "version")
	_, err = files.ReadPlan(encode(t, renewalDoc(), set("version", 2)))
	wantMember(t, err, "version")
	// an empty member makes a plan version 2 too, and version 2 has one form: an empty list is not written
	_, err = files.ReadPlan(encode(t, renewalDoc(), set("intermediate", map[string]any{})))
	wantMember(t, err, "version")
	_, err = files.ReadPlan(encode(t, intermediatePlanDoc(), func(m map[string]any) {
		m["intermediate"].(map[string]any)["permitted_ip_ranges"] = []any{}
	}))
	wantMember(t, err, "file")
}

func TestARecordThatSignedAnIntermediateIsVersion2InBothPlaces(t *testing.T) {
	for _, by := range []string{"typed", "flag", "name", "email"} {
		r, err := files.ReadRecord(encode(t, intermediateRecordDoc(by), nil))
		if err != nil {
			t.Errorf("%s: %v", by, err)
			continue
		}
		if got := r.LowestVersion(); got != 2 || r.Requests[0].Type != files.RequestTypeX509Intermediate {
			t.Errorf("%s: version %d, %+v", by, got, r.Requests[0])
		}
		request, proof := r.Requests[0].Files()
		if request.Path != "requests/mesh/mesh.csr.pem" || proof.Path != "requests/mesh/mesh.proof.json" {
			t.Errorf("%s: %s, %s", by, request.Path, proof.Path)
		}
		changes, err := r.Changes()
		if err != nil || files.CheckRequestsFit(changes, r.Requests) != nil || files.CheckRequestsFit(changes, nil) == nil {
			t.Errorf("%s: the request does not fit its change: %v", by, err)
		}
		_, err = files.ReadRecord(encode(t, intermediateRecordDoc(by), set("version", 1)))
		wantMember(t, err, "version")
	}
	_, err := files.ReadRecord(encode(t, intermediateRecordDoc("typed"), func(m map[string]any) { delete(m, "confirmation") }))
	wantMember(t, err, "confirmation")
	// what version 1 holds stays version 1
	for by, want := range map[string]int64{"typed": 1, "flag": 1, "name": 2} {
		r := files.Record{Applied: renewRecordDoc()["applied"].([]any), Confirmation: &files.Confirmation{By: by}}
		if got := r.LowestVersion(); got != want {
			t.Errorf("a renewal, %s: version %d", by, got)
		}
	}
}

func TestARecordThatSignedAnIntermediateIsHeldToItsShape(t *testing.T) {
	for name, c := range map[string]struct {
		change func(m, r map[string]any)
		member string
	}{
		"no request":           {func(m, _ map[string]any) { delete(m, "requests") }, "requests"},
		"a request of another": {func(_, r map[string]any) { r["stem"] = "other" }, "requests"},
		"a member delegation":  {func(_, r map[string]any) { r["delegation"] = "other" }, "requests"},
		"a subkey":             {func(_, r map[string]any) { r["type"], r["key"] = "openpgp-subkey", strings.Repeat("a", 40) }, "requests[0].policy.delegation"},
		"a key of 40":          {func(_, r map[string]any) { r["key"] = strings.Repeat("a", 40) }, "requests[0].key"},
		"no answer":            {func(_, r map[string]any) { r["artifacts"] = []any{} }, "requests[0].artifacts"},
		"an answer not listed": {func(m, _ map[string]any) { m["artifacts"] = m["artifacts"].([]any)[1:] }, "requests[0].artifacts"},
		"revocations": {func(m, _ map[string]any) {
			m["revocations"] = []any{map[string]any{"label": "A", "reason": "compromised", "sha256": dg('1')}}
		}, "revocations"},
		"two that sign":         {func(m, _ map[string]any) { l := m["applied"].([]any); m["applied"] = append([]any{l[0]}, l...) }, "applied"},
		"no renewal beside":     {func(m, _ map[string]any) { m["applied"] = m["applied"].([]any)[:1] }, "applied"},
		"the first trust set":   {func(m, _ map[string]any) { m["trust_sequence"] = 1 }, "trust_sequence"},
		"no name of the change": {func(m, _ map[string]any) { m["applied"].([]any)[0].(map[string]any)["object"] = "mesh" }, "applied"},
	} {
		m := intermediateRecordDoc("typed")
		c.change(m, m["requests"].([]any)[0].(map[string]any))
		if _, err := files.ReadRecord(encode(t, m, nil)); err == nil {
			t.Errorf("%s: the record was read", name)
		} else {
			wantMember(t, err, c.member)
		}
	}
	// the type and the limits of an intermediate are of no other record
	m := applyDoc()
	m["requests"] = []any{requestDoc("daily")}
	m["requests"].([]any)[0].(map[string]any)["policy"].(map[string]any)["delegation"].(map[string]any)["permitted_dns_names"] = []any{"a.example"}
	_, err := files.ReadRecord(encode(t, m, nil))
	wantMember(t, err, "requests[0].policy.delegation")
	m = applyDoc()
	m["requests"] = intermediateRecordDoc("typed")["requests"]
	_, err = files.ReadRecord(encode(t, m, nil))
	wantMember(t, err, "requests")
}
