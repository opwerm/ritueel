package files_test

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// The formats of a ceremony that signs an intermediate from a plain request, one that has no proof (record 0024).

const shownKeyID = "24:a9:7c:01:6d:be:f7:b9:90:70:e9:e6:5d:b3:d2:9c:8e:38:90:5a"

func plainPlanDoc() map[string]any {
	doc := intermediatePlanDoc()
	doc["inputs"] = doc["inputs"].([]any)[:1]
	in := doc["intermediate"].(map[string]any)
	delete(in, "store")
	in["plain"], in["certificates_for"], in["subject_key_id"], in["excludes_every_ip"] = true, "servers", shownKeyID, true
	in["asked"] = []any{map[string]any{"id": "2.5.29.15", "critical": true, "says": []any{"certificate-sign"}}, map[string]any{"id": "1.2.3.4"}}
	in["writes"] = []any{"requests/mesh/mesh.cert.pem"}
	return doc
}

func plainRecordDoc(by string) map[string]any {
	m := intermediateRecordDoc(by)
	r := m["requests"].([]any)[0].(map[string]any)
	for _, name := range []string{"proof_sha256", "store", "evidence"} {
		delete(r, name)
	}
	r["plain"], r["not_run"] = true, []any{1, 3, 6, 7, 8}
	d := r["policy"].(map[string]any)["delegation"].(map[string]any)
	d["plain_request"], d["certificates_for"] = true, "servers"
	r["artifacts"] = r["artifacts"].([]any)[:1]
	m["artifacts"] = slices.Delete(slices.Clone(m["artifacts"].([]any)), 1, 2)
	return m
}

func TestAPlanForAPlainRequestIsHeldToItsShape(t *testing.T) {
	p, err := files.ReadPlan(encode(t, plainPlanDoc(), nil))
	if err != nil {
		t.Fatalf("the plan itself: %v", err)
	}
	if in := p.Intermediate; p.Version != 2 || !in.Plain || in.Store != "" || in.CertificatesFor != "servers" || in.SubjectKeyID != shownKeyID || len(in.Asked) != 2 {
		t.Errorf("%+v", in)
	}
	in := func(name string, value any) func(_, in map[string]any) {
		return func(_, in map[string]any) { in[name] = value }
	}
	out := func(name string) func(_, in map[string]any) {
		return func(_, in map[string]any) { delete(in, name) }
	}
	for name, c := range map[string]struct {
		change func(doc, in map[string]any)
		member string
	}{
		"a store":                   {in("store", "software"), "intermediate.store"},
		"an empty store":            {in("store", ""), "file"},
		"a proof":                   {func(doc, _ map[string]any) { doc["inputs"] = intermediatePlanDoc()["inputs"] }, "inputs"},
		"a result":                  {in("writes", []any{"requests/mesh/mesh.cert.pem", "requests/mesh/mesh.result.json"}), "intermediate.writes"},
		"no purposes":               {out("certificates_for"), "intermediate.certificates_for"},
		"other purposes":            {in("certificates_for", "mail"), "intermediate.certificates_for"},
		"no identifier":             {out("subject_key_id"), "intermediate.subject_key_id"},
		"an identifier in capitals": {in("subject_key_id", strings.ToUpper(shownKeyID)), "intermediate.subject_key_id"},
		"a short identifier":        {in("subject_key_id", shownKeyID[:56]), "intermediate.subject_key_id"},
		"an identifier with no ':'": {in("subject_key_id", strings.ReplaceAll(shownKeyID, ":", "")), "intermediate.subject_key_id"},
		"every address":             {out("excludes_every_ip"), "intermediate.excludes_every_ip"},
		"ranges and no address":     {in("permitted_ip_ranges", []any{"192.0.2.0/24"}), "intermediate.excludes_every_ip"},
		"no DNS name": {func(_, in map[string]any) {
			delete(in, "permitted_dns_names")
			in["permitted_uri_hosts"] = []any{"a.example"}
		}, "intermediate.permitted_dns_names"},
		"an asked thing with no id":  {in("asked", []any{map[string]any{"says": []any{"ca"}}}), "intermediate.asked[0].id"},
		"an asked id that is a word": {in("asked", []any{map[string]any{"id": "ca"}}), "intermediate.asked[0].id"},
		"an asked text with a break": {in("asked", []any{map[string]any{"id": "1.2.3", "says": []any{"a\nb"}}}), "intermediate.asked[0].says"},
		"an empty list of asked":     {in("asked", []any{}), "file"},
	} {
		if _, err := files.ReadPlan(encode(t, plainPlanDoc(), func(doc map[string]any) { c.change(doc, doc["intermediate"].(map[string]any)) })); err == nil {
			t.Errorf("%s: the plan was read", name)
		} else {
			wantMember(t, err, c.member)
		}
	}
	// the members of a plain request are of no other plan
	for name, value := range map[string]any{"certificates_for": "servers", "subject_key_id": shownKeyID, "asked": []any{map[string]any{"id": "1.2.3"}}} {
		_, err := files.ReadPlan(encode(t, intermediatePlanDoc(), func(doc map[string]any) { doc["intermediate"].(map[string]any)[name] = value }))
		wantMember(t, err, "intermediate."+name)
	}
	_, err = files.ReadPlan(encode(t, intermediatePlanDoc(), func(doc map[string]any) { doc["intermediate"].(map[string]any)["plain"] = false }))
	wantMember(t, err, "file")
}

func TestARecordOfAPlainRequestSaysWhatNothingProved(t *testing.T) {
	for _, by := range []string{"typed", "flag", "name"} {
		r, err := files.ReadRecord(encode(t, plainRecordDoc(by), nil))
		if err != nil {
			t.Fatalf("%s: %v", by, err)
		}
		q := r.Requests[0]
		if r.LowestVersion() != 2 || !q.Plain || !slices.Equal(q.NotRun, files.PlainChecksNotRun()) || q.Store != "" || q.Evidence != nil {
			t.Errorf("%s: %+v", by, q)
		}
		if in := q.Inputs(); len(in) != 1 || in[0].Path != "requests/mesh/mesh.csr.pem" || in[0].SHA256 != dg('1') {
			t.Errorf("the files of the request: %v", in)
		}
	}
	entry := func(m map[string]any) map[string]any { return m["requests"].([]any)[0].(map[string]any) }
	delegation := func(m map[string]any) map[string]any {
		return entry(m)["policy"].(map[string]any)["delegation"].(map[string]any)
	}
	put := func(name string, value any) func(m map[string]any) {
		return func(m map[string]any) { entry(m)[name] = value }
	}
	for name, c := range map[string]struct {
		change func(m map[string]any)
		member string
	}{
		"a proof":                    {put("proof_sha256", dg('2')), "requests[0].proof_sha256"},
		"an empty proof":             {put("proof_sha256", ""), "requests[0].proof_sha256"},
		"a store":                    {put("store", "software"), "requests[0].store"},
		"an empty store":             {put("store", ""), "requests[0].store"},
		"evidence":                   {put("evidence", map[string]any{"unprotected": true}), "requests[0].evidence"},
		"empty evidence":             {put("evidence", map[string]any{}), "requests[0].evidence"},
		"plain that is false":        {put("plain", false), "requests[0].plain"},
		"no list of checks":          {func(m map[string]any) { delete(entry(m), "not_run") }, "requests[0].not_run"},
		"an empty list of checks":    {put("not_run", []any{}), "requests[0].not_run"},
		"another list of checks":     {put("not_run", []any{6, 7, 8}), "requests[0].not_run"},
		"a key of 40":                {put("key", strings.Repeat("a", 40)), "requests[0].key"},
		"no plain delegation":        {func(m map[string]any) { delete(delegation(m), "plain_request") }, "requests[0].policy.delegation.plain_request"},
		"a plain delegation of no":   {func(m map[string]any) { delegation(m)["plain_request"] = false }, "requests[0].policy.delegation.plain_request"},
		"no purposes":                {func(m map[string]any) { delete(delegation(m), "certificates_for") }, "requests[0].policy.delegation.certificates_for"},
		"other purposes":             {func(m map[string]any) { delegation(m)["certificates_for"] = "mail" }, "requests[0].policy.delegation.certificates_for"},
		"no DNS name":                {func(m map[string]any) { delete(delegation(m), "permitted_dns_names") }, "requests[0].policy.delegation.permitted_dns_names"},
		"a result beside the answer": {func(m map[string]any) { maps.Copy(m, intermediateRecordDocAnswer(m)) }, "requests[0].artifacts"},
		"version 1":                  {func(m map[string]any) { m["version"] = 1 }, "version"},
	} {
		if _, err := files.ReadRecord(encode(t, plainRecordDoc("typed"), c.change)); err == nil {
			t.Errorf("%s: the record was read", name)
		} else {
			wantMember(t, err, c.member)
		}
	}
}

// intermediateRecordDocAnswer gives the entry of m the two files of the answer to a request with a proof.
func intermediateRecordDocAnswer(m map[string]any) map[string]any {
	other := intermediateRecordDoc("typed")
	m["requests"].([]any)[0].(map[string]any)["artifacts"] = other["requests"].([]any)[0].(map[string]any)["artifacts"]
	return map[string]any{"artifacts": other["artifacts"]}
}

// A request with a proof keeps every member that it had, and no record of a subkey takes a member of a plain request.
func TestTheMembersOfAPlainRequestAreOfNoOtherRecord(t *testing.T) {
	entry := func(m map[string]any) map[string]any { return m["requests"].([]any)[0].(map[string]any) }
	for _, name := range []string{"proof_sha256", "store", "evidence"} {
		_, err := files.ReadRecord(encode(t, intermediateRecordDoc("typed"), func(m map[string]any) { delete(entry(m), name) }))
		wantMember(t, err, "requests[0]."+name)
	}
	subkey := func() map[string]any {
		m := applyDoc()
		confirmedBy(2, "name")(m)
		m["requests"] = []any{requestDoc("daily")}
		return m
	}
	for what, doc := range map[string]func() map[string]any{"with a proof": func() map[string]any { return intermediateRecordDoc("typed") }, "a subkey": subkey} {
		for name, value := range map[string]any{"plain": false, "not_run": []any{}} {
			_, err := files.ReadRecord(encode(t, doc(), func(m map[string]any) { entry(m)[name] = value }))
			if err == nil {
				t.Errorf("%s: %s was read", what, name)
				continue
			}
			wantMember(t, err, "requests[0]."+name)
		}
	}
	for name, value := range map[string]any{"plain_request": true, "certificates_for": "servers"} {
		_, err := files.ReadRecord(encode(t, subkey(), func(m map[string]any) {
			entry(m)["policy"].(map[string]any)["delegation"].(map[string]any)[name] = value
		}))
		wantMember(t, err, "requests[0].policy.delegation")
	}
	// a delegation that takes a plain request may get one with a proof: the copy of its wanted file says so
	if _, err := files.ReadRecord(encode(t, intermediateRecordDoc("typed"), func(m map[string]any) {
		d := entry(m)["policy"].(map[string]any)["delegation"].(map[string]any)
		d["plain_request"], d["certificates_for"] = true, "both"
	})); err != nil {
		t.Errorf("a proof under a delegation that takes a plain request: %v", err)
	}
}
