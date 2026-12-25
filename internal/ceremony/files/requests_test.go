package files_test

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

func requestKey() string { return strings.Repeat("c", 40) }

// requestDoc is one member of requests as a document, for a key on a card.
func requestDoc(stem string) map[string]any {
	return map[string]any{
		"stem": stem, "type": "openpgp-subkey", "request_sha256": dg('1'), "proof_sha256": dg('2'), "store": "openpgp-card", "key": requestKey(),
		"evidence": map[string]any{
			"slot": "signature", "serial": "1000001", "fingerprint": requestKey(), "created": "2026-11-14T10:00:00Z", "policy_read": false,
			"attestation_bundle_version": "1", "attestation_bundle_sha256": dg('3'), "firmware": "5.7.4", "touch": "on",
		},
		"policy": map[string]any{
			"policy": map[string]any{
				"stores": []any{"openpgp-card"}, "min_firmware": "5.7.4", "pin_policy": []any{"once"}, "require_name_constraints": true, "validity_months": 12,
			},
			"delegation": map[string]any{"type": "openpgp-subkey", "root": "me", "capability": "sign", "card": "day", "touch": "on"},
		},
		"outcome": "issued", "artifacts": []any{},
	}
}

// fileRequest is one member of requests as a value, for a key in a file.
func fileRequest(stem string) files.RecordRequest {
	return files.RecordRequest{
		Stem: stem, Type: files.RequestTypeOpenPGPSubkey, RequestSHA256: dg('1'), ProofSHA256: dg('2'), Store: files.StoreSoftware, Key: requestKey(),
		Evidence: map[string]any{"unprotected": true},
		Policy: &files.RequestPolicy{
			Policy:     files.PolicyCopy{Stores: []string{"software"}, MinFirmware: "5.7.4", PINPolicy: []string{"once"}, RequireNameConstraints: true, ValidityMonths: 12},
			Delegation: files.DelegationCopy{Type: "openpgp-subkey", Root: "me", Capability: "sign", Card: "day"},
		},
		Outcome: files.RequestIssued, Artifacts: []files.FileRef{},
	}
}

func TestReadRecordJudgesRequests(t *testing.T) {
	read := func(edit func(m map[string]any, r map[string]any)) error {
		m := applyDoc()
		r := requestDoc("daily")
		m["requests"] = []any{r}
		if edit != nil {
			edit(m, r)
		}
		_, err := files.ReadRecord(encode(t, m, nil))
		return err
	}
	if err := read(nil); err != nil {
		t.Fatalf("a whole request: %v", err)
	}
	evidence := func(r map[string]any) map[string]any { return r["evidence"].(map[string]any) }
	inPolicy := func(r map[string]any, name string) map[string]any {
		return r["policy"].(map[string]any)[name].(map[string]any)
	}
	set := func(name string, v any) func(m, r map[string]any) { return func(_, r map[string]any) { r[name] = v } }
	proof := func(name string, v any) func(m, r map[string]any) {
		return func(_, r map[string]any) { evidence(r)[name] = v }
	}
	for name, edit := range map[string]func(m, r map[string]any){
		"an extra member":               set("serial", "1"),
		"no stem":                       func(_, r map[string]any) { delete(r, "stem") },
		"a stem that is a path":         set("stem", "a/b"),
		"a stem in capitals":            set("stem", "Daily"),
		"a stem twice":                  func(m, r map[string]any) { m["requests"] = []any{r, requestDoc("daily")} },
		"an empty list":                 func(m, _ map[string]any) { m["requests"] = []any{} },
		"another type":                  set("type", "x509-intermediate"),
		"a short request digest":        set("request_sha256", "11"),
		"no proof digest":               func(_, r map[string]any) { delete(r, "proof_sha256") },
		"another store":                 set("store", "a-drawer"),
		"a key that is no fingerprint":  set("key", dg('a')),
		"no outcome":                    func(_, r map[string]any) { delete(r, "outcome") },
		"outcome refused":               set("outcome", "refused"),
		"no artifacts":                  func(_, r map[string]any) { delete(r, "artifacts") },
		"an artifact with no digest":    set("artifacts", []any{map[string]any{"path": "requests/daily/daily.result.json"}}),
		"no evidence":                   func(_, r map[string]any) { delete(r, "evidence") },
		"no policy":                     func(_, r map[string]any) { delete(r, "policy") },
		"an extra evidence member":      proof("holder", "me"),
		"no serial":                     func(_, r map[string]any) { delete(evidence(r), "serial") },
		"a serial that is a number":     proof("serial", 5),
		"a serial that is empty":        proof("serial", ""),
		"a firmware that is empty":      proof("firmware", ""),
		"policy_read true":              proof("policy_read", true),
		"another slot":                  proof("slot", "decryption"),
		"another fingerprint":           proof("fingerprint", strings.Repeat("d", 40)),
		"a creation time that is none":  proof("created", "today"),
		"a bundle digest that is none":  proof("attestation_bundle_sha256", "33"),
		"a key in a file with evidence": set("store", "software"),
		"no stores in the policy":       func(_, r map[string]any) { delete(inPolicy(r, "policy"), "stores") },
		"no firmware in the policy":     func(_, r map[string]any) { delete(inPolicy(r, "policy"), "min_firmware") },
		"no PIN policy in the policy":   func(_, r map[string]any) { delete(inPolicy(r, "policy"), "pin_policy") },
		"no validity in the policy":     func(_, r map[string]any) { delete(inPolicy(r, "policy"), "validity_months") },
		"no type of the delegation":     func(_, r map[string]any) { delete(inPolicy(r, "delegation"), "type") },
		"no root of the delegation":     func(_, r map[string]any) { delete(inPolicy(r, "delegation"), "root") },
		"an extra member of the policy": func(_, r map[string]any) { inPolicy(r, "policy")["more"] = 1 },
		"requests in a declined record": func(m, _ map[string]any) { m["outcome"] = "declined" },
		"requests in a closing record": func(m, r map[string]any) {
			clear(m)
			for k, v := range closeDoc() {
				m[k] = v
			}
			m["requests"] = []any{r}
		},
	} {
		if err := read(edit); err == nil {
			t.Errorf("%s: the record is taken", name)
		} else if strings.Contains(err.Error(), "1000001") {
			t.Errorf("%s: the error shows the serial number: %v", name, err)
		}
	}
}

func TestCheckRequestsFit(t *testing.T) {
	bind := func(name string) files.AppliedChange {
		return files.AppliedChange{Change: files.ChangeBindSubkey, Object: "delegations/" + name}
	}
	a, b := fileRequest("a"), fileRequest("b")
	two := []files.AppliedChange{bind("a"), bind("b")}
	if err := files.CheckRequestsFit(two, []files.RecordRequest{a, b}); err != nil {
		t.Errorf("two that fit: %v", err)
	}
	if err := files.CheckRequestsFit([]files.AppliedChange{{Change: files.ChangeAdopt, Object: "k"}}, nil); err != nil {
		t.Errorf("an adoption with none: %v", err)
	}
	for name, c := range map[string]struct {
		changes  []files.AppliedChange
		requests []files.RecordRequest
	}{
		"reordered":            {two, []files.RecordRequest{b, a}},
		"one missing":          {two, []files.RecordRequest{a}},
		"one extra":            {two[:1], []files.RecordRequest{a, b}},
		"another stem":         {two[:1], []files.RecordRequest{b}},
		"none":                 {two, nil},
		"for another change":   {[]files.AppliedChange{{Change: files.ChangeAdopt, Object: "delegations/a"}}, []files.RecordRequest{a}},
		"an object of nothing": {[]files.AppliedChange{{Change: files.ChangeBindSubkey, Object: "a"}}, []files.RecordRequest{a}},
	} {
		if files.CheckRequestsFit(c.changes, c.requests) == nil {
			t.Errorf("%s: they fit", name)
		}
	}
}
