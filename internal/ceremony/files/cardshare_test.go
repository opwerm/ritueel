package files_test

import (
	"errors"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/strictjson"
	"ritueel.id/ritueel/internal/wanted"
)

const (
	answerRequest = "requests/card-secrets-root-1/card-secrets-root-1.card-secrets.json"
	answerFile    = "requests/card-secrets-root-1/card-secrets-root-1.card-secrets.age"
)

func answerPlanDoc() map[string]any {
	return map[string]any{
		"version":  1,
		"ceremony": "20261114T100000Z-apply",
		"command":  "apply",
		"applies":  []any{map[string]any{"change": "answer-card-secrets", "object": "cards/root-a"}},
		"card_secrets_answer": map[string]any{
			"card": "root-a", "serial": "123", "for_card": "root-1", "generation": 1,
			"source": sealedRef("root-a", 'a'), "request": ref(answerRequest, 'b'), "writes": answerFile,
			"needs": []any{"source-passphrase", "hand-over-passphrase"},
		},
	}
}

func answerRecordDoc() map[string]any {
	m := applyDoc()
	m["applied"] = []any{map[string]any{"change": "answer-card-secrets", "object": "cards/root-a"}}
	m["artifacts"] = []any{}
	m["card_secrets_answer"] = map[string]any{"card": "root-a", "serial": "123", "request_sha256": dg('a'), "answer_sha256": dg('b')}
	return m
}

func TestThePlanOfAnAnswerIsReadAndWrittenAgain(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(true))
	p, err := files.ReadPlan(encode(t, answerPlanDoc(), nil))
	if err != nil {
		t.Fatal(err)
	}
	b, err := p.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	q, err := files.ReadPlan(b)
	if err != nil || q.CardSecretsAnswer == nil || q.TrustSequence != nil {
		t.Fatalf("%v %+v", err, q)
	}
	a := q.CardSecretsAnswer
	if a.Card != "root-a" || a.Serial != "123" || a.ForCard != "root-1" || a.Generation != 1 || a.Writes != answerFile || a.Request.Path != answerRequest {
		t.Errorf("%+v", a)
	}
}

func TestThePlanOfAnAnswerRefuses(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(true))
	in := func(name string, v any) func(map[string]any) { return setIn("card_secrets_answer", name, v) }
	cases := map[string]func(map[string]any){
		"trust_sequence":        set("trust_sequence", 1),
		"root":                  set("root", map[string]any{"label": "A"}),
		"signatures":            set("signatures", []any{}),
		"card_adoption":         set("card_adoption", rootCardPlanDoc()["card_adoption"]),
		"card_setup":            set("card_setup", setupPlanDoc()["card_setup"]),
		"no member":             without("card_secrets_answer"),
		"a foreign member":      in("passphrase", "x"),
		"another object":        set("applies", []any{map[string]any{"change": "answer-card-secrets", "object": "cards/root-b"}}),
		"not a card object":     set("applies", []any{map[string]any{"change": "answer-card-secrets", "object": "root-a"}}),
		"two changes":           set("applies", []any{map[string]any{"change": "answer-card-secrets", "object": "cards/root-a"}, map[string]any{"change": "adopt", "object": "openpgp/A"}}),
		"a serial of zero":      in("serial", "0"),
		"a leading zero":        in("serial", "0123"),
		"a bad for_card":        in("for_card", "Root 1"),
		"generation 0":          in("generation", 0),
		"other needs":           in("needs", []any{"source-passphrase"}),
		"a short digest":        in("source", map[string]any{"path": "sealed/cards/root-a-aaaaaaaa.age", "sha256": "aaaaaaaa"}),
		"another source":        in("source", sealedRef("root-b", 'a')),
		"a request digest":      in("request", ref(answerRequest, 'B')),
		"a delegation request":  in("request", ref("requests/x/x.proof.json", 'b')),
		"a request elsewhere":   in("request", ref("history/x/x.card-secrets.json", 'b')),
		"another output folder": in("writes", "requests/other/other.card-secrets.age"),
		"the output in sealed":  in("writes", "sealed/cards/root-a-*.age"),
	}
	for name, edit := range cases {
		if _, err := files.ReadPlan(encode(t, answerPlanDoc(), edit)); err == nil {
			t.Errorf("%s: the plan is read", name)
		}
	}
}

func TestTheRecordOfAnAnswerIsReadAndWrittenAgain(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(true))
	r, err := files.ReadRecord(encode(t, answerRecordDoc(), nil))
	if err != nil {
		t.Fatal(err)
	}
	b, err := r.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	q, err := files.ReadRecord(b)
	if err != nil {
		t.Fatal(err)
	}
	if a := q.CardSecretsAnswer; a == nil || a.Card != "root-a" || a.Serial != "123" || a.RequestSHA256 != dg('a') || a.AnswerSHA256 != dg('b') || len(q.Artifacts) != 0 {
		t.Errorf("%+v", a)
	}
}

func TestTheRecordOfAnAnswerRefuses(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(true))
	in := func(name string, v any) func(map[string]any) { return setIn("card_secrets_answer", name, v) }
	cases := map[string]func(map[string]any){
		"an artifact":       set("artifacts", []any{ref(answerFile, 'b')}),
		"trust_sequence":    set("trust_sequence", 1),
		"signatures":        set("signatures", []any{}),
		"card_adoption":     set("card_adoption", rootCardRecordDoc()["card_adoption"]),
		"overlap_until":     set("overlap_until", "2027-01-01"),
		"no member":         without("card_secrets_answer"),
		"a foreign member":  in("ceremony", "x"),
		"another object":    set("applied", []any{map[string]any{"change": "answer-card-secrets", "object": "cards/root-b"}}),
		"another change":    set("applied", []any{map[string]any{"change": "adopt-card", "object": "cards/root-a"}}),
		"a serial of zero":  in("serial", "0"),
		"no request digest": in("request_sha256", ""),
		"a capital digest":  in("answer_sha256", strings.Repeat("B", 64)),
		"a short digest":    in("request_sha256", "abcd"),
		"declined":          set("outcome", "declined"),
	}
	for name, edit := range cases {
		if _, err := files.ReadRecord(encode(t, answerRecordDoc(), edit)); err == nil {
			t.Errorf("%s: the record is read", name)
		}
	}
}

func TestWithTheSwitchOffAnAnswerIsAnUnknownMember(t *testing.T) {
	_, planErr := files.ReadPlan(encode(t, answerPlanDoc(), nil))
	_, recordErr := files.ReadRecord(encode(t, answerRecordDoc(), nil))
	for what, err := range map[string]error{"plan": planErr, "record": recordErr} {
		if !errors.Is(err, strictjson.ErrMalformed) {
			t.Errorf("%s: %v", what, err)
		}
	}
}
