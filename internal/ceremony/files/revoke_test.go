package files_test

import (
	"maps"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// revokeDoc is a record of the command revoke.
func revokeDoc() map[string]any {
	return map[string]any{
		"version":            1,
		"ceremony":           "20261114T100000Z-revoke",
		"command":            "revoke",
		"outcome":            "completed",
		"prev_record_sha256": dg('2'),
		"transcript_sha256":  dg('3'),
		"trust_sequence":     3,
		"root":               map[string]any{"label": "C", "store": "piv", "openpgp": strings.Repeat("c", 40)},
		"applied":            []any{map[string]any{"change": "revoke-main-key", "object": "openpgp/B"}},
		"artifacts":          []any{ref("trust/3-3fa9c1d2/x.pgp", '5')},
		"revokes": map[string]any{
			"label": "B", "fingerprint": strings.Repeat("b", 40), "reason": "compromised", "revocation_sha256": dg('7'),
			"base_set": "trust/2-3fa9c1d2", "trust_set": "trust/3-3fa9c1d2",
		},
	}
}

func TestTheRecordOfRevokeIsStrict(t *testing.T) {
	if _, err := files.ReadRecord(encode(t, revokeDoc(), nil)); err != nil {
		t.Fatalf("the good record: %v", err)
	}
	in := setIn
	drop := func(member string) func(map[string]any) { return func(m map[string]any) { delete(m, member) } }
	for name, c := range map[string]struct {
		change func(map[string]any)
		says   string
	}{
		"a plan":                {set("plan_sha256", dg('1')), "plan_sha256"},
		"wanted files":          {set("wanted", []any{ref("ritueel.yaml", '4')}), "wanted"},
		"signatures":            {set("signatures", []any{}), "signatures"},
		"an attempt":            {set("attempt_sha256", dg('1')), "attempt_sha256"},
		"revocations made":      {set("revocations", []any{}), "revocations"},
		"an overlap":            {set("overlap_until", "2027-01-01"), "overlap_until"},
		"arguments":             {set("arguments", map[string]any{}), "arguments"},
		"declined":              {set("outcome", "declined"), "outcome"},
		"no revokes":            {drop("revokes"), "revokes"},
		"no root":               {drop("root"), "root"},
		"no record before":      {drop("prev_record_sha256"), "prev_record_sha256"},
		"no sequence":           {drop("trust_sequence"), "trust_sequence"},
		"a software root":       {in("root", "store", "software"), "root"},
		"another reason":        {in("revokes", "reason", "cessation"), "revokes.reason"},
		"no digest":             {in("revokes", "revocation_sha256", ""), "revocation_sha256"},
		"a short fingerprint":   {in("revokes", "fingerprint", "ab"), "revokes.fingerprint"},
		"an unknown member":     {in("revokes", "path", "x"), "path"},
		"the same set":          {in("revokes", "base_set", "trust/3-3fa9c1d2"), "base_set"},
		"another number":        {set("trust_sequence", 4), "base_set"},
		"the change of another": {set("applied", []any{map[string]any{"change": "revoke-main-key", "object": "openpgp/C"}}), "applied"},
		"two changes": {set("applied", []any{map[string]any{"change": "revoke-main-key", "object": "openpgp/B"},
			map[string]any{"change": "revoke-main-key", "object": "openpgp/C"}}), "applied"},
		"a file of another folder": {set("artifacts", []any{ref("roots/B/root.json", '5')}), "artifacts"},
		"no file":                  {set("artifacts", []any{}), "artifacts"},
	} {
		if _, err := files.ReadRecord(encode(t, revokeDoc(), c.change)); err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A key file is the root only when it is the key that is revoked: the key that a person brought along, alone in its bundle.
	own := map[string]any{"label": "B", "store": "software", "openpgp": strings.Repeat("b", 40), "copyable": true}
	if _, err := files.ReadRecord(encode(t, revokeDoc(), set("root", own))); err != nil {
		t.Errorf("the only key: %v", err)
	}
	for name, change := range map[string]func(map[string]any){
		"another label":       in("root", "label", "C"),
		"another fingerprint": in("root", "openpgp", strings.Repeat("c", 40)),
		"not copyable":        in("root", "copyable", false),
		"an X.509 key":        in("root", "x509", dg('6')),
		"a cloud key":         in("root", "store", "aws-kms"),
	} {
		both := func(m map[string]any) { set("root", maps.Clone(own))(m); change(m) }
		if _, err := files.ReadRecord(encode(t, revokeDoc(), both)); err == nil || !strings.Contains(err.Error(), "root") {
			t.Errorf("the only key, %s: %v", name, err)
		}
	}
	if _, err := files.ReadRecord(encode(t, applyDoc(), set("revokes", revokeDoc()["revokes"]))); err == nil || !strings.Contains(err.Error(), "revokes") {
		t.Errorf("revokes in a record of apply: %v", err)
	}
}
