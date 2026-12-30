package files_test

import (
	"bytes"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// cloudKeyDoc is a key of the member cloud of a plan and of the member cloud_root of a record.
func cloudKeyDoc(purpose string, arn func(string) string) map[string]any {
	return map[string]any{"purpose": purpose, "key_arn": arn("eu-central-1"), "replica_arn": arn("eu-west-1"),
		"policy_sha256": dg('8'), "replica_policy_sha256": dg('8')}
}

// cloudRenewalDoc is the plan of the renewal of a root in the cloud key service.
func cloudRenewalDoc() map[string]any {
	pin, print := strings.Repeat("b", 64), strings.Repeat("a", 40)
	m := renewalDoc()
	m["version"], m["root"] = 2, map[string]any{"label": "A", "store": "aws-kms", "x509": pin, "openpgp": print}
	m["applies"] = []any{map[string]any{"change": "renew", "object": "roots/A"}, map[string]any{"change": "renew", "object": "root-list"}}
	r := m["renewal"].(map[string]any)
	items := r["items"].([]any)
	r["items"], r["certificate_serial"] = []any{items[2], items[3], items[5]}, "1a"
	r["cloud"] = map[string]any{
		"account": cloudAccount, "region": "eu-central-1", "replica_region": "eu-west-1",
		"admin_role": cloudRole("admin"), "ceremony_role": cloudRole("ceremony"), "break_glass_role": cloudRole("glass"), "deletion_role": cloudRole("deletion"),
		"keys": []any{cloudKeyDoc("x509-root", cloudKey), cloudKeyDoc("openpgp-primary", otherKey)},
	}
	return m
}

func TestThePlanOfTheRenewalOfACloudRoot(t *testing.T) {
	data := canonicalDoc(t, cloudRenewalDoc(), nil)
	p, err := files.ReadPlan(data)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := p.Canonical(); err != nil || !bytes.Equal(again, data) || p.Renewal.Cloud == nil {
		t.Errorf("written back as %s, %v", again, err)
	}
	renewal := func(m map[string]any) map[string]any { return m["renewal"].(map[string]any) }
	in := func(member string, v any) func(map[string]any) {
		return func(m map[string]any) { renewal(m)["cloud"].(map[string]any)[member] = v }
	}
	key := func(i int, member string, v any) func(map[string]any) {
		return func(m map[string]any) {
			renewal(m)["cloud"].(map[string]any)["keys"].([]any)[i].(map[string]any)[member] = v
		}
	}
	both := func(all ...func(map[string]any)) func(map[string]any) {
		return func(m map[string]any) {
			for _, f := range all {
				f(m)
			}
		}
	}
	changed := both(key(0, "policy_before_sha256", dg('7')), key(0, "replica_policy_before_sha256", dg('8')))
	if p, err = files.ReadPlan(canonicalDoc(t, cloudRenewalDoc(), changed)); err != nil || !p.Renewal.Cloud.Keys[0].Changed() || p.Renewal.Cloud.Keys[1].Changed() {
		t.Errorf("a changed policy: %v", err)
	}
	for name, c := range map[string]struct {
		edit   func(map[string]any)
		member string
	}{
		"version 1":     {set("version", 1), "member version: is 1"},
		"a card beside": {setIn("renewal", "card", "root-a"), "renewal.cloud: stands beside a root card"},
		"a row beside":  {setIn("renewal", "row", 3), "renewal.cloud: stands beside a root card"},
		"no place of the keys": {func(m map[string]any) {
			delete(renewal(m), "cloud")
			m["version"], renewal(m)["card"], renewal(m)["card_serial"], renewal(m)["row"] = 1, "root-a", "1234567", 3
		}, "root.store"},
		"a root on a card":             {setIn("root", "store", "piv"), "root.store"},
		"no serial":                    {func(m map[string]any) { delete(renewal(m), "certificate_serial") }, "renewal.certificate_serial"},
		"an account that is none":      {in("account", "12"), "renewal.cloud.account"},
		"one Region twice":             {in("replica_region", "eu-central-1"), "renewal.cloud.replica_region"},
		"a role that is none":          {in("ceremony_role", "ceremony"), "renewal.cloud.ceremony_role"},
		"the keys of a certificate":    {in("keys", []any{cloudKeyDoc("x509-root", cloudKey)}), "renewal.cloud.keys"},
		"no keys":                      {in("keys", []any{}), "renewal.cloud.keys"},
		"a key of another Region":      {both(key(0, "key_arn", cloudKey("eu-north-1"))), "renewal.cloud.keys"},
		"a replica of another Region":  {key(1, "replica_arn", otherKey("eu-north-1")), "renewal.cloud.keys"},
		"a replica of another key":     {key(0, "replica_arn", otherKey("eu-west-1")), "renewal.cloud.keys.replica_arn"},
		"one digest before":            {key(0, "policy_before_sha256", dg('7')), "renewal.cloud.keys.policy_before_sha256"},
		"a change that is none":        {both(key(0, "policy_before_sha256", dg('8')), key(0, "replica_policy_before_sha256", dg('8'))), "neither policy changed"},
		"no digest of a policy":        {key(1, "policy_sha256", ""), "renewal.cloud.keys.policy_sha256"},
		"a digest before that is none": {both(key(0, "policy_before_sha256", "7"), key(0, "replica_policy_before_sha256", dg('8'))), "policy_before_sha256"},
	} {
		_, err := files.ReadPlan(canonicalDoc(t, cloudRenewalDoc(), c.edit))
		wantWords(t, name, err, c.member)
	}
}

// cloudRenewedDoc is the record of the renewal of a root in the cloud key service.
func cloudRenewedDoc() map[string]any {
	m := cloudRecordDoc()
	m["applied"] = []any{map[string]any{"change": "renew", "object": "roots/A"}, map[string]any{"change": "renew", "object": "root-list"}}
	m["root"] = map[string]any{"label": "A", "store": "aws-kms", "x509": strings.Repeat("b", 64), "openpgp": strings.Repeat("a", 40)}
	set := "trust/2-0a1b2c3d/"
	m["artifacts"] = []any{ref(set+"ca-bundle.pem", '1'), ref(set+"keyring.gpg", '2'), ref(set+"root-list.json", '3'), ref(set+"root-list.jws", '4')}
	m["trust_sequence"] = 2
	delete(m, "births_sha256")
	delete(m, "revocations")
	return m
}

func TestTheRecordOfTheRenewalOfACloudRoot(t *testing.T) {
	data := canonicalDoc(t, cloudRenewedDoc(), nil)
	r, err := files.ReadRecord(data)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := r.Canonical(); err != nil || !bytes.Equal(again, data) || r.LowestVersion() != 2 {
		t.Errorf("written back as %s, %v", again, err)
	}
	certificate := func(m map[string]any) {
		delete(m["root"].(map[string]any), "openpgp")
		m["cloud_root"].(map[string]any)["keys"] = m["cloud_root"].(map[string]any)["keys"].([]any)[:1]
		list := m["artifacts"].([]any)
		m["artifacts"] = []any{list[0], list[2], list[3]}
	}
	if _, err := files.ReadRecord(canonicalDoc(t, cloudRenewedDoc(), certificate)); err != nil {
		t.Errorf("a certificate root: %v", err)
	}
	for name, c := range map[string]struct {
		edit   func(map[string]any)
		member string
	}{
		"no keys": {func(m map[string]any) {
			delete(m, "cloud_root")
			m["confirmation"].(map[string]any)["by"] = "name"
		}, "cloud_root: is required"},
		"a key less": {func(m map[string]any) {
			certificate(m)
			m["root"].(map[string]any)["openpgp"] = strings.Repeat("a", 40)
		}, "cloud_root.keys"},
		"a session of no role": {setIn("cloud_root", "role_session", cloudRole("ceremony")), "cloud_root.role_session"},
		"a file more": {func(m map[string]any) {
			m["artifacts"] = append([]any{ref("roots/A/root.json", '6')}, m["artifacts"].([]any)...)
		}, "artifacts"},
		"a file less":        {func(m map[string]any) { m["artifacts"] = m["artifacts"].([]any)[1:] }, "artifacts"},
		"a reason of a card": {set("root_reason", "the other card is away"), "root_reason"},
		"a root on a card":   {setIn("root", "store", "piv"), "cloud_root"},
		"a run that stopped": {set("outcome", "stopped"), ""},
	} {
		_, err := files.ReadRecord(canonicalDoc(t, cloudRenewedDoc(), c.edit))
		wantWords(t, name, err, c.member)
	}
}

func TestTheSessionOfARole(t *testing.T) {
	session := func(role string) string { return "arn:aws:sts::" + cloudAccount + ":assumed-role/" + role + "/person" }
	for _, c := range []struct {
		session, role string
		want          bool
	}{
		{session("ceremony"), cloudRole("ceremony"), true},
		{session("ceremony"), cloudRole("a/path/ceremony"), true},
		{session("ceremony"), cloudRole("admin"), false},
		{session("path"), cloudRole("path/ceremony"), false},
		{strings.Replace(session("ceremony"), cloudAccount, strings.Repeat("4321", 3), 1), cloudRole("ceremony"), false},
		{strings.Replace(session("ceremony"), "arn:aws:", "arn:aws-cn:", 1), cloudRole("ceremony"), false},
		{cloudRole("ceremony"), cloudRole("ceremony"), false},
		{session("ceremony"), "", false},
		{"", cloudRole("ceremony"), false},
	} {
		if got := files.SessionOfRole(c.session, c.role); got != c.want {
			t.Errorf("SessionOfRole(%q, %q) = %v", c.session, c.role, got)
		}
	}
}

// The attempt of the birth of a cloud root names no root: there is none yet.
func TestTheAttemptOfTheBirthOfACloudRoot(t *testing.T) {
	birth := &files.Plan{CloudBirth: &files.CloudBirthPlan{}}
	wantWords(t, "an attempt with a root", files.CheckBirthAttempt(&files.Attempt{Root: "A"}, birth), "root")
	if err := files.CheckBirthAttempt(&files.Attempt{}, birth); err != nil {
		t.Error(err)
	}
}
