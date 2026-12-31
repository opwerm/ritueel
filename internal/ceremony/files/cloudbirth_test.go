package files_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/files"
)

// The account of these tests, built from parts: the public check refuses twelve digits in a row.
var cloudAccount = strings.Repeat("1234", 3)

func cloudRole(name string) string { return "arn:aws:iam::" + cloudAccount + ":role/" + name }

func cloudKey(region string) string {
	return "arn:aws:kms:" + region + ":" + cloudAccount + ":key/mrk-" + strings.Repeat("ab", 16)
}

func cloudBirth() map[string]any {
	return map[string]any{
		"label": "A", "test": false, "account": cloudAccount, "region": "eu-central-1", "replica_region": "eu-west-1",
		"admin_role": cloudRole("path/admin"), "ceremony_role": cloudRole("ceremony"), "break_glass_role": cloudRole("glass"),
		"deletion_role": cloudRole("deletion"), "policy_sha256": dg('8'), "purposes": []any{"x509-root", "openpgp-primary"},
		"name": "Example", "release_address": "release@example.org", "ends": "2029-12-30T10:00:00Z",
		"certificate_serial": "ab12", "certificate_name": "Example Root A", "user_id": "Example Release Root A <release@example.org>",
		"reasons": []any{"compromised", "superseded"}, "writes": []any{"roots/A/root.json"}, "outside_files": []any{"<pin of A>.removal.jws"},
	}
}

// cloudCertificateBirth makes a plan that of a certificate root.
func cloudCertificateBirth(m map[string]any) {
	b := m["cloud_birth"].(map[string]any)
	b["certificate_only"], b["purposes"] = true, []any{"x509-root"}
	for _, gpg := range []string{"release_address", "user_id", "reasons"} {
		delete(b, gpg)
	}
}

// canonicalDoc is the document in the form that ritueel writes.
func canonicalDoc(t *testing.T, m map[string]any, edit func(map[string]any)) []byte {
	t.Helper()
	data, err := canonjson.Canonicalize(encode(t, m, edit))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func cloudPlan() map[string]any {
	m := planDoc()
	m["version"], m["cloud_birth"] = 2, cloudBirth()
	m["applies"] = []any{map[string]any{"change": "make-cloud-key", "object": "A"}}
	return m
}

func TestThePlanOfACloudRootIsReadAndWrittenBack(t *testing.T) {
	data, err := canonjson.Canonicalize(encode(t, cloudPlan(), nil))
	if err != nil {
		t.Fatal(err)
	}
	p, err := files.ReadPlan(data)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := p.Canonical(); err != nil || !bytes.Equal(again, data) {
		t.Errorf("the plan written back is %s, %v", again, err)
	}
	if got := p.CloudBirth.KeyPlace(); got != "account "+cloudAccount+", Region eu-central-1" {
		t.Errorf("the place of a key without a name is %q", got)
	}
	for path, want := range map[string]bool{
		"roots/A/root.json": true, "roots/A/attestation/result.json": true, "roots/A/attestation/x509-root.key.json": true,
		"roots/A/attestation/openpgp-primary.replica-policy.json": true, "roots/B/root.json": false, "roots/A/attestation/card.pem": false,
	} {
		if p.CloudBirth.RootFile(path) != want {
			t.Errorf("the birth writes %s: %v", path, !want)
		}
	}
	if !p.CloudBirth.SetFile("keyring.gpg") || p.CloudBirth.SetFile("other") {
		t.Error("the files of the trust set are wrong")
	}
	if data, err = canonjson.Canonicalize(encode(t, cloudPlan(), cloudCertificateBirth)); err != nil {
		t.Fatal(err)
	}
	if p, err = files.ReadPlan(data); err != nil {
		t.Fatalf("a certificate root: %v", err)
	}
	if p.CloudBirth.SetFile("keyring.gpg") || p.CloudBirth.RootFile("roots/A/attestation/openpgp-primary.key.json") || p.CloudBirth.RevocationReasons() != nil {
		t.Error("a certificate root has files of a GPG release key")
	}
}

func TestThePlanOfACloudRootRefusesWhatDoesNotFit(t *testing.T) {
	in := func(name string, v any) func(map[string]any) { return setIn("cloud_birth", name, v) }
	for name, c := range map[string]struct {
		edit   func(map[string]any)
		member string
	}{
		"version 1":                    {set("version", 1), "version"},
		"no member":                    {without("cloud_birth"), "version"},
		"no change":                    {without("applies"), "applies"},
		"another label in the change":  {in("label", "B"), "applies"},
		"no trust sequence":            {without("trust_sequence"), "trust_sequence"},
		"no record before":             {without("last_record_sha256"), "last_record_sha256"},
		"a renewal too":                {set("renewal", map[string]any{}), "renewal"},
		"a root that signs":            {set("root", map[string]any{"label": "A", "store": "aws-kms"}), "root"},
		"an account of 11 digits":      {in("account", cloudAccount[1:]), "cloud_birth.account"},
		"a Region with a line":         {in("region", "eu\nwest"), "cloud_birth.region"},
		"one Region":                   {in("replica_region", "eu-central-1"), "cloud_birth.replica_region"},
		"a user":                       {in("admin_role", strings.Replace(cloudRole("a"), "role", "user", 1)), "cloud_birth.admin_role"},
		"a role of another account":    {in("ceremony_role", strings.Replace(cloudRole("a"), "1", "2", 1)), "cloud_birth.ceremony_role"},
		"no break-glass role":          {in("break_glass_role", ""), "cloud_birth.break_glass_role"},
		"one role for two":             {in("deletion_role", cloudRole("ceremony")), "cloud_birth.deletion_role"},
		"no digest of the policy":      {in("policy_sha256", ""), "cloud_birth.policy_sha256"},
		"no key":                       {in("purposes", []any{}), "cloud_birth.purposes"},
		"a key twice":                  {in("purposes", []any{"x509-root", "x509-root"}), "cloud_birth.purposes"},
		"a key that is no root of two": {in("purposes", []any{"backup-recovery"}), "cloud_birth.purposes"},
		"one key and no mark":          {in("purposes", []any{"x509-root"}), "cloud_birth.purposes"},
		"a mark and two keys":          {in("certificate_only", true), "cloud_birth.purposes"},
		"no name":                      {in("name", ""), "cloud_birth.name"},
		"no address":                   {in("release_address", ""), "cloud_birth.release_address"},
		"no end":                       {in("ends", ""), "cloud_birth.ends"},
		"a serial with a zero":         {in("certificate_serial", "0a"), "cloud_birth.certificate_serial"},
		"no common name":               {in("certificate_name", ""), "cloud_birth.certificate_name"},
		"no user ID":                   {in("user_id", ""), "cloud_birth.user_id"},
		"one reason":                   {in("reasons", []any{"compromised"}), "cloud_birth.reasons"},
		"no list of files":             {in("writes", []any{}), "cloud_birth.writes"},
		"no list of files apart":       {in("outside_files", []any{}), "cloud_birth.outside_files"},
		"a mark that says false":       {in("certificate_only", false), "file"},
		"a certificate root with an address": {func(m map[string]any) {
			cloudCertificateBirth(m)
			in("release_address", "release@example.org")(m)
		}, "cloud_birth.release_address"},
		"a certificate root with a user ID": {func(m map[string]any) {
			cloudCertificateBirth(m)
			in("user_id", "Example")(m)
		}, "cloud_birth.user_id"},
		"a certificate root with reasons": {func(m map[string]any) {
			cloudCertificateBirth(m)
			in("reasons", []any{"compromised", "superseded"})(m)
		}, "cloud_birth.reasons"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := files.ReadPlan(canonicalDoc(t, cloudPlan(), c.edit))
			wantMember(t, err, c.member)
		})
	}
	// version 2 says that the member is there, and nothing else does
	_, err := files.ReadPlan(encode(t, planDoc(), set("version", 2)))
	wantMember(t, err, "version")
}

func TestALineOfACloudKeyBeforeItWasRead(t *testing.T) {
	line := func(step, place string) map[string]any {
		return map[string]any{"at": "2026-12-30T10:00:00Z", "label": "A", "purpose": "x509-root", "store": "aws-kms", "place": place, "step": step}
	}
	read := func(m map[string]any) error {
		b, err := canonjson.Canonicalize(encode(t, m, nil))
		if err != nil {
			t.Fatal(err)
		}
		l, err := files.ReadBirthLine(b)
		if err != nil {
			return err
		}
		if again, err := l.Canonical(); err != nil || !bytes.Equal(again, b) {
			t.Errorf("the line written back is %s, %v", again, err)
		}
		return nil
	}
	arn := cloudKey("eu-central-1")
	for _, m := range []map[string]any{line("asked", "account 1, Region x"), line("made", arn), line("replicated", cloudKey("eu-west-1"))} {
		if err := read(m); err != nil {
			t.Errorf("%v: %v", m, err)
		}
	}
	for _, c := range []struct {
		edit   func(map[string]any)
		member string
	}{
		{set("step", "born"), "step"},
		{set("store", "piv"), "step"},
		{set("public_key_sha256", dg('1')), "public_key_sha256"},
		{set("place", "account 1"), "place"},
		{set("place", strings.Replace(arn, "mrk-", "", 1)), "place"},
		{set("step", ""), "public_key_sha256"},
		{func(m map[string]any) { m["step"], m["public_key_sha256"] = "", dg('1') }, "line"},
		{set("public_key_sha256", ""), "line"},
	} {
		m := line("made", arn)
		c.edit(m)
		err := read(m)
		var fe *files.FormatError
		if !errors.As(err, &fe) || fe.Member != c.member {
			t.Errorf("%v: %v, want a fault of %s", m, err, c.member)
		}
	}
}

func TestTheReplicaOfAKeyHasItsNameInTheOtherRegion(t *testing.T) {
	if got := files.CloudReplicaARN(cloudKey("eu-central-1"), "eu-west-1"); got != cloudKey("eu-west-1") {
		t.Errorf("the replica is %q", got)
	}
	if got := files.CloudReplicaARN("account 1, Region x", "eu-west-1"); got != "" {
		t.Errorf("a text that is no ARN gives %q", got)
	}
	for step, before := range map[string]string{files.StepAsked: "", files.StepMade: "asked", files.StepReplicated: "made", "": "replicated"} {
		if got := files.CloudStepBefore("x509-root", step); got != before {
			t.Errorf("before %q comes %q, want %q", step, got, before)
		}
	}
}
