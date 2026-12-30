package files_test

import (
	"bytes"
	"reflect"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// otherKey is the ARN of a second key.
func otherKey(region string) string {
	return strings.Replace(cloudKey(region), strings.Repeat("ab", 16), strings.Repeat("cd", 16), 1)
}

func cloudRoot() *files.RootJSON {
	r := companyRoot()
	r.Version, r.Store = 2, files.StoreAWSKMS
	r.StoreRef = &files.StoreRef{X509ARN: cloudKey("eu-central-1"), OpenPGPARN: otherKey("eu-central-1")}
	return r
}

func cloudCertificateRoot() *files.RootJSON {
	r := certificateRoot()
	r.Store, r.StoreRef = files.StoreAWSKMS, &files.StoreRef{X509ARN: cloudKey("eu-central-1")}
	return r
}

func TestTheRootFileOfACompanyRootInTheCloud(t *testing.T) {
	for _, r := range []*files.RootJSON{cloudRoot(), cloudCertificateRoot()} {
		b, err := r.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		got, err := files.ReadRootJSON(b)
		if err != nil || !reflect.DeepEqual(got, r) || !got.CompanyInCloud() || got.CompanyOnCard() || got.Born() || got.LowestVersion() != 2 {
			t.Errorf("read back %+v, %v", got, err)
		}
		if got.CloudKeyARN("x509-root") != cloudKey("eu-central-1") || got.CloudKeyARN("ssh") != "" {
			t.Error("the ARN of a key is not given by its purpose")
		}
		if files.CompanyAttestationPaths(got, false) != nil || files.CheckCompanyArtifacts(got, nil) != nil {
			t.Error("a root in the cloud has the files of a key on a card")
		}
	}
	if cloudRoot().CloudKeyARN("openpgp-primary") != otherKey("eu-central-1") || companyRoot().CloudKeyARN("x509-root") != "" {
		t.Error("the ARN of a key is not given by its purpose")
	}
	for name, c := range map[string]struct {
		change func(r *files.RootJSON)
		member string
	}{
		"version 1":                 {func(r *files.RootJSON) { r.Version = 1 }, "member version: is 1"},
		"no pin":                    {func(r *files.RootJSON) { r.X509SPKISHA256 = "" }, "x509_spki_sha256"},
		"no primary and no mark":    {func(r *files.RootJSON) { r.OpenPGPFingerprint, r.OpenPGPCreated, r.Revocations = "", "", nil }, "openpgp_fingerprint"},
		"no removal":                {func(r *files.RootJSON) { r.RemovalSHA256 = "" }, "removal_sha256"},
		"adopted":                   {func(r *files.RootJSON) { r.Adopted = true }, "adopted"},
		"a mark and a primary":      {func(r *files.RootJSON) { r.CertificateOnly = true }, "certificate_only"},
		"the serial of a card":      {func(r *files.RootJSON) { r.StoreRef.Serial = "1234567" }, "store_ref.serial"},
		"the row of a card":         {func(r *files.RootJSON) { r.StoreRef.Row = 3 }, "store_ref.row"},
		"no ARN":                    {func(r *files.RootJSON) { r.StoreRef.X509ARN = "" }, "store_ref.x509_arn"},
		"a key of one Region":       {func(r *files.RootJSON) { r.StoreRef.X509ARN = strings.Replace(r.StoreRef.X509ARN, "mrk-", "", 1) }, "store_ref.x509_arn"},
		"no ARN of the primary":     {func(r *files.RootJSON) { r.StoreRef.OpenPGPARN = "" }, "store_ref.openpgp_arn"},
		"one key for both":          {func(r *files.RootJSON) { r.StoreRef.OpenPGPARN = r.StoreRef.X509ARN }, "store_ref.openpgp_arn"},
		"a primary of other Region": {func(r *files.RootJSON) { r.StoreRef.OpenPGPARN = otherKey("eu-west-1") }, "store_ref.openpgp_arn"},
	} {
		r := cloudRoot()
		c.change(r)
		_, err := r.Canonical()
		wantWords(t, name, err, c.member)
	}
	r := cloudCertificateRoot()
	r.StoreRef.OpenPGPARN = otherKey("eu-central-1")
	_, err := r.Canonical()
	wantWords(t, "a certificate root with a primary", err, "store_ref.openpgp_arn")
	card := companyRoot()
	card.StoreRef.X509ARN = cloudKey("eu-central-1")
	_, err = card.Canonical()
	wantWords(t, "a card with an ARN", err, "store_ref.x509_arn")
}

func cloudSession() string {
	return "arn:aws:sts::" + cloudAccount + ":assumed-role/ceremony/person"
}

func cloudRecordDoc() map[string]any {
	m := applyDoc()
	m["version"], m["confirmation"] = 2, map[string]any{"by": "typed", "at": "2026-11-14T10:00:00Z"}
	m["applied"] = []any{map[string]any{"change": "make-cloud-key", "object": "A"}}
	set := "trust/1-0a1b2c3d/"
	artifacts := []any{ref("roots/A/root.json", '6')}
	for _, p := range files.CloudAttestationPaths("A", false) {
		artifacts = append(artifacts, ref(p, '7'))
	}
	m["artifacts"] = append(artifacts, ref(set+"ca-bundle.pem", '1'), ref(set+"keyring.gpg", '2'), ref(set+"root-list.json", '3'), ref(set+"root-list.jws", '4'))
	m["revocations"] = []any{
		map[string]any{"label": "A", "reason": "root-removal", "sha256": dg('1')},
		map[string]any{"label": "A", "reason": "compromised", "sha256": dg('2')},
		map[string]any{"label": "A", "reason": "superseded", "sha256": dg('3')},
	}
	m["trust_sequence"], m["births_sha256"], m["signatures_sha256"] = 1, dg('a'), dg('b')
	key := func(purpose string, arn func(string) string) any {
		return map[string]any{"purpose": purpose, "key_arn": arn("eu-central-1"), "replica_arn": arn("eu-west-1"),
			"policy_sha256": dg('8'), "replica_policy_sha256": dg('8')}
	}
	m["cloud_root"] = map[string]any{"role_session": cloudSession(), "keys": []any{key("x509-root", cloudKey), key("openpgp-primary", otherKey)}}
	return m
}

func TestTheRecordOfTheBirthOfACloudRoot(t *testing.T) {
	data := canonicalDoc(t, cloudRecordDoc(), nil)
	r, err := files.ReadRecord(data)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := r.Canonical(); err != nil || !bytes.Equal(again, data) || r.LowestVersion() != 2 {
		t.Errorf("written back as %s, %v", again, err)
	}
	if account, region := files.ARNPlace(r.CloudRoot.Keys[0].ReplicaARN); account != cloudAccount || region != "eu-west-1" {
		t.Errorf("the replica is in %q %q", account, region)
	}
	certificate := func(m map[string]any) {
		m["certificate_only"] = true
		m["cloud_root"].(map[string]any)["keys"] = m["cloud_root"].(map[string]any)["keys"].([]any)[:1]
		m["revocations"] = m["revocations"].([]any)[:1]
		m["artifacts"] = slices.DeleteFunc(m["artifacts"].([]any), func(a any) bool {
			p := a.(map[string]any)["path"].(string)
			return strings.Contains(p, "openpgp-primary") || strings.HasSuffix(p, "keyring.gpg")
		})
	}
	if r, err = files.ReadRecord(canonicalDoc(t, cloudRecordDoc(), certificate)); err != nil || !r.CertificateOnly {
		t.Errorf("a certificate root: %v", err)
	}
	key := func(i int, member string, v any) func(map[string]any) {
		return func(m map[string]any) {
			m["cloud_root"].(map[string]any)["keys"].([]any)[i].(map[string]any)[member] = v
		}
	}
	drop := func(list string, end string) func(map[string]any) {
		return func(m map[string]any) {
			m[list] = slices.DeleteFunc(m[list].([]any), func(a any) bool {
				s, _ := a.(map[string]any)[map[string]string{"artifacts": "path", "revocations": "reason"}[list]].(string)
				return strings.HasSuffix(s, end)
			})
		}
	}
	for name, c := range map[string]struct {
		edit func(map[string]any)
		says string
	}{
		"version 1":               {set("version", 1), "member version: is 1"},
		"no member":               {without("cloud_root"), "confirmation.by"},
		"no member, by its name":  {func(m map[string]any) { delete(m, "cloud_root"); m["confirmation"].(map[string]any)["by"] = "name" }, "cloud_root: is required"},
		"two labels":              {set("applied", []any{map[string]any{"change": "make-cloud-key", "object": "A"}, map[string]any{"change": "make-cloud-key", "object": "B"}}), "of one label"},
		"another change":          {set("applied", []any{map[string]any{"change": "adopt", "object": "A"}}), "only in the record of a ceremony that made or used a root"},
		"a session of a user":     {setIn("cloud_root", "role_session", cloudRole("ceremony")), "role_session"},
		"one key":                 {func(m map[string]any) { m["cloud_root"].(map[string]any)["keys"] = []any{} }, "cloud_root.keys: are not the keys"},
		"the keys turned around":  {func(m map[string]any) { slices.Reverse(m["cloud_root"].(map[string]any)["keys"].([]any)) }, "cloud_root.keys: are not the keys"},
		"no ARN":                  {key(0, "key_arn", "alias/root"), "key_arn"},
		"another replica":         {key(0, "replica_arn", otherKey("eu-west-1")), "replica_arn"},
		"the key as its replica":  {key(0, "replica_arn", cloudKey("eu-central-1")), "replica_arn"},
		"no digest of the policy": {key(1, "policy_sha256", ""), "keys.policy_sha256"},
		"no digest of the other":  {key(1, "replica_policy_sha256", "x"), "keys.replica_policy_sha256"},
		"an empty digest before":  {key(1, "policy_before_sha256", ""), "canonical form"},
		"one digest before":       {key(1, "policy_before_sha256", dg('9')), "stand together"},
		"a change at birth": {func(m map[string]any) {
			key(1, "policy_before_sha256", dg('9'))(m)
			key(1, "replica_policy_before_sha256", dg('9'))(m)
		}, "is absent in the record of a birth"},
		"no change": {func(m map[string]any) {
			key(1, "policy_before_sha256", dg('8'))(m)
			key(1, "replica_policy_before_sha256", dg('8'))(m)
		}, "neither policy changed"},
		"one key twice": {func(m map[string]any) {
			key(1, "key_arn", cloudKey("eu-central-1"))(m)
			key(1, "replica_arn", cloudKey("eu-west-1"))(m)
		}, "names one key twice"},
		"no root.json": {drop("artifacts", "root.json"), "artifacts"},
		"no result":    {drop("artifacts", "result.json"), "artifacts"},
		"no policy":    {drop("artifacts", "x509-root.policy.json"), "artifacts"},
		"another file": {func(m map[string]any) {
			m["artifacts"] = append(m["artifacts"].([]any), ref("roots/A/recovery.pub.pem", '1'))
		}, "artifacts"},
		"no keyring":              {drop("artifacts", "keyring.gpg"), "one trust set"},
		"another number":          {set("trust_sequence", 2), "one trust set"},
		"no number":               {without("trust_sequence"), "trust_sequence"},
		"no journal of births":    {without("births_sha256"), "births_sha256"},
		"no journal of the other": {without("signatures_sha256"), "signatures_sha256"},
		"no removal":              {drop("revocations", "root-removal"), "revocations"},
		"one revocation":          {drop("revocations", "superseded"), "revocations"},
		"a root that signs":       {set("root", map[string]any{"label": "A"}), "root"},
		"declined": {func(m map[string]any) {
			m["outcome"], m["declined"] = "declined", map[string]any{"stem": "a", "reason": "no"}
			without("births_sha256", "signatures_sha256", "revocations")(m)
		}, "an apply that was completed"},
	} {
		_, err := files.ReadRecord(canonicalDoc(t, cloudRecordDoc(), c.edit))
		wantWords(t, name, err, c.says)
	}
	other := applyDoc()
	other["version"], other["confirmation"], other["cloud_root"] = 2, map[string]any{"by": "typed"}, cloudRecordDoc()["cloud_root"]
	_, err = files.ReadRecord(encode(t, other, nil))
	wantWords(t, "a record of another kind", err, "is only in the record of a ceremony that made or used a root")
}
