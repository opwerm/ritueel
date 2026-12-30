package files_test

import (
	"bytes"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

func evidenceKey() *files.CloudKeyEvidence {
	arn := cloudRoot().StoreRef.X509ARN
	return &files.CloudKeyEvidence{KeyARN: arn, Spec: files.CloudKeySpec, Usage: files.CloudKeyUsage, Origin: files.CloudKeyOrigin, MultiRegion: true,
		State: files.CloudKeyState, ReplicaARN: files.CloudReplicaARN(arn, "eu-west-1"), Tags: map[string]string{"ritueel:root": "A"},
		PublicKeySHA256: strings.Repeat("a", 64), PolicySHA256: strings.Repeat("b", 64)}
}

func evidenceResult() *files.CloudResult {
	r := &files.CloudResult{Version: 1, Store: files.StoreAWSKMS, RoleSession: cloudSession(), CheckedAt: "2026-12-30T10:00:00Z",
		Keys: []files.CloudResultKey{{Purpose: "x509-root", KeyARN: cloudRoot().StoreRef.X509ARN}}}
	for _, c := range files.CloudChecks {
		r.Keys[0].Checks = append(r.Keys[0].Checks, files.CloudResultCheck{Check: c, Outcome: files.CloudCheckPassed})
	}
	return r
}

func TestCloudKeyEvidenceHasOneForm(t *testing.T) {
	data, err := evidenceKey().Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := files.ReadCloudKeyEvidence(data); err != nil {
		t.Fatal(err)
	}
	if _, err := files.ReadCloudKeyEvidence(append(bytes.Clone(data), '\n')); err == nil {
		t.Error("another form is read")
	}
	if _, err := files.ReadCloudKeyEvidence(bytes.Replace(data, []byte("{"), []byte(`{"more":1,`), 1)); err == nil {
		t.Error("an unknown member is read")
	}
	for name, change := range map[string]func(*files.CloudKeyEvidence){
		"no key":         func(e *files.CloudKeyEvidence) { e.KeyARN = "" },
		"no replica":     func(e *files.CloudKeyEvidence) { e.ReplicaARN = "" },
		"the key twice":  func(e *files.CloudKeyEvidence) { e.ReplicaARN = e.KeyARN },
		"another spec":   func(e *files.CloudKeyEvidence) { e.Spec = "ECC_NIST_P256" },
		"another usage":  func(e *files.CloudKeyEvidence) { e.Usage = "ENCRYPT_DECRYPT" },
		"another origin": func(e *files.CloudKeyEvidence) { e.Origin = "EXTERNAL" },
		"another state":  func(e *files.CloudKeyEvidence) { e.State = "Disabled" },
		"one Region":     func(e *files.CloudKeyEvidence) { e.MultiRegion = false },
		"no tags":        func(e *files.CloudKeyEvidence) { e.Tags = nil },
		"no key digest":  func(e *files.CloudKeyEvidence) { e.PublicKeySHA256 = "" },
		"no policy":      func(e *files.CloudKeyEvidence) { e.PolicySHA256 = "x" },
	} {
		e := evidenceKey()
		change(e)
		if _, err := e.Canonical(); err == nil {
			t.Error(name, "is written")
		}
	}
}

func TestCloudResultHoldsEveryCheckPassed(t *testing.T) {
	data, err := evidenceResult().Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := files.ReadCloudResult(data); err != nil {
		t.Fatal(err)
	}
	if _, err := files.ReadCloudResult(data[1:]); err == nil {
		t.Error("a cut file is read")
	}
	for name, change := range map[string]func(*files.CloudResult){
		"another version": func(r *files.CloudResult) { r.Version = 2 },
		"another store":   func(r *files.CloudResult) { r.Store = "piv" },
		"no session":      func(r *files.CloudResult) { r.RoleSession = "" },
		"no time":         func(r *files.CloudResult) { r.CheckedAt = "" },
		"no key":          func(r *files.CloudResult) { r.Keys = nil },
		"no ARN":          func(r *files.CloudResult) { r.Keys[0].KeyARN = "x" },
		"a check missing": func(r *files.CloudResult) { r.Keys[0].Checks = r.Keys[0].Checks[1:] },
		"a check refused": func(r *files.CloudResult) { r.Keys[0].Checks[4].Outcome = "refused" },
	} {
		r := evidenceResult()
		change(r)
		if _, err := r.Canonical(); err == nil {
			t.Error(name, "is written")
		}
	}
}
