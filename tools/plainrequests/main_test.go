package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

var folder = filepath.Join("..", "..", "testdata", "hand-off", "plain", "real")

// Each file of the folder is a case, and what the manifest says about a request is what the file holds.
func TestTheManifestSaysWhatEachFileHolds(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(folder, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	var named, there []string
	programs := map[string]bool{}
	for _, c := range m.Cases {
		named = append(named, c.Request)
		file, err := os.ReadFile(filepath.Join(folder, c.Request))
		if err != nil {
			t.Fatal(err)
		}
		got, err := describe(file)
		if err != nil {
			t.Fatalf("%s: %v", c.ID, err)
		}
		if !reflect.DeepEqual(got, c.Members) {
			t.Errorf("%s: the file holds\n%+v\nand the manifest says\n%+v", c.ID, got, c.Members)
		}
		if c.Version == "" || len(c.Day) != len("2006-01-02") || c.MadeBy == "" {
			t.Errorf("%s: the version, the day or the way it was made is missing", c.ID)
		}
		if (c.Expect == "refused") != (c.Reason != "") || (c.Expect != "signed" && c.Expect != "refused") {
			t.Errorf("%s: expects %q with the reason %q", c.ID, c.Expect, c.Reason)
		}
		// Only a P-384 key is signed, with a signature made with SHA-384 (record 0024, rule 7).
		good := got.Key == "ECDSA P-384" && got.Signature == "ECDSA-SHA384"
		if good != (c.Expect == "signed") {
			t.Errorf("%s: a %s key with %s cannot be %s", c.ID, got.Key, got.Signature, c.Expect)
		}
		if c.Expect == "signed" {
			programs[c.Program] = true
		}
	}
	entries, err := os.ReadDir(folder)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != "manifest.json" {
			there = append(there, e.Name())
		}
	}
	slices.Sort(named)
	slices.Sort(there)
	if !slices.Equal(named, there) {
		t.Errorf("the folder has %v and the manifest names %v", there, named)
	}
	if !programs["OpenBao"] {
		t.Error("no request of OpenBao that is signed")
	}
}

func TestAFileThatIsNotOneRequestIsRefused(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(folder, "openbao-guide.csr.pem"))
	if err != nil {
		t.Fatal(err)
	}
	two := strings.TrimRight(string(raw), "\n") + "\n" + string(raw)
	for name, file := range map[string]string{
		"empty": "", "no PEM": "hello", "two blocks": two,
		"another label": "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n",
		"not a request": "-----BEGIN CERTIFICATE REQUEST-----\nMAA=\n-----END CERTIFICATE REQUEST-----\n",
	} {
		if _, err := describe([]byte(file)); err == nil {
			t.Errorf("%s: described", name)
		}
	}
}
