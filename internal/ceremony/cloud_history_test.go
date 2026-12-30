//go:build linux || darwin

package ceremony_test

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/history"
)

// klSpoil changes one file of a bundle and gives every file that names its digest the new one, so that the check of the history has nothing but the
// changed text to find.
func klSpoil(t *testing.T, dir, name string, change func(string) string) {
	t.Helper()
	at := filepath.Join(dir, filepath.FromSlash(name))
	was, err := os.ReadFile(at)
	if err != nil {
		t.Fatal(err)
	}
	now := []byte(change(string(was)))
	if bytes.Equal(was, now) {
		t.Fatalf("%s did not change", name)
	}
	if err := os.WriteFile(at, now, 0o600); err != nil {
		t.Fatal(err)
	}
	from, to := files.Digest(was), files.Digest(now)
	var named []string
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || path == at {
			return err
		}
		data, err := os.ReadFile(path)
		if err == nil && bytes.Contains(data, []byte(from)) {
			rel, _ := filepath.Rel(dir, path)
			named = append(named, filepath.ToSlash(rel))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range named {
		if data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(n))); err == nil && bytes.Contains(data, []byte(from)) {
			klSpoil(t, dir, n, func(s string) string { return strings.ReplaceAll(s, from, to) })
		}
	}
}

// klChange is one change of a spoiled history: in the file, the old text and the new one. ONE is the ceremony, KEY the unique part of the name of the
// first key, POLICY and BEFORE the digests of its policy, and PIN that of its public key.
type klChange struct{ file, from, to string }

func klSpoiled(t *testing.T, w *klW, ceremonyName string, cases map[string]struct {
	want    string
	changes []klChange
}) {
	t.Helper()
	root, err := files.ReadRootJSON(w.read("roots/A/root.json"))
	if err != nil {
		t.Fatal(err)
	}
	key := w.record(ceremonyName).CloudRoot.Keys[0]
	id := key.KeyARN[strings.LastIndex(key.KeyARN, "mrk-")+len("mrk-"):]
	fill := strings.NewReplacer("ONE", ceremonyName, "KEY", id, "POLICY", key.PolicySHA256, "BEFORE", key.PolicyBefore, "ZERO", strings.Repeat("0", 64),
		"PIN", root.X509SPKISHA256, "OTHER", strings.Repeat("0", len(id))).Replace
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "bundle")
			if err := os.CopyFS(dir, os.DirFS(w.dir)); err != nil {
				t.Fatal(err)
			}
			for _, x := range c.changes {
				klSpoil(t, dir, fill(x.file), func(s string) string { return strings.ReplaceAll(s, fill(x.from), fill(x.to)) })
			}
			rep, err := history.Check(context.Background(), pfOpen(t, dir))
			if err != nil {
				t.Fatal(err)
			}
			if got := fmt.Sprintf("%+v", rep.Findings); !strings.Contains(got, c.want) {
				t.Errorf("no finding says %q:\n%s", c.want, strings.ReplaceAll(got, "} {", "}\n{"))
			}
		})
	}
}

func TestCloudRootHistorySpoiled(t *testing.T) {
	w := klNew(t, true)
	done, err := w.run(aoClock, klRun{})
	if err != nil {
		t.Fatal(err)
	}
	const (
		record, plan, births = "history/ONE/record.json", "history/ONE/plan.json", "history/ONE/births.jsonl"
		root, evidence       = "roots/A/root.json", "roots/A/attestation/"
	)
	klSpoiled(t, w, done.Ceremony, map[string]struct {
		want    string
		changes []klChange
	}{
		"a session of another role":    {"its cloud_root names a session of another role", []klChange{{record, "assumed-role/ceremony/", "assumed-role/other/"}}},
		"another key in the record":    {"its cloud_root names another key or replica of the purpose x509-root", []klChange{{record, "mrk-KEY", "mrk-OTHER"}}},
		"another key in root.json":     {"the root.json of A names another key of the purpose x509-root", []klChange{{root, "mrk-KEY", "mrk-OTHER"}}},
		"another pin in root.json":     {"has not the X.509 key that the root.json of A pins", []klChange{{root, "PIN", "ZERO"}}},
		"another digest of the policy": {"has not the digest that its cloud_root gives the key policy", []klChange{{record, `"policy_sha256":"POLICY"`, `"policy_sha256":"ZERO"`}}},
		"another digest of the policy of the replica": {"has not the digest that its cloud_root gives the key policy",
			[]klChange{{record, `"replica_policy_sha256":"POLICY"`, `"replica_policy_sha256":"ZERO"`}}},
		"another key in the evidence":     {"is not of the key that the journal of births names", []klChange{{evidence + "x509-root.key.json", "mrk-KEY", "mrk-OTHER"}}},
		"another digest in the evidence":  {"has another digest of the key policy than its cloud_root", []klChange{{evidence + "x509-root.key.json", "POLICY", "ZERO"}}},
		"another session in the result":   {"names another session than its cloud_root", []klChange{{evidence + "result.json", "assumed-role/ceremony/", "assumed-role/other/"}}},
		"another key in the result":       {"is not of the keys of the journal of births", []klChange{{evidence + "result.json", "mrk-KEY", "mrk-OTHER"}}},
		"an evidence file that is no one": {"cannot be read", []klChange{{evidence + "result.json", `"store"`, `"stere"`}}},
		"another key in the journal":      {"than the journal of births", []klChange{{births, "mrk-KEY", "mrk-OTHER"}}},
		"another label in the plan":       {"its plan is not the plan of the birth of this label", []klChange{{plan, `"label":"A"`, `"label":"B"`}, {plan, `"object":"A"`, `"object":"B"`}, {plan, "roots/A/", "roots/B/"}}},
		"another number of the trust set": {"its plan cannot be read", []klChange{{plan, `"trust_sequence":1`, `"trust_sequence":2`}}},
		"no test mark":                    {"do not agree whether this is a test root", []klChange{{root, `"test":true,`, ``}}},
	})
}

func TestCloudRenewalHistorySpoiled(t *testing.T) {
	const record, plan = "history/ONE/record.json", "history/ONE/plan.json"
	type changes = map[string]struct {
		want    string
		changes []klChange
	}
	t.Run("the policy is the same", func(t *testing.T) {
		w, now := klBorn(t, true)
		done, err := w.run(now, klRun{})
		if err != nil {
			t.Fatal(err)
		}
		klSpoiled(t, w, done.Ceremony, changes{
			"a session of another role":  {"its cloud_root names a session of another role", []klChange{{record, "assumed-role/ceremony/", "assumed-role/other/"}}},
			"not the keys of the plan":   {"its cloud_root does not hold the keys of its plan", []klChange{{record, "mrk-KEY", "mrk-OTHER"}}},
			"not the policy of the plan": {"its cloud_root does not hold the keys of its plan", []klChange{{record, "POLICY", "ZERO"}}},
			"another key":                {"names another key or replica of the purpose x509-root than the ceremony before it", []klChange{{plan, "mrk-KEY", "mrk-OTHER"}, {record, "mrk-KEY", "mrk-OTHER"}}},
			"a change that is not said":  {"does not say how the key policy of the purpose x509-root differs", []klChange{{plan, "POLICY", "ZERO"}, {record, "POLICY", "ZERO"}}},
		})
	})
	t.Run("the policy changed", func(t *testing.T) {
		w, now := klBorn(t, true)
		w.klPolicy(w.record(w.firstCeremony()).CloudRoot.Keys[0].KeyARN, `"Sid": "Read"`, `"Sid": "Look"`)
		done, err := w.run(now, klRun{})
		if err != nil {
			t.Fatal(err)
		}
		before := `"policy_before_sha256":"`
		klSpoiled(t, w, done.Ceremony, changes{
			"another digest before": {"does not say how the key policy of the purpose x509-root differs",
				[]klChange{{plan, before + "BEFORE", before + "ZERO"}, {record, before + "BEFORE", before + "ZERO"}}},
		})
	})
}
