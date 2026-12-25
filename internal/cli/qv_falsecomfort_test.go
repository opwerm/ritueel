//go:build linux

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// qvDamage is one way to damage a copy of the bundle.
type qvDamage struct {
	name string
	do   func(c *qvCase)
}

// qvFlip changes the last byte of a file.
func qvFlip(c *qvCase, rel string) {
	b := c.read(rel)
	b[len(b)-1] ^= 1
	c.write(rel, b)
}

func qvAppend(c *qvCase, rel string, add string) { c.write(rel, append(c.read(rel), add...)) }

func qvDamages() []qvDamage {
	rec := qvCeremony
	return []qvDamage{
		{"record deleted", func(c *qvCase) { c.remove(rec + "/record.json") }},
		{"record last byte flipped", func(c *qvCase) { qvFlip(c, rec+"/record.json") }},
		{"record empty", func(c *qvCase) { c.write(rec+"/record.json", nil) }},
		{"record not canonical", func(c *qvCase) { qvAppend(c, rec+"/record.json", " ") }},
		{"record version 2", func(c *qvCase) {
			b := strings.Replace(string(c.read(rec+"/record.json")), `"version":1,"wanted"`, `"version":2,"wanted"`, 1)
			if b == string(c.read(rec+"/record.json")) {
				c.t.Fatal("the version was not changed")
			}
			c.write(rec+"/record.json", []byte(b))
		}},
		{"record is not JSON", func(c *qvCase) { c.write(rec+"/record.json", []byte("not json")) }},
		{"transcript deleted", func(c *qvCase) { c.remove(rec + "/transcript.txt") }},
		{"transcript changed", func(c *qvCase) { qvAppend(c, rec+"/transcript.txt", "x") }},
		{"plan deleted", func(c *qvCase) { c.remove(rec + "/plan.json") }},
		{"plan changed", func(c *qvCase) { qvFlip(c, rec+"/plan.json") }},
		{"signatures deleted", func(c *qvCase) { c.remove(rec + "/signatures.jsonl") }},
		{"signatures changed", func(c *qvCase) { qvAppend(c, rec+"/signatures.jsonl", "x") }},
		{"births deleted", func(c *qvCase) { c.remove(rec + "/births.jsonl") }},
		{"births changed", func(c *qvCase) { qvAppend(c, rec+"/births.jsonl", "x") }},
		{"attempt deleted", func(c *qvCase) { c.remove(rec + "/attempt.json") }},
		{"attempt changed", func(c *qvCase) { qvFlip(c, rec+"/attempt.json") }},
		{"wanted changed", func(c *qvCase) { qvAppend(c, rec+"/wanted/ritueel.yaml", "#") }},
		{"wanted deleted", func(c *qvCase) { c.remove(rec + "/wanted") }},
		{"root.json deleted", func(c *qvCase) { c.remove("roots/A/root.json") }},
		{"root.json changed", func(c *qvCase) { qvFlip(c, "roots/A/root.json") }},
		{"roots folder deleted", func(c *qvCase) { c.remove("roots") }},
		{"trust folder deleted", func(c *qvCase) { c.remove("trust") }},
		{"trust set deleted", func(c *qvCase) { c.remove(c.glob("trust/1-*")) }},
		{"certificate deleted", func(c *qvCase) { c.remove(c.glob("trust/1-*/*.pgp")) }},
		{"certificate changed", func(c *qvCase) { qvFlip(c, c.glob("trust/1-*/*.pgp")) }},
		{"armoured copy deleted", func(c *qvCase) { c.remove(c.glob("trust/1-*/*.asc")) }},
		{"armoured copy changed", func(c *qvCase) { qvFlip(c, c.glob("trust/1-*/*.asc")) }},
		{"stray file in the trust set", func(c *qvCase) { c.write(filepath.Dir(c.glob("trust/1-*/*.pgp"))+"/stray.txt", []byte("x")) }},
		{"second trust set", func(c *qvCase) { c.write("trust/2-deadbeef/x.pgp", []byte("x")) }},
		{"trust set renamed", func(c *qvCase) {
			d := c.glob("trust/1-*")
			if err := os.Rename(c.path(d), c.path("trust/1-00000000")); err != nil {
				c.t.Fatal(err)
			}
		}},
		{"ceremony folder copied (a fork)", func(c *qvCase) { rcCopyTree(c.t, c.path(rec), c.path("history/20261121T000000Z-apply")) }},
		{"ceremony folder renamed", func(c *qvCase) {
			if err := os.Rename(c.path(rec), c.path("history/20261121T000000Z-apply")); err != nil {
				c.t.Fatal(err)
			}
		}},
		{"record copied to a folder of its own", func(c *qvCase) { c.write("history/20261121T000000Z-apply/record.json", c.read(rec+"/record.json")) }},
		{"stray folder in history", func(c *qvCase) { c.write("history/zzz/x", []byte("x")) }},
		{"stray file in history", func(c *qvCase) { c.write("history/note.txt", []byte("x")) }},
		{"history deleted", func(c *qvCase) { c.remove("history") }},
		{"history is a file", func(c *qvCase) { c.remove("history"); c.write("history", []byte("x")) }},
		{"history and trust deleted", func(c *qvCase) { c.remove("history"); c.remove("trust") }},
		{"history is a link", func(c *qvCase) {
			c.t.Helper()
			if err := os.Rename(c.path("history"), c.path("elsewhere")); err != nil {
				c.t.Fatal(err)
			}
			if err := os.Symlink("elsewhere", c.path("history")); err != nil {
				c.t.Fatal(err)
			}
		}},
		{"record is a link", func(c *qvCase) {
			b := c.read(rec + "/record.json")
			c.remove(rec + "/record.json")
			c.write("elsewhere.json", b)
			if err := os.Symlink("../../elsewhere.json", c.path(rec+"/record.json")); err != nil {
				c.t.Fatal(err)
			}
		}},
		{"ceremony folder is a link", func(c *qvCase) {
			if err := os.Symlink(rec, c.path("history/20261121T000000Z-apply")); err != nil {
				c.t.Fatal(err)
			}
		}},
		{"record is a folder", func(c *qvCase) { c.remove(rec + "/record.json"); c.write(rec+"/record.json/x", []byte("x")) }},
		{"record unreadable", func(c *qvCase) {
			if err := os.Chmod(c.path(rec+"/record.json"), 0); err != nil {
				c.t.Fatal(err)
			}
		}},
		{"root.json unreadable", func(c *qvCase) {
			if err := os.Chmod(c.path("roots/A/root.json"), 0); err != nil {
				c.t.Fatal(err)
			}
		}},
		{"stray file in roots", func(c *qvCase) { c.write("roots/A/note.txt", []byte("x")) }},
		{"second root folder", func(c *qvCase) { c.write("roots/B/root.json", c.read("roots/A/root.json")) }},
	}
}

// qvHistoryWant is what check history and status say of each damage: the exit code of check history and the exit code of status. A
// damage that is not in the table is a mistake of the test.
var qvHistoryWant = map[string][2]int{
	"record deleted": {0, 12}, "record last byte flipped": {3, 12}, "record empty": {3, 12}, "record not canonical": {3, 12},
	"record version 2": {3, 12}, "record is not JSON": {3, 12}, "transcript deleted": {3, 12}, "transcript changed": {3, 12},
	"plan deleted": {3, 12}, "plan changed": {3, 12}, "signatures deleted": {3, 12}, "signatures changed": {3, 12},
	"births deleted": {3, 12}, "births changed": {3, 12}, "attempt deleted": {3, 12}, "attempt changed": {3, 12},
	"wanted changed": {3, 12}, "wanted deleted": {3, 12}, "root.json deleted": {3, 12}, "root.json changed": {3, 12},
	"roots folder deleted": {3, 12}, "trust folder deleted": {3, 12}, "trust set deleted": {3, 12}, "certificate deleted": {3, 12},
	"certificate changed": {3, 12}, "armoured copy deleted": {3, 12}, "armoured copy changed": {3, 12},
	"stray file in the trust set": {3, 12}, "second trust set": {3, 12}, "trust set renamed": {3, 12},
	"ceremony folder copied (a fork)": {3, 12}, "ceremony folder renamed": {3, 12}, "record copied to a folder of its own": {3, 12},
	"stray folder in history": {0, 0}, "stray file in history": {0, 0}, "history deleted": {3, 12}, "history is a file": {1, 1},
	"history and trust deleted": {0, 12}, "history is a link": {1, 1}, "record is a link": {3, 12}, "ceremony folder is a link": {3, 12},
	"record is a folder": {3, 12}, "record unreadable": {1, 1}, "root.json unreadable": {1, 1}, "stray file in roots": {0, 12},
	"second root folder": {0, 12},
}

// For every damaged copy where check history ends with exit 3, status ends with exit 12, names the code of each failing finding of check
// history, in its order, and prints no fact of the key; where check history fails in any other way, status fails the same way and never says
// that nothing is due; and the two never disagree about a clean history in the other direction.
func qvFalseComfortHistory(t *testing.T, fx *rcFixture) {
	for _, d := range qvDamages() {
		t.Run(d.name, func(t *testing.T) {
			want, ok := qvHistoryWant[d.name]
			if !ok {
				t.Fatal("no expectation")
			}
			c := qvNew(t, fx)
			d.do(c)
			now := qvAdopted.Add(24 * time.Hour)
			hj := c.run(now, "--dir", c.bundle, "--output", "json", "check", "history")
			s := c.status(now)
			if int(hj.code) != want[0] || s.Code != want[1] {
				t.Errorf("check history %d, status %d (%v), want %v", int(hj.code), s.Code, s.names(), want)
			}
			if hj.code == ExitRefused {
				if s.Code != 12 || s.Outcome != "critical" {
					t.Fatalf("check history refuses and status says %d %s: %v", s.Code, s.Outcome, s.names())
				}
				var h struct {
					Reasons []string `json:"reasons"`
				}
				if err := json.Unmarshal([]byte(hj.stdout), &h); err != nil {
					t.Fatal(err)
				}
				var got []string
				for _, f := range s.Findings {
					if f.Kind == "history" {
						if f.Level != "critical" || f.ExpiresAt != "" || f.DaysLeft != nil {
							t.Errorf("%+v", f)
						}
						got = append(got, f.Name)
					}
				}
				if len(h.Reasons) == 0 || strings.Join(got, ",") != strings.Join(h.Reasons, ",") {
					t.Errorf("status names %v, check history %v", got, h.Reasons)
				}
				if s.showsKey(fx.fingerprint) || s.showsHistory() {
					t.Errorf("a fact of the key or of the history is shown:\n%s", s.text.stdout)
				}
			}
			if hj.code != ExitOK && s.Code == 0 {
				t.Errorf("check history %d and status says nothing is due", int(hj.code))
			}
			if s.Code == 1 {
				if s.text.stdout != "" || s.Outcome != "failed" || len(s.Findings) != 0 {
					t.Errorf("a failed run has output: %q %v", s.text.stdout, s.names())
				}
				if _, has := s.obj["findings"]; has {
					t.Error("a findings member on a failed run")
				}
				if _, has := s.obj["error"]; !has {
					t.Error("no error member")
				}
			}
		})
	}
}

// Changes of the record and of root.json that keep the history clean. Status never says "nothing is due" of a bundle that holds a key that
// it cannot verify: it is critical, and shows no key.
func qvFalseComfortRecords(t *testing.T, fx *rcFixture) {
	want := map[string][3]any{
		// check history, status, the findings of status
		"record: a test root":                {0, 12, "critical root key-state-not-verified"},
		"record: no revocations":             {0, 11, "alert root key-not-judged"},
		"record: no root file listed":        {0, 12, "critical root key-state-not-verified"},
		"root.json: not adopted":             {0, 12, "critical root key-state-not-verified"},
		"root.json: other fingerprint":       {0, 12, "critical root key-state-not-verified"},
		"root.json: other creation time":     {0, 12, "critical root key-state-not-verified"},
		"root.json: other revocation digest": {0, 12, "critical root key-state-not-verified"},
		"root.json: a revocation more":       {0, 12, "critical root key-state-not-verified"},
		"record: no root":                    {3, 12, "critical history personal-set-invalid"},
		"record: other trust sequence":       {3, 12, "critical history personal-set-invalid"},
	}
	for _, e := range qvEdits() {
		w, ok := want[e.name]
		if !ok {
			continue
		}
		t.Run(e.name, func(t *testing.T) {
			c := qvNew(t, fx)
			rcRewriteRecord(t, c.bundle, e.edit)
			now := qvAdopted.Add(24 * time.Hour)
			h := c.run(now, "--dir", c.bundle, "check", "history")
			s := c.status(now)
			if int(h.code) != w[0].(int) || s.Code != w[1].(int) || len(s.Findings) == 0 || s.Findings[0].String() != w[2].(string) {
				t.Errorf("check history %d, status %d %v, want %v", int(h.code), s.Code, s.names(), w)
			}
			if s.showsKey(fx.fingerprint) {
				t.Errorf("a fact of the key is shown:\n%s", s.text.stdout)
			}
		})
	}
	// the time of making that root.json holds is the time of the adoption: a key adopted in 2020 is due its first check in 2021
	t.Run("root.json: other time of making is the adoption", func(t *testing.T) {
		c := qvNew(t, fx)
		rcRewriteRecord(t, c.bundle, func(rec *files.Record, root *files.RootJSON) { root.CreatedAt = "2020-01-01T00:00:00Z" })
		s := c.status(qvAdopted.Add(24 * time.Hour))
		if got := s.names(); len(got) != 1 || got[0] != "notice drill restore-check-missing" || s.Code != 10 {
			t.Errorf("%d %v", s.Code, got)
		}
		if f := s.Findings[0]; f.ExpiresAt != "2021-02-01T00:00:00Z" {
			t.Errorf("%+v", f)
		}
	})
}

// qvEdits are changes of the record and of root.json that keep the history clean: the record is the newest, so no other record holds its
// digest.
type qvEdit = func(rec *files.Record, root *files.RootJSON)

func qvEdits() []struct {
	name string
	edit qvEdit
} {
	return []struct {
		name string
		edit qvEdit
	}{
		{"record: a test root", func(rec *files.Record, root *files.RootJSON) { rec.Root.Test = true }},
		{"record: no revocations", func(rec *files.Record, root *files.RootJSON) { rec.Revocations = nil }},
		{"record: no root", func(rec *files.Record, root *files.RootJSON) { rec.Root, rec.Signatures = nil, nil }},
		{"record: no root file listed", func(rec *files.Record, root *files.RootJSON) {
			var keep []files.FileRef
			for _, a := range rec.Artifacts {
				if a.Path != "roots/A/root.json" {
					keep = append(keep, a)
				}
			}
			rec.Artifacts = keep
		}},
		{"record: other trust sequence", func(rec *files.Record, root *files.RootJSON) { rec.TrustSequence = 7 }},
		{"root.json: not adopted", func(rec *files.Record, root *files.RootJSON) { root.Adopted = false }},
		{"root.json: other fingerprint", func(rec *files.Record, root *files.RootJSON) { root.OpenPGPFingerprint = strings.Repeat("1", 40) }},
		{"root.json: other creation time", func(rec *files.Record, root *files.RootJSON) { root.OpenPGPCreated = "2020-01-01T00:00:00Z" }},
		{"root.json: other revocation digest", func(rec *files.Record, root *files.RootJSON) {
			root.Revocations["superseded"] = strings.Repeat("a", 64)
		}},
		{"root.json: a revocation more", func(rec *files.Record, root *files.RootJSON) { root.Revocations["retired"] = strings.Repeat("a", 64) }},
	}
}
