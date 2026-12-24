//go:build linux

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The other commands are as they were: the exit codes, the words of the outcome and the members of the object are those of the page, no
// object has a member findings, and none of them gives the code 10, 11 or 12 or one of their words.
func qvOthers(t *testing.T, fx *rcFixture) {
	words := []string{"done", "refused", "not-confirmed", "usage", "failed"}
	check := func(t *testing.T, name string, r result, wantCode ExitCode, wantOutcome string, members ...string) {
		t.Helper()
		if r.code != wantCode {
			t.Errorf("%s: exit %d, want %d: %q", name, int(r.code), int(wantCode), r.stderr)
		}
		if r.code == ExitNotice || r.code == ExitAlert || r.code == ExitCritical {
			t.Errorf("%s: a code of status", name)
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal([]byte(r.stdout), &obj); err != nil {
			t.Fatalf("%s: %v\n%q", name, err, r.stdout)
		}
		var outcome string
		_ = json.Unmarshal(obj["outcome"], &outcome)
		if outcome != wantOutcome || !slices.Contains(words, outcome) {
			t.Errorf("%s: outcome %q, want %q", name, outcome, wantOutcome)
		}
		for _, m := range []string{"findings", "next_steps"} {
			if _, has := obj[m]; has {
				t.Errorf("%s: the member %s", name, m)
			}
		}
		if members != nil {
			var got []string
			for k := range obj {
				got = append(got, k)
			}
			slices.Sort(got)
			slices.Sort(members)
			if strings.Join(got, ",") != strings.Join(members, ",") {
				t.Errorf("%s: members %v, want %v", name, got, members)
			}
		}
		for _, w := range []string{`"notice"`, `"alert"`, `"critical"`} {
			if strings.Contains(r.stdout, `"outcome":`+w) {
				t.Errorf("%s: the outcome %s", name, w)
			}
		}
	}
	now := qvAdopted.Add(24 * time.Hour)
	t.Run("check history, clean and broken", func(t *testing.T) {
		c := qvNew(t, fx)
		check(t, "clean", c.run(now, "--dir", c.bundle, "--output", "json", "check", "history"), ExitOK, "done", "output", "command", "exit_code", "outcome", "warnings")
		c.addAttempt("20261121T000000Z-apply")
		check(t, "an attempt is not a finding of check history", c.run(now, "--dir", c.bundle, "--output", "json", "check", "history"), ExitOK, "done")
		qvFlip(c, qvCeremony+"/plan.json")
		check(t, "broken", c.run(now, "--dir", c.bundle, "--output", "json", "check", "history"), ExitRefused, "refused", "output", "command", "exit_code", "outcome", "warnings", "reasons")
	})
	t.Run("check request", func(t *testing.T) {
		c := qvNew(t, fx)
		check(t, "no argument", c.run(now, "--dir", c.bundle, "--output", "json", "check", "request"), ExitUsage, "usage")
		r := c.run(now, "--dir", c.bundle, "--output", "json", "check", "request", "nowhere")
		var o struct {
			Outcome string `json:"outcome"`
		}
		_ = json.Unmarshal([]byte(r.stdout), &o)
		if r.code == ExitOK || r.code == ExitNotice || r.code == ExitAlert || r.code == ExitCritical || !slices.Contains(words, o.Outcome) || strings.Contains(r.stdout, "findings") {
			t.Errorf("(%d) %s", int(r.code), r.stdout)
		}
	})
	t.Run("check restore, passed and not passed", func(t *testing.T) {
		rc := fx.copy(t)
		r := rc.run(adNewPass, append(slices.Clone(rcAccept), "--output", "json")...)
		check(t, "passed", r, ExitOK, "done")
		if !strings.Contains(r.stdout, `"verdict":"passed"`) {
			t.Error(r.stdout)
		}
		bad := fx.copy(t)
		_ = os.Remove(filepath.Join(bad.keys, "A.revocation.compromised.pgp.age"))
		r = bad.run(adNewPass, append(slices.Clone(rcAccept), "--output", "json")...)
		check(t, "not passed", r, ExitRefused, "refused")
	})
	t.Run("apply --plan-only", func(t *testing.T) {
		dir, keys := arBundle(t)
		c := qvWrap(t, dir)
		r := c.runPlain(apClock, "--dir", dir, "--output", "json", "apply", "--plan-only", "--key-dir", keys)
		check(t, "plan", r, ExitOK, "done")
		if strings.Contains(r.stderr, "next steps") {
			t.Error("next steps after a plan")
		}
	})
	t.Run("version and a bad word", func(t *testing.T) {
		c := qvNew(t, fx)
		check(t, "version", c.run(now, "--output", "json", "version"), ExitOK, "done")
		check(t, "unknown", c.run(now, "--output", "json", "nonsense"), ExitUsage, "usage")
		check(t, "check, nothing", c.run(now, "--dir", c.bundle, "--output", "json", "check", "nonsense"), ExitUsage, "usage")
	})
}
