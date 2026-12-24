//go:build linux

package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// In a bundle that holds an adopted key, the only entry allowed in roots/ is the folder of the label of the key, and the only file in it is root.json;
// a temporary name is not looked at. Anything else makes the state of the key not verified.

// A bundle whose chain holds a record that this version does not judge shows no verified key.
func TestQvNoKeyIsShownOfARecordThatIsNotJudged(t *testing.T) {
	fx := rcAdopt(t, 0)
	now := apClock.Add(10 * 24 * time.Hour)
	adoption := func(c *qvCase) string {
		for _, r := range qvReadRecords(t, c.bundle) {
			if r.Rec.Command == "apply" {
				return r.SHA
			}
		}
		t.Fatal("no adoption")
		return ""
	}
	for _, k := range []struct {
		name  string
		build func(c *qvCase)
		open  bool
	}{
		{"a ceremony of another kind", func(c *qvCase) { c.appendApply(adoption(c), "20261124T100000Z-apply", qvChange("create", "x509/A")) }, false},
		{"a second adoption", func(c *qvCase) { c.appendApply(adoption(c), "20261124T100000Z-apply", qvChange("adopt", "openpgp/A")) }, false},
		{"a closing record and a ceremony of another kind", func(c *qvCase) {
			cl := c.addClosing(adoption(c), "20261125T100000Z-apply")
			c.appendApply(cl, "20261126T100000Z-apply", qvChange("create", "x509/A"))
		}, false},
		{"a second adoption, and an attempt open on top", func(c *qvCase) {
			c.appendApply(adoption(c), "20261124T100000Z-apply", qvChange("adopt", "openpgp/A"))
			c.addStoppedAdoption("20261125T100000Z-apply")
		}, true},
	} {
		t.Run(k.name, func(t *testing.T) {
			c := qvNew(t, fx)
			k.build(c)
			if h := c.run(now, "--dir", c.bundle, "check", "history"); h.code != ExitOK {
				t.Fatalf("check history (%d, %q)", int(h.code), h.stderr)
			}
			s := c.status(now)
			want, code := "alert root key-not-judged", 11
			if k.open {
				want, code = "critical attempt 20261125T100000Z-apply|alert root key-not-judged", 12
			}
			if s.Code != code || strings.Join(s.names(), "|") != want || s.showsKey(fx.fingerprint) || !strings.Contains(s.text.stdout, "alert: root key-not-judged: the bundle holds a completed ceremony whose key this status does not judge (a test root, or a kind that is not built)\n") {
				t.Errorf("status: (%d) %v\n%s", s.Code, s.names(), s.text.stdout)
			}
			if _, has := s.obj["roots"]; has {
				t.Errorf("a root of a state that is not judged: %s", s.json.stdout)
			}
			// the restore check refuses, reads nothing of the key directory (which is not there), and writes no report
			r := c.run(now, "--dir", c.bundle, "--output", "json", "check", "restore", "--key-dir", filepath.Join(c.root, "no-keys"), "--expect-last", strings.Repeat("a", 64), "--accept-not-run", "3")
			var reasons []string
			if r.stdout != "" {
				reasons = agReasons(apObject(t, r.stdout))
			}
			if r.code != ExitRefused || !slices.Equal(reasons, []string{"record-not-judged"}) || !strings.Contains(r.stderr, "a ceremony record stands that this version does not judge, so there is nothing to restore-check; nothing was read from the key directory") || !strings.Contains(r.stdout, `"advice":"Keep the original key in your own OpenPGP program until a copy has passed the restore check."`) {
				t.Errorf("check restore: (%d, %v, %q, %q)", int(r.code), reasons, r.stdout, r.stderr)
			}
			if _, err := os.Stat(c.path("drills")); err == nil {
				t.Error("a report was written")
			}
			// and apply: a bundle that holds a record that is not judged is not applied to
			p, _ := c.planOnly(fx.export, now)
			if p.code == ExitOK {
				t.Errorf("a plan is made: %q", p.stderr)
			}
		})
	}
}

// A change of the user IDs is a kind that status judges: a record of one that lists no trust set of its own (made by hand, as no run makes it) is a history
// whose key cannot be verified, which is critical and shows no key, whatever stands after it; and no plan is made for it.
func TestQvNoKeyIsShownOfAHandMadeRecordOfAChange(t *testing.T) {
	fx := rcAdopt(t, 0)
	now := apClock.Add(10 * 24 * time.Hour)
	adoption := func(c *qvCase) string {
		for _, r := range qvReadRecords(t, c.bundle) {
			if r.Rec.Command == "apply" {
				return r.SHA
			}
		}
		t.Fatal("no adoption")
		return ""
	}
	for _, k := range []struct {
		name  string
		build func(c *qvCase)
		want  string
	}{
		{"a change of the user IDs", func(c *qvCase) {
			c.appendApply(adoption(c), "20261124T100000Z-apply", qvChange("identity", "openpgp/A"))
		}, "critical root key-state-not-verified"},
		{"a change and a closing record", func(c *qvCase) {
			ch := c.appendApply(adoption(c), "20261124T100000Z-apply", qvChange("identity", "openpgp/A"))
			c.addClosing(ch, "20261125T100000Z-apply")
		}, "critical root key-state-not-verified"},
		{"a change, and an attempt open on top", func(c *qvCase) {
			c.appendApply(adoption(c), "20261124T100000Z-apply", qvChange("identity", "openpgp/A"))
			c.addStoppedAdoption("20261125T100000Z-apply")
		}, "critical root key-state-not-verified|critical attempt 20261125T100000Z-apply"},
	} {
		t.Run(k.name, func(t *testing.T) {
			c := qvNew(t, fx)
			k.build(c)
			if h := c.run(now, "--dir", c.bundle, "check", "history"); h.code != ExitOK {
				t.Fatalf("check history (%d, %q)", int(h.code), h.stderr)
			}
			s := c.status(now)
			if s.Code != 12 || strings.Join(s.names(), "|") != k.want || s.showsKey(fx.fingerprint) {
				t.Errorf("status: (%d) %v\n%s", s.Code, s.names(), s.text.stdout)
			}
			if _, has := s.obj["roots"]; has {
				t.Errorf("a root of a state that is not verified: %s", s.json.stdout)
			}
			p, _ := c.planOnly(fx.export, now)
			if p.code == ExitOK {
				t.Errorf("a plan is made: %q", p.stderr)
			}
		})
	}
}
