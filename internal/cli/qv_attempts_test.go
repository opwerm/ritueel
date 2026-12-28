//go:build linux

package cli

import (
	"os"
	"strings"
	"testing"
	"time"
)

// Open attempts in company with every other state, and the bundles that are not what status judges.
func qvAttempts(t *testing.T, fx *rcFixture) {
	day := 24 * time.Hour
	adopted := qvAdopted
	a1, a2 := "20261121T000000Z-apply", "20261122T000000Z-apply"
	end := time.Date(2029, 11, 20, 0, 0, 0, 0, time.UTC)
	check := func(t *testing.T, c *qvCase, now time.Time, code int, want ...string) *qvStatus {
		t.Helper()
		s := c.status(now)
		if s.Code != code || strings.Join(s.names(), "|") != strings.Join(want, "|") {
			t.Errorf("(%d) %v, want (%d) %v", s.Code, s.names(), code, want)
		}
		return s
	}
	t.Run("one attempt, with the key shown", func(t *testing.T) {
		c := qvNew(t, fx)
		c.addAttempt(a1)
		s := check(t, c, adopted.Add(day), 12, "critical attempt "+a1)
		if !s.showsKey(fx.fingerprint) || s.warn() != "restore-check-not-yet" {
			t.Errorf("%v\n%s", s.warn(), s.text.stdout)
		}
		if h := c.run(adopted.Add(day), "--dir", c.bundle, "check", "history"); h.code != ExitOK {
			t.Errorf("check history %d", int(h.code))
		}
	})
	t.Run("two attempts, in the order of their names", func(t *testing.T) {
		c := qvNew(t, fx)
		c.addAttempt(a2)
		c.addAttempt(a1)
		check(t, c, adopted.Add(day), 12, "critical attempt "+a1, "critical attempt "+a2)
	})
	t.Run("an attempt and a key that ends in five months, the attempt first", func(t *testing.T) {
		c := qvNew(t, fx)
		c.addAttempt(a1)
		check(t, c, end.AddDate(0, -5, 0), 12, "critical attempt "+a1, "notice root key-ends", "notice drill restore-check-missing")
	})
	t.Run("an attempt and a history that does not hold: the attempt is still named", func(t *testing.T) {
		c := qvNew(t, fx)
		c.addAttempt(a1)
		qvFlip(c, qvCeremony+"/plan.json")
		s := check(t, c, adopted.Add(day), 12, "critical history file-digest", "critical attempt "+a1)
		if s.showsKey(fx.fingerprint) || s.showsHistory() {
			t.Error("a fact is shown")
		}
	})
	t.Run("an attempt and no adoption", func(t *testing.T) {
		c := qvNew(t, fx)
		c.remove(qvCeremony + "/record.json")
		c.remove("trust")
		c.remove("roots")
		s := check(t, c, adopted.Add(day), 12, "critical attempt "+qvCeremony[len("history/"):])
		if s.warn() != "no-adoption" {
			t.Errorf("%q", s.warn())
		}
	})
	t.Run("an attempt and a folder of reports that cannot be read", func(t *testing.T) {
		c := qvNew(t, fx)
		c.addAttempt(a1)
		c.write("drills", []byte("x"))
		check(t, c, adopted.Add(day), 12, "critical attempt "+a1, "notice drill drills-unreadable")
	})
	t.Run("an attempt and a bundle that is not personal: refused, no partial status", func(t *testing.T) {
		c := qvNotPersonal(t, fx)
		c.write("history/"+a1+"/attempt.json", []byte("{}"))
		s := c.status(adopted)
		if s.Code != 3 || s.Outcome != "refused" || strings.Join(s.Reasons, ",") != "not-personal" || len(s.Findings) != 0 {
			t.Errorf("(%d) %v %v", s.Code, s.Reasons, s.names())
		}
		if _, has := s.obj["findings"]; has {
			t.Error("a findings member")
		}
		if _, has := s.obj["roots"]; has {
			t.Error("a roots member")
		}
	})
	t.Run("an attempt that is a folder or a link is still an open attempt", func(t *testing.T) {
		for name, make := range map[string]func(c *qvCase){
			"a folder": func(c *qvCase) { c.write("history/"+a1+"/attempt.json/x", []byte("x")) },
			"a link": func(c *qvCase) {
				c.write("history/"+a1+"/other", []byte("x"))
				if err := os.Symlink("other", c.path("history/"+a1+"/attempt.json")); err != nil {
					t.Fatal(err)
				}
			},
		} {
			c := qvNew(t, fx)
			make(c)
			h := c.run(adopted.Add(day), "--dir", c.bundle, "check", "history")
			s := c.status(adopted.Add(day))
			if s.Code == 0 || (h.code == ExitRefused && s.Code != 12) {
				t.Errorf("%s: check history %d, status %d %v", name, int(h.code), s.Code, s.names())
			}
			if h.code == ExitRefused && s.showsKey(fx.fingerprint) {
				t.Errorf("%s: a key is shown", name)
			}
		}
	})
	t.Run("a ceremony folder with control characters in its name is never printed", func(t *testing.T) {
		c := qvNew(t, fx)
		c.write("history/20261121T000000Z-ESC\x1b[31m\x07\u202e\nSECRETFOLDER/attempt.json", c.read(qvCeremony+"/attempt.json"))
		h := c.run(adopted.Add(day), "--dir", c.bundle, "check", "history")
		s := c.status(adopted.Add(day))
		if h.code != ExitRefused || s.Code != 12 {
			t.Errorf("check history %d, status %d %v", int(h.code), s.Code, s.names())
		}
		for _, out := range []string{s.text.stdout, s.text.stderr, s.json.stdout, s.json.stderr} {
			if strings.ContainsAny(out, "\x1b\x07\u202e") {
				t.Errorf("a raw control character: %q", out)
			}
		}
		t.Logf("%v", s.names())
	})
}

// The clock against the adoption, through the command, and the bundles that are not what status judges.
func qvMisc(t *testing.T, fx *rcFixture) {
	adopted := qvAdopted
	// NOTES, pinned: what status does with bundles that are not clearly one thing.
	t.Run("a root file that stays when the history and the trust set are gone is a root file that no record lists", func(t *testing.T) {
		c := qvNew(t, fx)
		c.remove("history")
		c.remove("trust")
		s := c.status(qvLate)
		if s.Code != 12 || strings.Join(s.names(), "|") != "critical history files-stand" || s.warn() != "no-adoption" || s.showsKey(fx.fingerprint) {
			t.Errorf("(%d) %v %q", s.Code, s.names(), s.warn())
		}
	})
	t.Run("a bundle that is not personal and whose history does not hold: the history is what is told", func(t *testing.T) {
		c := qvNotPersonal(t, fx)
		var rec string
		for _, l := range qvListing(t, c.bundle) {
			if strings.Contains(l, "/record.json ") {
				rec = strings.Fields(strings.SplitN(l, "|", 2)[1])[0]
			}
		}
		qvAppend(c, rec, " ")
		s := c.status(adopted)
		h := c.run(adopted, "--dir", c.bundle, "check", "history")
		if h.code != ExitRefused || s.Code != 12 || len(s.Findings) == 0 || s.Findings[0].Kind != "history" {
			t.Errorf("check history %d, status %d %v", int(h.code), s.Code, s.names())
		}
	})
	t.Run("a bundle that is not personal: the words and the reason, with no key and no findings", func(t *testing.T) {
		c := qvNotPersonal(t, fx)
		s := c.status(adopted)
		if s.Code != 3 || s.Outcome != "refused" || strings.Join(s.Reasons, ",") != "not-personal" || s.text.stdout != "" || s.json.stderr != "ritueel: status judges a personal bundle, and a company's bundle whose root is made on two root cards; this bundle is neither: check history checks the records of any bundle\n" {
			t.Errorf("(%d) %v %q %q", s.Code, s.Reasons, s.text.stdout, s.json.stderr)
		}
	})
}
