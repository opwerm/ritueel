//go:build linux

package cli

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/status"
)

// Attempts that a closing record settled: an open attempt is critical before the close and not after, a line says what was closed and why,
// and a closing record never lowers any other finding.

// qvClosed makes a case of a bundle whose adoption stopped and was closed with the reason, with the clock of the close two days after the plan.
func qvClosed(t *testing.T, fx *rcFixture, reason string) (c *qvCase, name string) {
	t.Helper()
	rc := clStopped(t, fx, false)
	name = clName(t, rc)
	c = qvWrap(t, rc.bundle)
	call := qtNewCall()
	call.Now = apClock.Add(48 * time.Hour)
	if r := qtDo(t, call, "--dir", c.bundle, "close", name, "--reason", reason, "--confirm", fx.planDigest); r.code != ExitOK {
		t.Fatalf("close: (%d, %q)", int(r.code), r.stderr)
	}
	return c, name
}

// closing is the path of the closing records of the case, oldest first.
func (c *qvCase) closing() []string {
	c.t.Helper()
	m, err := filepath.Glob(c.path("history/*-close-*/record.json"))
	if err != nil {
		c.t.Fatal(err)
	}
	var out []string
	for _, p := range m {
		rel, _ := filepath.Rel(c.bundle, p)
		out = append(out, filepath.ToSlash(rel))
	}
	return out
}

func qvClosedAttempts(t *testing.T, fx *rcFixture) {
	later := apClock.Add(72 * time.Hour)

	t.Run("a closing record lowers no other finding", func(t *testing.T) {
		c, name := qvClosed(t, fx, "stopped")
		// a new open attempt stands beside the closed one, and a folder of reports that cannot be read
		c.write("history/20261125T000000Z-apply/attempt.json", []byte("{}"))
		c.write("drills", []byte("x"))
		s := c.status(later)
		if s.Code != 12 || strings.Join(s.names(), "|") != "critical attempt 20261125T000000Z-apply|notice drill drills-unreadable" {
			t.Errorf("(%d) %v", s.Code, s.names())
		}
		if strings.Contains(s.text.stdout, "critical: attempt "+name) {
			t.Error("the closed attempt is critical")
		}
		// the closed attempt is still said when another attempt is open
		if !strings.Contains(s.text.stdout, "closed attempt: "+name+", reason: stopped\n") {
			t.Errorf("%s", s.text.stdout)
		}
		// a history that does not hold: nothing is shown as a fact, the attempt that the broken record would have settled is open again
		d, _ := qvClosed(t, fx, "stopped")
		qvFlip(d, strings.TrimSuffix(d.closing()[0], "/record.json")+"/transcript.txt")
		s = d.status(later)
		if s.Code != 12 || !s.has("critical history transcript-digest") || s.showsHistory() || strings.Contains(s.text.stdout, "closed attempt") {
			t.Errorf("(%d) %v\n%s", s.Code, s.names(), s.text.stdout)
		}
		if h := d.run(later, "--dir", d.bundle, "check", "history"); h.code != ExitRefused {
			t.Errorf("check history %d", int(h.code))
		}
	})

	t.Run("several closed attempts, in the order of the history", func(t *testing.T) {
		c, first := qvClosed(t, fx, "the first stop")
		rel := c.closing()[0]
		b := c.read(rel)
		rec, err := files.ReadRecord(b)
		if err != nil {
			t.Fatal(err)
		}
		att, err := files.ReadAttempt(c.read("history/" + first + "/attempt.json"))
		if err != nil {
			t.Fatal(err)
		}
		att.Ceremony, att.StartedAt = "20261121T100000Z-apply", "2026-11-21T10:00:00Z"
		ab, err := att.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		c.write("history/20261121T100000Z-apply/attempt.json", ab)
		if s := c.status(later); s.Code != 12 || strings.Join(s.names(), "|") != "critical attempt 20261121T100000Z-apply" {
			t.Fatalf("a second open attempt: (%d) %v", s.Code, s.names())
		}
		rec.PrevRecordSHA256 = files.Digest(b)
		rec.Closes = &files.Closes{Ceremony: "20261121T100000Z-apply", AttemptSHA256: files.Digest(ab), Reason: "the second stop"}
		rec.Ceremony = "20261121T100000Z-close-" + files.Digest(ab)[:8]
		rec.FinishedAt, rec.Confirmation.At = "2026-11-23T10:00:00Z", "2026-11-23T10:00:00Z"
		nb, err := rec.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		c.write("history/"+rec.Ceremony+"/record.json", nb)
		c.write("history/"+rec.Ceremony+"/transcript.txt", c.read(strings.TrimSuffix(rel, "/record.json")+"/transcript.txt"))
		s := c.status(later)
		if s.Code != 0 || len(s.Findings) != 0 {
			t.Fatalf("(%d) %v\n%s", s.Code, s.names(), s.text.stdout)
		}
		want := "closed attempt: " + first + ", reason: the first stop\nclosed attempt: 20261121T100000Z-apply, reason: the second stop\n"
		if !strings.Contains(s.text.stdout, "history: 2 ceremony records, end "+files.Digest(nb)[:8]+"\n"+want+nothingDueLine+"\n") {
			t.Errorf("%s", s.text.stdout)
		}
	})

	// NOTES: what check history lets a hand-made closing record say, and what status does with it. The command refuses a reason with a control
	// character, a line break or more than 200 bytes at the flag; a record that holds one is whole for check history, and status prints it
	// escaped, on one line, and whole.

	t.Run("a closing record that names a ceremony that is no plain name is refused by the history", func(t *testing.T) {
		for name, ceremony := range map[string]string{"a terminal escape": "20261121T10\x1b[31mZ-apply", "a bidirectional mark": "x\u202ey", "a slash": "a/b", "dots": "..", "300 letters": strings.Repeat("a", 300)} {
			c, cname := qvClosed(t, fx, "x")
			rel := c.closing()[0]
			rec, err := files.ReadRecord(c.read(rel))
			if err != nil {
				t.Fatal(err)
			}
			rec.Closes.Ceremony = ceremony
			b, err := rec.Canonical()
			if err != nil {
				continue // the writer of records refuses it already
			}
			c.write(rel, b)
			h := c.run(later, "--dir", c.bundle, "check", "history")
			s := c.status(later)
			if h.code != ExitRefused || s.Code != 12 || !s.has("critical attempt "+cname) || strings.Contains(s.text.stdout, "closed attempt") {
				t.Errorf("%s: check history %d, status %d %v", name, int(h.code), s.Code, s.names())
			}
		}
	})
}

// The judgement keeps the facts of the closed attempts beside a verified key and beside every finding, and never lets them change one.
func TestQvClosedAttemptsAreFactsAndChangeNoFinding(t *testing.T) {
	closed := []personalstate.ClosedAttempt{{Ceremony: "20261120T100000Z-apply", Reason: "one"}, {Ceremony: "20261121T100000Z-apply", Reason: "two \x1b[31m"}}
	now := time.Date(2026, 11, 22, 0, 0, 0, 0, time.UTC)
	base := func() *personalstate.State {
		s := qvUnit("")
		s.Unfinished, s.AttemptOpen = nil, false
		return s
	}
	for name, mod := range map[string]func(s *personalstate.State){
		"a clean key":  func(s *personalstate.State) {},
		"an attempt":   func(s *personalstate.State) { s.Unfinished = []string{"20261122T000000Z-apply"} },
		"a key ending": func(s *personalstate.State) { s.End = now.Add(10 * 24 * time.Hour) },
		"revoked":      func(s *personalstate.State) { s.Revoked = true },
		"no end":       func(s *personalstate.State) { s.HasEnd = false },
	} {
		for _, now := range []time.Time{now, now.AddDate(0, 0, -400)} {
			without, with := base(), base()
			mod(without)
			mod(with)
			with.Closed = closed
			a, err := status.Judge(status.Input{State: without}, now)
			if err != nil {
				t.Fatal(err)
			}
			b, err := status.Judge(status.Input{State: with}, now)
			if err != nil {
				t.Fatal(err)
			}
			if qvSigOf(a) != qvSigOf(b) || len(b.Closed) != 2 || b.Closed[0].Ceremony != closed[0].Ceremony || b.Closed[1].Reason != closed[1].Reason {
				t.Errorf("%s: the closed attempts change what is found:\n%s\n%s", name, qvSigOf(a), qvSigOf(b))
			}
			if len(a.Closed) != 0 {
				t.Errorf("%s: closed attempts of nothing", name)
			}
			text := statusText(b)
			if !strings.Contains(text, "closed attempt: 20261120T100000Z-apply, reason: one\nclosed attempt: 20261121T100000Z-apply, reason: two \\u001b[31m\n") {
				t.Errorf("%s: %s", name, text)
			}
			// the lines stand after the history line and before the restore line and the findings
			if i, j := strings.Index(text, "history: "), strings.Index(text, "closed attempt: "); i < 0 || j < i {
				t.Errorf("%s: the order of the lines: %s", name, text)
			}
			if f := strings.Index(text, "critical: "); f >= 0 && f < strings.Index(text, "closed attempt: ") {
				t.Errorf("%s: a finding before the facts: %s", name, text)
			}
		}
	}
	// beside the other stages: the facts of a history that is whole stay when the files of the key do not agree, and with no adoption
	for _, stage := range []personalstate.Stage{personalstate.StageFiles, personalstate.StageApplicable} {
		e := &personalstate.Error{Stage: stage, Unverified: personalstate.Unverified{Records: 3, Last: strings.Repeat("b", 64), Closed: closed}}
		r, err := status.Judge(status.Input{Err: e}, now)
		if err != nil || len(r.Closed) != 2 {
			t.Errorf("stage %d: %v %+v", stage, err, r)
		}
	}
}

// Hostile bytes in the ceremony and the reason of a closed attempt, however they got there, are printed escaped.
func TestQvHostileClosedAttemptsAreEscaped(t *testing.T) {
	r := &status.Result{Closed: []status.Closed{{Ceremony: "2026\x1b[2J\u202e\nforged", Reason: "bad \xff\xfe utf8 \u2028 \x00 and %s %d"}}}
	text := statusText(r)
	for i := 0; i < len(text); i++ {
		if b := text[i]; (b < 0x20 || b > 0x7e) && b != '\n' {
			t.Fatalf("a byte %#x beyond printable ASCII: %q", b, text)
		}
	}
	if strings.Count(text, "\n") != 2 || !strings.Contains(text, "closed attempt: "+jsonset.Escape("2026\x1b[2J\u202e\nforged")+", reason: ") || !strings.Contains(text, "%s %d") {
		t.Errorf("%q", text)
	}
}

// qvSigOf is the findings and the information of a result as one string.
func qvSigOf(r *status.Result) string {
	var b strings.Builder
	for _, f := range r.Findings {
		b.WriteString(string(f.Level) + "|" + f.Kind + "|" + f.Name + "|" + f.ExpiresAt + ";")
	}
	for _, i := range r.Info {
		b.WriteString(i.Code + ";")
	}
	return b.String()
}

// qvLinesWith counts the lines that start with the prefix.
func qvLinesWith(text, prefix string) int {
	n := 0
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(l, prefix) {
			n++
		}
	}
	return n
}
