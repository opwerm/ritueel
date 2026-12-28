//go:build linux

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/verifier"
)

// The visit of the standby's card through the command (record 0008, rule 39): status says when to bring it home,
// apply --with CARD extends the standby on that card, GnuPG reads the later end, and the takeover keeps it.

// standbyLive holds that GnuPG, at the clock of the ceremonies, does not call the standby key expired, and returns its end.
func (l *leRig) standbyLive(step string) string {
	t := l.c.t
	t.Helper()
	st := toState(t, l.c.bundle)
	var standby personalstate.MainKey
	for _, k := range st.MainKeys {
		if k.Role == personalstate.RoleStandby && !k.Revoked {
			standby = k
		}
	}
	data, err := os.ReadFile(filepath.Join(l.c.bundle, filepath.FromSlash(st.SetDir), standby.Fingerprint+".asc"))
	if err != nil {
		t.Fatalf("%s: %v", step, err)
	}
	h := verifier.NewGPGHome(t)
	at := "--faked-system-time=" + l.c.now.UTC().Format("20060102T150405") + "!"
	if _, status, err := h.Run(data, at, "--import"); err != nil {
		t.Fatalf("%s: import: %v: %s", step, err, status)
	}
	out, status, err := h.Run(nil, at, "--with-colons", "--list-keys", standby.Fingerprint)
	if err != nil {
		t.Fatalf("%s: list: %v: %s", step, err, status)
	}
	for line := range strings.Lines(string(out)) {
		if f := strings.Split(line, ":"); f[0] == "pub" && (f[1] == "e" || f[1] == "r") {
			t.Errorf("%s: GnuPG: %s", step, line)
		}
	}
	return standby.End.UTC().Format(time.RFC3339)
}

func TestTheStandbyVisitThroughTheCommand(t *testing.T) {
	for _, months := range []int{24, 38} {
		l := leNew(t)
		l.born()
		c := l.c
		l.dayCard("day", crSerial, 0, "b", rcaPIN, "sign auth enc", "enc")

		c.now = c.now.AddDate(0, months, 0)
		status := l.m.k.do(nil, nil, "status")
		const home = "bring the standby's card home once and run ritueel apply --with root-b (record 0008, rule 39)"
		if !strings.Contains(status.stdout, home) {
			t.Fatalf("month %d: status:\n%s", months, status.stdout)
		}
		for _, args := range []struct {
			args []string
			want string
		}{
			{[]string{"apply", "--plan-only", "--with", "root-a"}, "the card of your standby key is root-b"},
			{[]string{"apply", "--plan-only", "--with", "day"}, "extends the standby key"},
			{[]string{"apply", "--plan-only", "--with", "nobody"}, "extends the standby key"},
			{[]string{"apply", "--plan-only", "--with", "root-b", "--reason", "why"}, "takes none, so leave it out"},
		} {
			if r := l.m.k.do(nil, nil, args.args...); r.code != ExitUsage || !strings.Contains(r.stderr, args.want) {
				t.Errorf("%v: (%d, %q)", args.args, int(r.code), r.stderr)
			}
		}

		l.pub = 202
		c.now = c.now.Add(time.Second)
		p := crDo(c, l.day, nil, nil, "--output", "json", "apply", "--plan-only", "--with", "root-b")
		if p.code != ExitOK || !strings.Contains(p.stderr, "extends your standby key C") || !strings.Contains(p.stderr, "a renewal under your published key is due too") {
			t.Fatalf("month %d: the plan: (%d, %q)", months, int(p.code), p.stderr)
		}
		plan := apObject(t, p.stdout)["plan"].(map[string]any)
		term := crTerm(mkbPIN)
		r := crDo(c, l.day, term, l.root, "apply", plan["path"].(string), "--confirm", plan["sha256"].(string))
		if r.code != ExitOK || term.asked != 1 || !strings.Contains(r.stderr, "Take the card of the standby key back to its place.") {
			t.Fatalf("month %d: the visit: (%d, %q) %q", months, int(r.code), r.stderr, term.written)
		}
		c.now = c.now.Add(time.Second)
		if h := l.m.k.do(nil, nil, "check", "history"); h.code != ExitOK {
			t.Fatalf("month %d: check history: (%d, %q, %q)", months, int(h.code), h.stdout, h.stderr)
		}
		end := l.standbyLive("after the visit")
		if status := l.m.k.do(nil, nil, "status"); strings.Contains(status.stdout, "standby's card home") {
			t.Errorf("month %d: status after the visit:\n%s", months, status.stdout)
		}

		// the renewal by the published key follows, on its own card, and certifies the extended standby
		l.pub = 101
		l.renew("the renewal after the visit", 0, rcaPIN)
		l.gnuPG("", map[string]string{"B": "A", "C": "AB"})
		l.standbyLive("after the renewal")

		// the takeover: the standby takes over with its later end
		c.now = c.now.AddDate(0, 6, 0)
		l.revoke("B", 202, "sign auth enc standby former standby-due", "nothing to apply")
		taken := toState(t, c.bundle).Published()
		if taken.Label != "C" || taken.End.UTC().Format(time.RFC3339) != end {
			t.Errorf("month %d: published %s ends %s, want C and %s", months, taken.Label, taken.End, end)
		}
	}
}
