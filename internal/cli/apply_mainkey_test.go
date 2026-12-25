//go:build linux

package cli

import (
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/mgmtcardtest"
)

func TestAMainKeyBirthThroughTheCommandIsPlannedAndNotRun(t *testing.T) {
	history.SeveralMainKeysForTest(t)
	k := rcaNew(t, rootcardtest.Options{})
	for _, serial := range []uint32{101, 202} {
		if serial == 202 {
			k.card = rootcardtest.New(t, rootcardtest.Options{Serial: serial, PIN: rcaPIN})
			k.mg = mgmtcardtest.New(mgmtcardtest.Options{Serial: serial})
		}
		path, digest := k.plan()
		if r := k.do(crTerm(rcaPass, rcaPass, "", ""), nil, "apply", path, "--confirm", digest); r.code != ExitOK {
			t.Fatalf("the adoption of %d: (%d, %q)", serial, int(r.code), r.stderr)
		}
	}
	k.c.now = k.c.now.Add(time.Second)
	p := k.do(nil, nil, "apply", "--plan-only")
	if p.code != ExitOK || !strings.Contains(p.stderr, "two new main keys on two root cards") || !strings.Contains(p.stderr, "touches: 13") {
		t.Fatalf("the plan in words: (%d, %q, %q)", int(p.code), p.stdout, p.stderr)
	}
	path, digest := k.plan()
	opened, openings := len(k.opened), k.openings
	for name, args := range map[string][]string{"a saved plan": {"apply", path, "--confirm", digest}, "direct": {"apply"}} {
		term := crTerm()
		r := k.do(term, nil, args...)
		if r.code == ExitOK || !strings.Contains(r.stderr, "does not run it") {
			t.Errorf("%s: (%d, %q)", name, int(r.code), r.stderr)
		}
		if term.asked != 0 || term.written != "" || len(k.opened) != opened || k.openings != openings {
			t.Errorf("%s: %d entries, %q, %d and %d openings", name, term.asked, term.written, len(k.opened)-opened, k.openings-openings)
		}
	}
}
