//go:build linux

package cli

import (
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/mgmtcardtest"
)

// The goal that replaces a root key is stopped at the places and again before the ceremony, and the same command goes on
// to the end, with the keeper that the program has.
func TestKeysReplaceStoppedAndGoneOn(t *testing.T) {
	m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
	if made, _, _ := mgMakeRoot(t, m, nil); made.code != ExitOK {
		t.Fatalf("keys make root: (%d)\n%s", int(made.code), made.stderr)
	}
	spare := mgSerials["root-c"]
	m.mg[spare] = mgmtcardtest.New(mgmtcardtest.Options{Serial: spare})
	m.roots[spare] = rootcardtest.New(t, rootcardtest.Options{Serial: spare})
	day := m.clock().AddDate(0, 6, 0).Format(time.DateOnly)
	records := len(mgHistory(t, m.bundle()))
	replace := func(stopAt string) (result, *mgTerm) {
		return mgGoal(t, m, func(news string) (string, bool) {
			last := mgLast(news)
			switch {
			case strings.Contains(news, "Which root key does the new one replace?") && strings.HasPrefix(last, "Type a number"):
				return "1", true
			case stopAt != "" && strings.HasPrefix(last, stopAt):
				return "stop", true
			case strings.HasPrefix(last, "Type the day as year-month-day"):
				return day, true
			}
			return mgRoot(news)
		}, "keys", "replace")
	}
	for _, at := range []string{"Press Enter to use them", "Next the plan of this step is shown."} {
		r, _ := replace(at)
		if r.code != ExitNotConfirmed || !strings.Contains(r.stderr, "goes on") {
			t.Fatalf("at %q: (%d)\n%s\n%s", at, int(r.code), r.stderr, r.stdout)
		}
	}
	r, term := replace("")
	if r.code != ExitOK {
		t.Fatalf("(%d)\n%s\n%s", int(r.code), r.stderr, r.stdout)
	}
	mgNoSecret(t, r, term)
	if !strings.Contains(r.stderr, "You have a goal that is not finished") {
		t.Errorf("it does not say that it goes on: %q", r.stderr)
	}
	if n := len(mgHistory(t, m.bundle())) - records; n < 1 {
		t.Errorf("%d ceremonies", n)
	}
}
