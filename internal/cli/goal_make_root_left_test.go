//go:build linux

package cli

import (
	"strings"
	"testing"
)

// A person stops their certificate root before it is made: before the first root card is ready, and after both are.
// ritueel alone names the goal, which goes on, and not the command that only shows a plan.
func TestStoppedBeforeTheRootIsMadeIsLedOn(t *testing.T) {
	for name, at := range map[string]string{"before the first root card": "Step 4 of", "before the birth": "Step 8 of"} {
		t.Run(name, func(t *testing.T) {
			m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
			stop := func(news string) (string, bool) {
				return "stop", strings.Contains(news, at) && strings.HasSuffix(mgLast(news), "or type stop.")
			}
			if r, p, _ := mgMakeRoot(t, m, stop); r.code != ExitNotConfirmed {
				t.Fatalf("(%d)\n%s", int(r.code), p.all.String())
			}
			got := adRun(t, func(e *Env) { e.Home, e.Now = m.home, m.clock })
			if got.code != ExitOK || !strings.Contains(got.stdout, "Next: ritueel keys make root\n") {
				t.Errorf("ritueel does not lead on: (%d)\n%s", int(got.code), got.stdout)
			}
			if strings.Contains(got.stdout, "apply") {
				t.Errorf("ritueel names apply:\n%s", got.stdout)
			}
		})
	}
}
