//go:build linux

package app

import "testing"

// The goal of a person who has no GPG key yet, ended and started again while it runs. Its plan says that there is no old key, and a
// plan that says otherwise, as an earlier version wrote it, goes on too: the bundle says what is true.
func TestTheGoalWithoutAnOldKeyGoesOnAfterARestart(t *testing.T) {
	t.Parallel()
	for name, says := range map[string]bool{"the plan says it": true, "an earlier plan says an old key": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRig(t)
			r.born = true
			r.start()
			r.walk(at("passphrase", PhaseForm))
			r.stop()
			r.keeper.mu.Lock()
			plan := r.keeper.book.Plan
			if plan == nil || !plan.NoOldKey {
				t.Errorf("the plan is %+v", plan)
			}
			if plan != nil {
				plan.NoOldKey = says
			}
			r.keeper.mu.Unlock()
			r.start()
			r.walk(r.over())
			r.clean()
		})
	}
}
