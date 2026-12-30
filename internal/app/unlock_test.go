//go:build linux

package app

import (
	"errors"
	"slices"
	"sync"
	"testing"

	"ritueel.id/ritueel/internal/rootcard"
)

// A root card that is locked is unlocked from the page of its stop: the passphrase, the new PIN and the name of the card are
// asked on the question page, and the plan goes on to its end.

func TestALockedRootCardIsUnlockedAndThePlanGoesOn(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.start()
	var once sync.Once
	r.on = func(v View) { // the sitting is locked here
		g := v.Goal
		if g == nil || !g.Open {
			return
		}
		if step, ok := g.Steps[g.At].(*TouchStep); ok && slices.Contains(step.Cards, "day-a") {
			once.Do(func() { r.roots[serials["root-a"]].SpendPIN(0) })
		}
	}
	r.walk(func(v View) bool {
		return v.Goal != nil && v.Goal.Open && v.Goal.Now.Stop != nil && v.Goal.Now.Stop.Why == StopLocked
	})
	if err := r.do(`{"do":"unlock","card":"root-a"}`); err != nil {
		t.Fatal(err)
	}
	ends := []string{}
	r.walk(func(v View) bool {
		if v.Just != nil && v.Just.Unlock != nil {
			ends = append(ends, v.Just.Unlock.End)
		}
		return v.Just != nil && v.Just.Made != ""
	})
	for _, end := range ends {
		if end != UnlockWorking && end != UnlockDone {
			t.Errorf("the unlock ended with %q", end)
		}
	}
	r.person.mu.Lock()
	defer r.person.mu.Unlock()
	for _, title := range []string{"Unlock root-a", "Choose the new PIN of root-a"} {
		if !slices.Contains(r.person.asked, title) {
			t.Errorf("%q was not asked", title)
		}
	}
}

// A card that may have the new PIN, or has it, is never told "was not unlocked".
func TestAnUnlockThatIsNotConfirmedSaysSo(t *testing.T) {
	t.Parallel()
	for outcome, want := range map[rootcard.Outcome]string{rootcard.Unknown: UnlockUnknown, rootcard.Changed: UnlockUnchecked} {
		if end, _ := (&Leader{}).unlockEnd(t.Context(), 1, outcome, errors.New("the driver")); end != want {
			t.Errorf("%v ended with %q, not %q", outcome, end, want)
		}
	}
}

func TestOnlyARootCardIsUnlocked(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.start()
	for _, card := range []string{"day-a", "root-a", "nobody"} { // nothing is known yet
		if err := r.do(`{"do":"unlock","card":"` + card + `"}`); err == nil {
			t.Errorf("%s was taken for a root card", card)
		}
	}
}
