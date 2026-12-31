//go:build linux

package app

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"ritueel.id/ritueel/internal/window"
)

// kept is what the owner's folder holds now.
func (r *rig) kept() Book {
	r.t.Helper()
	book, err := r.keeper.Read()
	if err != nil {
		r.t.Fatal(err)
	}
	return book
}

// A plan that was stopped has a way out: "End this plan". It closes what was begun, forgets the plan and says what stays.

func TestAStoppedPlanCanBeEnded(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.start()
	// Stopped in the middle of the touches, where a ceremony is open.
	stopped := false
	r.walk(func(v View) bool {
		g := v.Goal
		if g == nil {
			return false
		}
		if g.Open && g.Now.Waits != nil && !stopped {
			if err := r.do(`{"do":"end-plan"}`); !errors.Is(err, window.ErrNotNow) {
				t.Errorf("a plan that goes on was ended: %v", err)
			}
			stopped = true
			r.s.lead(errStopped)
		}
		return !g.Open && stopped
	})
	var names []string
	for _, c := range r.kept().Cards {
		names = append(names, c.Name)
	}
	if len(names) == 0 {
		t.Fatal("no card was set up before the touches")
	}
	if err := r.do(`{"do":"end-plan"}`); err != nil {
		t.Fatal(err)
	}
	v := r.walk(func(v View) bool { return v.Goal == nil })
	if v.Just == nil || v.Just.Ended == nil {
		t.Fatalf("the first page does not say that the plan is ended: %s", asJSON(t, v))
	}
	if v.Just.Ended.Title == "" || len(v.Just.Ended.Steps) == 0 {
		t.Errorf("it says nothing of what stays: %+v", *v.Just.Ended)
	}
	book := r.kept()
	if book.Plan != nil {
		t.Errorf("the plan is still kept: %+v", book.Plan)
	}
	// No key was finished on the cards of the plan: they are off the list, and the words say how to empty them.
	if len(book.Cards) != 0 {
		t.Errorf("%d cards are still known, want none", len(book.Cards))
	}
	said := strings.Join(v.Just.Ended.Notes, "\n")
	for _, want := range append(names, "ykman piv reset") {
		if !strings.Contains(said, want) {
			t.Errorf("the words do not say %q: %s", want, said)
		}
	}
	f, err := readFacts(t.Context(), book, book.Owners[0].Bundles[0])
	if err != nil {
		t.Fatal(err)
	}
	if f.MainKeys() {
		t.Error("main keys were finished, so their cards had to stay on the list")
	}
	if f.Open != "" {
		t.Errorf("the ceremony %q is still open", f.Open)
	}
	r.clean()
	// A new run of the program knows nothing of the plan.
	r.stop()
	r.start()
	if _, now := r.view(0); now.Goal != nil {
		t.Errorf("the plan came back: %+v", *now.Goal)
	}
}

func TestALockedCardIsNamedAsTheReason(t *testing.T) {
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
			once.Do(func() { r.days[serials["day-a"]].model.SetTries(0, 0, 3) })
		}
	}
	r.walk(func(v View) bool {
		return v.Goal != nil && v.Goal.Open && v.Goal.Now.Stop != nil && v.Goal.Now.Stop.Why == StopLocked
	})
	if err := r.do(`{"do":"stop"}`); err != nil {
		t.Fatal(err)
	}
	v := r.walk(func(v View) bool { return v.Goal != nil && !v.Goal.Open })
	if got := v.Goal.Now.Stop; got == nil || got.Why != StopLocked || got.Card != "day-a" {
		t.Errorf("the page says %+v, want that day-a is locked", got)
	}
}
