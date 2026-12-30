//go:build linux || darwin

package ceremony_test

import (
	"errors"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
)

// A yes in the window tells the same events as one at a terminal, and a no tells none.
func TestTheEventsAfterAYesInTheWindow(t *testing.T) {
	w := rrNew(t, rootcardtest.Options{})
	e := evOn(t, w.cgW)
	run := func(page *wyWindow) (*ceremony.PlanOut, error) {
		w.now = w.now.Add(time.Hour)
		p, found := w.rcPlan()
		w.ride = func(in *ceremony.RunIn) {
			in.RootCard = w.input(rrSomeone())
			in.Confirm = ceremony.Confirm{Window: page}
		}
		_, err := w.run(p, found)
		return p, err
	}

	if _, err := run(&wyWindow{err: ceremony.ErrNotConfirmed}); !errors.Is(err, ceremony.ErrNotConfirmed) {
		t.Fatalf("a no: %v", err)
	}
	if len(e.events) != 0 {
		t.Fatalf("a no told\n%s", evTexts(e.events))
	}

	p, err := run(&wyWindow{})
	if err != nil {
		t.Fatalf("%v\n%s", err, w.console)
	}
	e.are("after a yes in the window", evWant(p.Lines()))
}
