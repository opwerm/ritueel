//go:build linux

package app

import (
	"errors"
	"slices"
	"sync"
	"testing"
	"time"
)

// A plan about a card that no folder of keys knows has no steps. The program starts, shows the stopped plan, does not take
// it for done, and lets the person end it.
func TestAPlanWithNoStepsIsAPageAndNoPanic(t *testing.T) {
	t.Parallel()
	r := made(t)
	r.stop()
	if err := r.keeper.KeepPlan(Plan{Goal: lostRootID, Owner: testName, Dir: r.bundle(), Roots: []string{"root-x", "root-a"}}); err != nil {
		t.Fatal(err)
	}
	r.start()
	_, v := r.view(0)
	if v.Goal == nil || v.Goal.Open || len(v.Goal.Steps) != 1 || v.Goal.Steps[0].base().Title != stuckTitle {
		t.Fatalf("the goal: %s", asJSON(t, v.Goal))
	}
	r.must(`{"do":"continue"}`)
	r.s.goals.Wait()
	if !slices.Contains(r.saidNow(), stuckTitle+": "+stuckWords) {
		t.Fatalf("said %q", r.saidNow())
	}
	if _, v := r.view(0); v.Goal == nil || v.Goal.Open {
		t.Fatalf("the goal after continue: %s", asJSON(t, v.Goal))
	}
	if r.kept().Plan == nil {
		t.Fatal("the plan was taken for done")
	}
	r.must(`{"do":"end-plan"}`)
	r.walk(func(v View) bool { return v.Goal == nil })
	if r.kept().Plan != nil {
		t.Error("the plan is kept")
	}
	r.clean()
}

func (r *rig) saidNow() []string {
	r.person.mu.Lock()
	defer r.person.mu.Unlock()
	return slices.Clone(r.person.said)
}

// gone is a list that cannot be read any more once the goal is forgotten. Each such read waits for the test.
type gone struct {
	*memory
	sitting       *Sitting
	reading, fail chan struct{}
	once          sync.Once
}

var errGone = errors.New("the list is gone")

func (g *gone) Read() (Book, error) {
	g.sitting.mu.Lock()
	forgotten := g.sitting.job == nil
	g.sitting.mu.Unlock()
	if !forgotten {
		return g.memory.Read()
	}
	g.once.Do(func() { close(g.reading) })
	<-g.fail
	return Book{}, errGone
}

// The plan is ended, and the look after it fails: the goal is gone, and nothing is asked of it any more. Whoever waits for
// the program to settle waits for that look too.
func TestALookThatFailsAfterThePlanIsForgotten(t *testing.T) {
	t.Parallel()
	r := made(t)
	r.wish(r.addCard())
	r.walk(at("touch", PhaseRun, func(n Now) bool { return n.Waits != nil }))
	if err := r.do(`{"do":"stop"}`); err != nil {
		t.Fatal(err)
	}
	r.walk(func(v View) bool { return v.Goal != nil && !v.Goal.Open })
	g := &gone{memory: r.keeper, sitting: r.s, reading: make(chan struct{}), fail: make(chan struct{})}
	r.s.mu.Lock()
	r.s.cfg.Keeper = g
	r.s.mu.Unlock()
	if err := r.do(`{"do":"end-plan"}`); err != nil {
		t.Fatal(err)
	}
	<-g.reading
	settled := make(chan struct{})
	go func() {
		defer close(settled)
		r.s.Settle()
	}()
	select {
	case <-settled:
		t.Error("the program settled while the end of the plan was still at work")
	case <-time.After(200 * time.Millisecond):
	}
	close(g.fail)
	<-settled
	r.stop()
	if _, v := r.view(0); v.Goal != nil {
		t.Errorf("a goal is left: %s", asJSON(t, v.Goal))
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, err := range r.faults {
		if errors.Is(err, errGone) {
			return
		}
	}
	t.Errorf("the failed look did not reach Fault: %v", r.faults)
}
