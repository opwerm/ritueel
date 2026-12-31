//go:build linux

package app

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
	"ritueel.id/ritueel/internal/window"
)

// The goals "one more day-to-day card" and "a card is lost" from start to end, on keys that the first goal made.

// made is a computer whose person has keys on two root cards and on the card day-a.
func made(t *testing.T) *rig {
	t.Helper()
	r := newRig(t)
	r.start()
	r.walk(func(v View) bool {
		return finished(v) && len(v.Owners) == 1 && len(v.Owners[0].Groups) == 1 && !anyPlan(r)
	})
	return r
}

// keyOf is the ID of the GPG key of the person, and cardOf that of the card with the name.
func (r *rig) keyOf() string {
	_, v := r.view(0)
	return v.Owners[0].ID + "/main"
}

func (r *rig) cardOf(name string) string {
	r.t.Helper()
	_, v := r.view(0)
	for _, c := range v.Cards {
		if c.Name == name {
			return c.ID
		}
	}
	r.t.Fatalf("no card is called %s", name)
	return ""
}

// wish makes the next walk send the wish for keys that are there.
func (r *rig) wish(text string) { r.change, r.sent = text, false }

func (r *rig) addCard() string { return `{"goal":"add-card","key":"` + r.keyOf() + `"}` }

func (r *rig) lostCard(name string) string {
	return `{"goal":"lost-card","card":"` + r.cardOf(name) + `"}`
}

// over says that a goal was led and is not there any more.
func (r *rig) over() func(View) bool {
	seen := false
	return func(v View) bool {
		seen = seen || v.Goal != nil
		return seen && v.Goal == nil && !anyPlan(r)
	}
}

func (r *rig) preview(wish string) ChangesPreview {
	r.t.Helper()
	m, err := window.NewMessage(wish)
	if err != nil {
		r.t.Fatal(err)
	}
	p, err := r.s.Preview(context.Background(), m)
	if err != nil {
		r.t.Fatalf("%s: %v", wish, err)
	}
	return p.(ChangesPreview)
}

// holdsKeys reports whether the day-to-day card holds its key to sign.
func (r *rig) holdsKeys(name string) bool {
	return r.days[serials[name]].model.PublicKey(openpgpcardtest.Signature) != nil
}

func (r *rig) stateOf(name string) string {
	_, v := r.view(0)
	for _, c := range v.Cards {
		if c.Name == name {
			return c.State
		}
	}
	return ""
}

// ran are the steps with touches that ran to their end since the state with the number from.
func (r *rig) doneRuns(from int, run string) (n int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	last := ""
	for _, v := range r.states[from:] {
		if v.Goal == nil {
			continue
		}
		step, ok := v.Goal.Steps[v.Goal.At].(*TouchStep)
		now := ""
		if ok && step.Run == run && v.Goal.Now.Phase == PhaseDone {
			now = step.Title
		}
		if now != "" && now != last {
			n++
		}
		last = now
	}
	return n
}

func TestOneMoreDayCard(t *testing.T) {
	t.Parallel()
	r := made(t)
	wish := r.addCard()
	p := r.preview(wish)
	if !p.CanStart || len(p.Rows) != 3 || !strings.Contains(p.Rows[0].Does, "day-b") {
		t.Fatalf("the plan is %+v", p)
	}
	holdViewAs(t, "change-add-card", p)
	from := len(r.states)
	r.wish(wish)
	last := r.walk(r.over())
	r.clean()
	r.publishesBeforeTheCardGoesBack(from)
	if len(r.person.said) > 0 || len(r.faults) > 0 {
		t.Errorf("a straight run said %q, with the faults %v", r.person.said, r.faults)
	}
	if !r.holdsKeys("day-b") || !r.holdsKeys("day-a") {
		t.Error("both day-to-day cards must hold their keys")
	}
	// the line of the first goal stays, beside those of the calendar and of the two cards that this computer does not use yet
	rest := others(last.Left, leftCalendar, leftUseCard)
	for _, name := range []string{"day-a", "day-b"} {
		if !slices.Contains(last.Left, Left{Kind: leftUseCard, Card: name}) {
			t.Errorf("no line to use %s: %+v", name, last.Left)
		}
	}
	if last.Just == nil || last.Just.Made != "" || len(rest) != 1 || calendarLine(last) == nil {
		t.Errorf("after the goal: just %+v, left %+v", last.Just, last.Left)
	}
	for _, name := range []string{"day-a", "day-b"} {
		if state := r.stateOf(name); state != upToDate {
			t.Errorf("%s: %s", name, state)
		}
	}
}

func TestALostDayCard(t *testing.T) {
	t.Parallel()
	r := made(t)
	wish := r.lostCard("day-a")
	p := r.preview(wish)
	if !p.CanStart || !strings.Contains(p.Warn, "cannot be taken back") || !strings.Contains(p.Rows[0].Does, "root-a") {
		t.Fatalf("the plan is %+v", p)
	}
	holdViewAs(t, "change-lost-card", p)
	r.unplug("day-a") // it is lost
	from := len(r.states)
	r.wish(wish)
	r.walk(r.over())
	r.clean()
	if len(r.person.said) > 0 || len(r.faults) > 0 {
		t.Errorf("a straight run said %q, with the faults %v", r.person.said, r.faults)
	}
	if n := r.doneRuns(from, RunEndDayKeys); n != 1 {
		t.Errorf("the keys were ended %d times", n)
	}
	r.publishesBeforeTheCardGoesBack(from)
	if !r.holdsKeys("day-b") {
		t.Error("the new card holds no keys")
	}
	if state := r.stateOf("day-a"); !strings.Contains(state, "ended") {
		t.Errorf("the lost card: %s", state)
	}
	r.holdViews(map[string]func(View) bool{
		"lost-card-end": at("touch", PhaseReady, func(n Now) bool { return n.Ask != nil && n.Ask.Kind == AskEnd }),
		"new-card-now":  at("new-card-now", PhaseForm),
		"card-back":     at("card-back", PhaseForm),
	})
	// the page of the public key comes with the look that follows the end of a goal
	v := r.walk(func(v View) bool { return v.Goal == nil && len(v.Publish) > 0 })
	holdView(t, "card-lost", v)
	// a card whose keys are ended cannot be lost once more
	if again := r.preview(r.lostCard("day-a")); again.CanStart || !strings.Contains(again.Why, "already") {
		t.Errorf("a second loss: %+v", again)
	}
}

func TestALostDayCardWithTheNewOneLater(t *testing.T) {
	t.Parallel()
	r := made(t)
	r.later = true
	from := len(r.states)
	r.wish(r.lostCard("day-a"))
	last := r.walk(r.over())
	r.publishesBeforeTheCardGoesBack(from)
	if !slices.ContainsFunc(last.Left, func(l Left) bool { return l.Kind == leftNoDayCard }) {
		t.Errorf("left to do: %+v", last.Left)
	}
	if r.holdsKeys("day-b") {
		t.Error("a new card was written, and the person said not now")
	}
	r.wish(r.addCard())
	r.walk(r.over())
	r.clean()
	if !r.holdsKeys("day-b") || r.stateOf("day-b") != upToDate {
		t.Errorf("the new card: %s", r.stateOf("day-b"))
	}
}

// restarts ends the program at each step of the goal, once, and starts it again. It returns the titles of those steps.
func (r *rig) restarts() (titles []string) {
	r.t.Helper()
	ended := r.over()
	stopped := map[string]bool{}
	for {
		v := r.walk(func(v View) bool {
			if ended(v) {
				return true
			}
			g := v.Goal
			return g != nil && g.Open && !stopped[g.Steps[g.At].base().Title] && g.Now.Phase != PhaseWork
		})
		if v.Goal == nil {
			return titles
		}
		title := v.Goal.Steps[v.Goal.At].base().Title
		stopped[title] = true
		titles = append(titles, title)
		r.stop()
		r.start()
		// a goal of which nothing was kept yet is asked for again
		if _, again := r.view(0); again.Goal == nil {
			r.sent = false
		}
	}
}

func TestTheGoalsOfADayCardGoOnAfterARestartAtEachStep(t *testing.T) {
	t.Parallel()
	r := made(t)
	r.wish(r.lostCard("day-a"))
	from := len(r.states)
	titles := r.restarts()
	if len(titles) < 5 {
		t.Errorf("the program was ended at %q", titles)
	}
	if n := r.doneRuns(from, RunEndDayKeys); n != 1 {
		t.Errorf("the keys were ended %d times", n)
	}
	if !r.holdsKeys("day-b") || r.stateOf("day-b") != upToDate {
		t.Errorf("the new card: %s", r.stateOf("day-b"))
	}
	r.clean()
}

func TestTheGoalOfAnotherDayCardStoppedInItsTouches(t *testing.T) {
	t.Parallel()
	r := made(t)
	r.wish(r.addCard())
	r.walk(at("touch", PhaseRun, func(n Now) bool { return n.Waits != nil }))
	if err := r.do(`{"do":"stop"}`); err != nil && !errors.Is(err, window.ErrNotNow) {
		t.Fatal(err)
	}
	r.walk(r.over())
	if !r.holdsKeys("day-b") || r.stateOf("day-b") != upToDate {
		t.Errorf("the new card: %s", r.stateOf("day-b"))
	}
	r.clean()
}

func TestTheChangesThatAreRefused(t *testing.T) {
	t.Parallel()
	r := made(t)
	// a root card is another goal
	root := r.preview(r.lostCard("root-a"))
	if root.CanStart || !strings.Contains(root.NotBuilt, "on the page of that card") {
		t.Errorf("a lost root card: %+v", root)
	}
	renew := r.preview(`{"goal":"renew","key":"` + r.keyOf() + `"}`)
	if renew.CanStart || !strings.Contains(renew.Why, "Nothing is due yet. ritueel renews from ") {
		t.Errorf("a renewal: %+v", renew)
	}
	for text, want := range map[string]error{
		`{"do":"change","want":` + r.lostCard("root-a") + `}`:               window.ErrNotNow,
		`{"do":"change","want":{"goal":"lost-card","card":"card-99999"}}`:   window.ErrNotNow,
		`{"do":"change","want":{"goal":"add-card","key":"nobody/main"}}`:    window.ErrNotNow,
		`{"do":"change","want":{"goal":"add-card","key":"nobody"}}`:         window.ErrMessage,
		`{"do":"change","want":{"goal":"renew","key":"` + r.keyOf() + `"}}`: window.ErrNotNow,
		`{"do":"card-now"}`:                   window.ErrMessage,
		`{"do":"card-is-back","now":true}`:    window.ErrMessage,
		`{"do":"card-now","now":true}`:        window.ErrNotNow,
		`{"do":"card-is-back","placed":true}`: window.ErrNotNow,
	} {
		if err := r.do(text); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", text, err, want)
		}
	}
	if _, v := r.view(0); v.Goal != nil || anyPlan(r) {
		t.Error("a refused wish started a goal")
	}
}
