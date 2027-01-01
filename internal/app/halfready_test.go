//go:build linux

package app

import (
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/window/question"
)

// The set-up of a root card stopped: the card has the PIN of the person, and its PUK or management key may still be those of
// the factory. The app asks for the PIN again and finishes the set-up.

// cutAfter are the moments at which the program ends, by what the card has then: the PIN, then also the PUK, then also the
// management key.
var cutAfter = map[string]struct{ puk, key bool }{
	"the PIN":            {puk: true, key: true},
	"the PUK":            {key: true},
	"the management key": {},
}

// cutRoot is a goal that stopped after root-a got its PIN and, by what, its PUK and management key. The program is started
// again and the goal is not continued yet.
func cutRoot(t *testing.T, what string) *rig {
	t.Helper()
	r := newRig(t)
	r.start()
	card := r.roots[serials["root-a"]]
	factory, ended, busy := cutAfter[what], false, false
	var killed atomic.Bool // set when the end of the program is complete, so that the walk below does it
	card.Before = func() { // before each call on the card, on the one goroutine that talks to it
		if ended || busy {
			return
		}
		busy = true
		st := card.State()
		busy = false
		if !st.PIN.Factory && st.PUK.Factory == factory.puk && st.ManagementKeyFactory == factory.key {
			ended = true
			r.kill()
			killed.Store(true)
		}
	}
	r.walk(func(View) bool { return killed.Load() && r.crash.Load() == nil })
	if st := card.State(); st.PIN.Factory || st.PUK.Factory != factory.puk || st.ManagementKeyFactory != factory.key || st.PIN.TriesLeft != 3 {
		t.Fatalf("the card after the stop: %+v", st)
	}
	return r
}

// checks has the person type these at the check of the PIN of root-a, one after the other, and the right PIN after that.
func (r *rig) checks(pins ...string) {
	r.person.mu.Lock()
	defer r.person.mu.Unlock()
	r.person.instead = func(title string) (string, error, bool) {
		if title != "PIN of root-a" || len(pins) == 0 {
			return "", nil, false
		}
		pin := pins[0]
		pins = pins[1:]
		return pin, nil, true
	}
}

func (r *rig) rootTriesNow() int { return r.roots[serials["root-a"]].State().PIN.TriesLeft }

// pinPages are the checks of the PIN of root-a that the person saw.
func (r *rig) pinPages() []question.PINs {
	r.person.mu.Lock()
	defer r.person.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(r.person.pins), func(q question.PINs) bool { return q.Title != checkTitle })
}

func TestAHalfReadyRootCardIsFinishedWithItsPIN(t *testing.T) {
	t.Parallel()
	for what := range cutAfter {
		for name, typed := range map[string][]string{"the right PIN": nil, "a wrong PIN first": {wrongPIN}} {
			t.Run(what+", "+name, func(t *testing.T) {
				t.Parallel()
				r := cutRoot(t, what)
				r.checks(typed...)
				r.walk(finished)
				r.stop()
				pages := r.pinPages()
				if len(pages) != 1+len(typed) {
					t.Fatalf("the check was shown %d times", len(pages))
				}
				for i, page := range pages {
					if page.Title != checkTitle || page.PINs[0].Tries != 3-i || page.PINs[0].Wrong != (i > 0) ||
						!strings.Contains(strings.Join(page.Lines, " "), "The set-up of root-a stopped") {
						t.Errorf("page %d: %+v", i, page)
					}
				}
				if r.rootTriesNow() != 3 {
					t.Errorf("%d tries", r.rootTriesNow())
				}
				r.finishedWell("day-a")
			})
		}
	}
}

// With one try left nothing is sent. The words say what the person can do, and that the card may be emptied because it
// holds no key. An emptied card is a new one, and the goal ends.
func TestAHalfReadyRootCardWithOneTryIsSentNothing(t *testing.T) {
	t.Parallel()
	for what := range cutAfter {
		for name, tc := range map[string]struct {
			spendTo int
			typed   []string
			pages   int
		}{
			"one try":              {spendTo: 1},
			"two wrong PINs":       {spendTo: 3, typed: []string{wrongPIN, otherPIN}, pages: 2},
			"two tries, wrong PIN": {spendTo: 2, typed: []string{wrongPIN}, pages: 1},
		} {
			t.Run(what+", "+name, func(t *testing.T) {
				t.Parallel()
				r := cutRoot(t, what)
				r.stop() // another program can spend tries only while ritueel does not have the card
				r.roots[serials["root-a"]].SpendPIN(tc.spendTo)
				r.start()
				r.checks(tc.typed...)
				r.walk(func(View) bool { return r.person.read("has one try of its PIN left") })
				if n := len(r.pinPages()); n != tc.pages || r.rootTriesNow() != 1 {
					t.Errorf("%d pages, %d tries", n, r.rootTriesNow())
				}
				said := strings.Join(r.saidNow(), " ")
				wanted := []string{"no key", "ykman piv reset", "only root-a is plugged in", "leaves GPG keys and passkeys", "“Continue with”"}
				if what == "the management key" { // both secrets of its own: nobody is told to empty it
					wanted = []string{"take another new card", "“Continue with”"}
					if strings.Contains(said, "piv reset") {
						t.Errorf("a reset is offered: %s", said)
					}
				}
				for _, want := range wanted {
					if !strings.Contains(said, want) {
						t.Errorf("the words say no %q: %s", want, said)
					}
				}
				r.stop()
				r.rootCard("root-a", rootcardtest.Options{}) // the person emptied it
				r.person.mu.Lock()
				r.person.said, r.person.instead = nil, nil
				r.person.mu.Unlock()
				r.start()
				r.walk(finished)
				r.stop()
				r.finishedWell("day-a")
			})
		}
	}
}
