//go:build linux

package app

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// A root card that is lost after one of its two keys ended already: the other key ends too, the plan promises what is left to do and
// nothing else, and the page of the card offers it in every run of the program.

// rootKeyEndedBefore is a root on the cards of the GPG key, whose root key on root-a was ended alone. Its GPG main key still signs.
func rootKeyEndedBefore(t *testing.T, three bool, goal string) *rig {
	t.Helper()
	r := rootOn(t, true)
	if three {
		r.wish(r.rootWishOf("replace", "root-a"))
		r.goesOn()
	}
	r.halfEndRoot("root-a", bothReasons[goal])
	r.again()
	r.wish(strings.Replace(r.endOf("root-a"), `"goal":"end"`, `"goal":"`+goal+`"`, 1))
	r.goesOn()
	r.noCards()
	r.again()
	r.endedAs("root-a", bothReasons[goal])
	if g := r.gpgFacts(); g.Published != "root-a" || len(g.Ended) > 0 {
		t.Fatalf("the GPG key: published %s, ended %v", g.Published, g.Ended)
	}
	return r
}

func rowTitles(p ChangesPreview) (out []string) {
	for _, row := range p.Rows {
		out = append(out, row.Title)
	}
	return out
}

func TestALostCardWhoseRootKeyEndedBeforeLosesItsGPGKeyToo(t *testing.T) {
	t.Parallel()
	for _, three := range []bool{false, true} {
		for _, restarts := range []bool{false, true} {
			t.Run(fmt.Sprintf("three keys %v, restarts %v", three, restarts), func(t *testing.T) {
				t.Parallel()
				goal, standby := wantStolen, "root-c"
				rows := []string{"End the main key on root-a", "New day-to-day cards", "A new root card", "The same card for your root"}
				if three { // two root keys stay, so the new root card takes no root key
					goal, standby, rows = wantEnd, "root-d", rows[:3]
				}
				r := rootKeyEndedBefore(t, three, goal)
				p := r.preview(r.lostRoot("root-a"))
				if got := rowTitles(p); !p.CanStart || !slices.Equal(got, rows) {
					t.Errorf("the plan: can %v, %q, rows %q", p.CanStart, p.Why, got)
				}
				if three == strings.Contains(p.Ready, "two places for files") || !strings.Contains(p.Lead, "is ended already") {
					t.Errorf("the plan: %q, ready %q", p.Lead, p.Ready)
				}

				wish := func() string { return r.lostRoot("root-a") }
				if restarts {
					at := r.restartsWith(wish, stepTitle)
					for _, step := range []string{"End the main key on root-a", "Save the files that can end a key", "Put the root cards away"} {
						if !slices.Contains(at, step) {
							t.Errorf("no step %q: %q", step, at)
						}
					}
				} else {
					r.wish(wish())
					r.goesOn()
				}
				if g := r.gpgFacts(); g.Ended["root-a"] == "" || g.Published != "root-b" || g.Standby != standby {
					t.Errorf("the GPG key: published %s, standby %s, ended %v; said %q", g.Published, g.Standby, g.Ended, r.person.said)
				}
				var keys []string
				for _, k := range r.rootFacts().Company.Keys {
					keys = append(keys, k.Card)
				}
				if slices.Sort(keys); !slices.Equal(keys, []string{"root-b", "root-c"}) {
					t.Errorf("the root keys are on %q", keys)
				}
				r.endedAs("root-a", bothReasons[goal])
				r.readsAndRests()
				if p := r.preview(r.lostRoot("root-a")); p.CanStart {
					t.Errorf("there is more to end: %q", rowTitles(p))
				}
			})
		}
	}
}

// The plan is ended between the two parts of the goal. The next one ends the root key alone, and the root card that the GPG key got
// takes the new root key: no other card is asked for.
func TestALostCardWhosePlanEndedBetweenItsTwoKeys(t *testing.T) {
	t.Parallel()
	r := rootOn(t, true)
	r.unplug("root-a")
	r.plug("root-b")
	r.wish(r.lostRoot("root-a"))
	r.walk(atTitle("End the root key on root-a"))
	r.again()
	r.endThePlan()
	if g, f := r.gpgFacts(), r.rootFacts(); g.Standby != "root-c" || f.rootKey("root-a") == nil {
		t.Fatalf("standby %s, root keys %+v", g.Standby, f.Company.Keys)
	}
	p := r.preview(r.lostRoot("root-a"))
	if got := rowTitles(p); !p.CanStart || !slices.Equal(got, []string{"End the root key on root-a", "The same card for your root"}) || strings.Contains(p.Ready, "new card") {
		t.Errorf("the plan: can %v, %q, rows %q, ready %q", p.CanStart, p.Why, got, p.Ready)
	}
	r.wish(r.lostRoot("root-a"))
	r.goesOn()
	if f := r.rootFacts(); len(f.Company.Keys) != 2 || f.rootKey("root-b") == nil || f.rootKey("root-c") == nil {
		t.Errorf("the root keys: %+v; said %q", f.Company.Keys, r.person.said)
	}
	if g := r.gpgFacts(); g.Published != "root-b" || g.Standby != "root-c" {
		t.Errorf("the GPG key: published %s, standby %s", g.Published, g.Standby)
	}
	r.readsAndRests()
}

// The main key is on record as ended, and the plan stopped there: the next plan does not ask for the files that ended it.
func TestThePlanOfAMainKeyThatEndedAlready(t *testing.T) {
	t.Parallel()
	r := made(t)
	r.newRootCard("root-c")
	r.unplug("root-b")
	r.plug("root-a")
	r.wish(r.lostRoot("root-b"))
	r.walk(atTitle("Make root-c ready"))
	r.again()
	r.endThePlan()
	p := r.preview(r.lostRoot("root-b"))
	if all := asJSON(t, p); !p.CanStart || strings.Contains(all, "the files that can end a key") || strings.Contains(all, "End the main key") {
		t.Errorf("the plan: %s", all)
	}
	r.wish(r.lostRoot("root-b"))
	r.goesOn()
	if f := r.factsNow(); f.Standby != "root-c" || f.Ended["root-b"] == "" {
		t.Errorf("standby %s, ended %v", f.Standby, f.Ended)
	}
	r.clean()
}

// sheetOf is what the page of the card is written from.
func (r *rig) sheetOf(name string) CardSheet {
	r.t.Helper()
	_, v := r.view(0)
	i := slices.IndexFunc(v.Changes.Cards, func(s CardSheet) bool { return s.ID == r.idOf(name) })
	if i < 0 {
		r.t.Fatalf("%s has no page: %s", name, asJSON(r.t, v.Changes.Cards))
	}
	return v.Changes.Cards[i]
}

// The page of a card with two keys names both, and offers their end, whichever folder is read first.
func TestThePageOfASharedCardAfterAStart(t *testing.T) {
	t.Parallel()
	holds := func(r *rig, when, card string, kinds ...string) {
		t.Helper()
		s := r.sheetOf(card)
		var got []string
		for _, k := range s.Keys {
			_, kind, _ := strings.Cut(k.ID, "/")
			got = append(got, kind)
		}
		if !slices.Equal(got, kinds) || s.Gone != nil || s.Lost == nil || s.Lost.Keys != len(kinds) || !s.Lost.Root {
			t.Errorf("%s: the page of %s: %s", when, card, asJSON(t, s))
		}
	}
	bothOrders := func(r *rig, look func(when string)) {
		t.Helper()
		gpg, root := r.gpgFacts().Dir, r.rootFacts().Dir
		for when, dirs := range map[string][]string{"the GPG key first": {gpg, root}, "the root first": {root, gpg}} {
			r.stop()
			r.keeper.mu.Lock()
			r.keeper.book.Owners[0].Bundles = dirs
			r.keeper.mu.Unlock()
			r.start()
			look(when)
		}
	}
	t.Run("untouched", func(t *testing.T) {
		t.Parallel()
		r := rootOn(t, true)
		bothOrders(r, func(when string) {
			holds(r, when, "root-a", "main", "root-main")
			holds(r, when, "root-b", "main", "root-main")
		})
	})
	t.Run("the root key ended as stolen", func(t *testing.T) {
		t.Parallel()
		r := rootKeyEndedBefore(t, false, wantStolen)
		bothOrders(r, func(when string) {
			holds(r, when, "root-a", "main")
			holds(r, when, "root-b", "main", "root-main")
		})
	})
}
