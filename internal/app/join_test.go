//go:build linux

package app

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/window"
)

// What the parts of the app need from each other: an ended plan, practising, publishing and a lost card together.

// madeIt is a state in which a goal was finished, and not only ended.
func madeIt(v View) bool { return finished(v) && v.Just.Made != "" }

// A person with two cards only is not stuck after a plan that made no key: the words say how the cards become empty, and ritueel
// takes them again then.
func TestAnEndedPlanLeavesItsEmptiedCardsUsable(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.want = rootWish
	r.start()
	words, _ := r.endAt(atStep("Make the two root keys"))
	says(t, words, "No root key is made.", "takes root-a and root-b off the list", "ykman piv reset", "erases every key in that part for ever", "no other key")
	if strings.Contains(strings.Join(words.Stays, " "), "ykman openpgp reset") {
		t.Errorf("the other part of a root card is not to be erased: %q", words.Stays)
	}
	if cards := r.kept().Cards; len(cards) != 0 {
		t.Fatalf("the cards are still on the list: %+v", cards)
	}
	// the person empties both cards
	for _, name := range []string{"root-a", "root-b"} {
		r.unplug(name)
		r.rootCard(name, rootcardtest.Options{})
	}
	r.walk(madeIt)
}

// While a person practises nothing is published, also not by a message that the page never sends.
func TestNothingIsPublishedWhilePractising(t *testing.T) {
	t.Parallel()
	r, _ := practiseRig(t)
	r.start()
	r.walk(func(v View) bool {
		g := v.Goal
		return g != nil && g.Open && g.Steps[g.At].base().Kind == "publish" && len(v.Publish) == 1
	})
	_, v := r.view(0)
	p := v.Publish[0]
	if !p.Practice || p.NoYes != refusalPractice || p.Ask != nil || len(p.Servers) != 0 {
		t.Errorf("the page of a practice: %s", asJSON(t, p))
	}
	for _, act := range []string{
		`{"do":"publish-add","id":"` + p.ID + `","address":"keys.example.org"}`,
		`{"do":"publish-look","id":"` + p.ID + `"}`,
		`{"do":"publish-open","id":"` + p.ID + `"}`,
		`{"do":"ask","kind":"send","id":"` + p.ID + `"}`,
	} {
		_ = r.do(act) // refused, or taken and nothing comes of it
	}
	r.s.work.Wait()
	r.mu.Lock()
	tasks := len(r.tasks)
	r.mu.Unlock()
	if tasks != 0 || len(r.world.Asked()) != 0 || len(r.world.Sent()) != 0 {
		t.Errorf("practising reached the network: %d tasks, asked %v, sent %v", tasks, r.world.Asked(), r.world.Sent())
	}
}

// Between the stop of a led goal and the end of its plan nothing can go on with it: an act that comes there is too late.
func TestNothingGoesOnWhileThePracticeIsBeingEnded(t *testing.T) {
	t.Parallel()
	r, _ := practiseRig(t)
	r.start()
	r.walk(func(v View) bool { return v.Goal != nil && atStep("Make the two main keys")(v) })
	r.s.mu.Lock()
	r.s.lead(errStopped)
	r.s.mu.Unlock()
	r.walk(func(v View) bool { return v.Goal != nil && !v.Goal.Open })
	set := func(on bool) {
		r.s.mu.Lock()
		defer r.s.mu.Unlock()
		r.s.stopping = on
	}
	set(true)
	for _, word := range []string{actContinue, actEndPlan, actStopPractising} {
		if err := r.do(`{"do":"` + word + `"}`); !errors.Is(err, window.ErrNotNow) {
			t.Errorf("%s: %v", word, err)
		}
	}
	set(false)
	if err := r.do(`{"do":"stop-practising"}`); err != nil {
		t.Fatal(err)
	}
	if v := r.walk(func(v View) bool { return v.Goal == nil }); v.Just == nil || v.Just.Ended == nil {
		t.Errorf("the practice is not ended: %s", asJSON(t, v))
	}
}

// "Stop practising" ends the practice the way "End this plan" does, from a led step and from a stopped one. The real keys and
// their cards are as before.
func TestStopPractisingLeavesTheRealKeysAlone(t *testing.T) {
	t.Parallel()
	for name, stopFirst := range map[string]bool{"in a step": false, "from the stopped plan": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r, practice := practiseRig(t)
			dir, err := r.keeper.NewBundle("Real Person")
			if err != nil {
				t.Fatal(err)
			}
			for i, card := range []string{"root-c", "root-d"} {
				if err := r.keeper.KeepCard(KnownCard{Serial: openpgpapp.Serial(serials[card]), Name: card, Colour: []string{"blue", "red"}[i], Role: RoleRoot}); err != nil {
					t.Fatal(err)
				}
			}
			before := r.kept()
			r.start()
			r.walk(func(v View) bool { return v.Goal != nil && atStep("Make the keys of day-a")(v) })
			if stopFirst {
				r.s.lead(errStopped)
				r.walk(func(v View) bool { return v.Goal != nil && !v.Goal.Open && v.Goal.Practising })
			}
			if err := r.do(`{"do":"stop-practising"}`); err != nil {
				t.Fatal(err)
			}
			v := r.walk(func(v View) bool { return v.Goal == nil })
			if v.Just == nil || v.Just.Ended == nil || v.Practice == nil {
				t.Fatalf("the practice is not ended: %s", asJSON(t, v))
			}
			notes := strings.Join(v.Just.Ended.Notes, " ")
			for _, want := range []string{"Your real keys were not touched.", "ykman piv reset", "ykman openpgp reset"} {
				if !strings.Contains(notes, want) {
					t.Errorf("not said: %q in %q", want, notes)
				}
			}
			if after := r.kept(); !reflect.DeepEqual(after, before) {
				t.Errorf("the real list changed: %+v, before %+v", after, before)
			}
			if exists(dir) {
				t.Errorf("something was written into the folder of the real keys")
			}
			if kept, err := practice.Read(); err != nil || kept.Plan != nil {
				t.Errorf("the practice plan is kept: %+v, %v", kept.Plan, err)
			}
			r.s.mu.Lock()
			defer r.s.mu.Unlock()
			if r.s.practising || r.s.cfg.Keeper != Keeper(r.keeper) {
				t.Error("the program did not come back from practising")
			}
		})
	}
}

// A card with a main key and a root key: the GPG key is ended first, then the root key goes off the root list.
func TestALostRootCardThatHoldsBothKinds(t *testing.T) {
	t.Parallel()
	r := aKeyOnTwoRootCards(t)
	r.rootOnMyCards()
	r.walk(madeRoot)
	r.newRootCard("root-c") // the new standby key
	r.newRootCard("root-d") // the new root key
	r.mu.Lock()
	r.states = nil
	r.mu.Unlock()
	r.wish(r.lostRoot("root-a"))
	p := r.preview(r.change)
	if !p.CanStart || !strings.Contains(p.Lead, "The GPG key comes first") {
		t.Fatalf("the plan: %+v", p)
	}
	r.unplug("root-a") // it is lost
	r.plug("root-b")
	v := r.walk(r.over())
	f := r.factsNow()
	if f.Published != "root-b" || f.Standby != "root-c" || f.Ended["root-a"] == "" {
		t.Errorf("published %s, standby %s, ended %v", f.Published, f.Standby, f.Ended)
	}
	book, err := r.keeper.Read()
	if err != nil {
		t.Fatal(err)
	}
	roots := 0
	for _, dir := range book.Owners[0].Bundles {
		root, err := readFacts(t.Context(), book, dir)
		if err != nil {
			t.Fatal(err)
		}
		if root.Company == nil {
			continue
		}
		roots++
		if root.rootKey("root-d") == nil || root.rootKey("root-a") != nil {
			t.Errorf("the root keys: %+v", root.Company.Keys)
		}
	}
	if roots != 1 {
		t.Errorf("%d certificate roots", roots)
	}
	var left []string
	for _, l := range v.Left {
		if l.Kind == leftPublishEnded {
			left = append(left, l.Key)
			if (l.Key == wayGPG) != (l.Publish != "") {
				t.Errorf("only a GPG key has a Publish page: %+v", l)
			}
		}
	}
	slices.Sort(left)
	if !slices.Equal(left, []string{wayGPG, wayRoot}) {
		t.Errorf("left to publish: %v", left)
	}
	var order []string
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.states {
		if g := s.Goal; g != nil && g.Open {
			if step := g.Steps[g.At].base(); step.Kind == "end-key" && !slices.Contains(order, step.Title) {
				order = append(order, step.Title)
			}
		}
	}
	if !slices.Equal(order, []string{"End the main key on root-a", "End the root key on root-a"}) {
		t.Errorf("the order of the ends: %q", order)
	}
}
