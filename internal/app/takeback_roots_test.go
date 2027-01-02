//go:build linux

package app

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/wanted"
)

// The end of a plan at each stop of the goals that make a new root key for a certificate root. No file asks for that key
// afterwards, and the same goal can be started again and comes to its end.

// newKeyGoal is a goal that makes a root key on root-c. wish starts it, also for the second time: the IDs of the page are other
// ones after a start of the program.
type newKeyGoal struct {
	rig  *rig
	wish func() string
	// keys is how many root keys sign when the goal is over.
	keys int
}

func replacing(t *testing.T) newKeyGoal {
	t.Helper()
	r, _ := rootOnCards(t)
	return newKeyGoal{rig: r, keys: 3, wish: func() string {
		_, v := r.view(0)
		return r.replaceRoot(v.Owners[0].ID + "/root-main")
	}}
}

func losingRootA(t *testing.T) newKeyGoal {
	t.Helper()
	r, _ := rootOnCards(t)
	r.unplug("root-a")
	return newKeyGoal{rig: r, keys: 2, wish: func() string { return r.lostRoot("root-a") }}
}

var newKeyGoals = map[string]func(*testing.T) newKeyGoal{"replace": replacing, "lost": losingRootA}

// asksFor reports whether ritueel.yaml asks for a root key on the card.
func (r *rig) asksFor(card string) bool {
	r.t.Helper()
	data, err := os.ReadFile(filepath.Join(r.bundle(), wanted.SettingsPath))
	if err != nil {
		r.t.Fatal(err)
	}
	return strings.Contains(string(data), "card: "+card)
}

func (r *rig) onTheList(card string) bool {
	return slices.ContainsFunc(r.kept().Cards, func(k KnownCard) bool { return k.Name == card })
}

// nothingOf holds that no file and no list names the card, and that nothing waits.
func (r *rig) nothingOf(card string) {
	r.t.Helper()
	if files := r.named(card); len(files) > 0 || r.asksFor(card) || r.onTheList(card) {
		r.t.Errorf("%s is named by %q, asked for %v, on the list %v", card, files, r.asksFor(card), r.onTheList(card))
	}
	if due := r.waiting(); due != next.Nothing {
		r.t.Errorf("the files wait for %v", due)
	}
}

// startsAgain leads the goal from its start to its end, on root-c.
func (g newKeyGoal) startsAgain() {
	r := g.rig
	r.t.Helper()
	p := r.preview(g.wish())
	if !p.CanStart || !strings.Contains(asJSON(r.t, p), "root-c") {
		r.t.Fatalf("the goal does not start again: %s", asJSON(r.t, p))
	}
	r.mu.Lock()
	r.faults, r.states = nil, nil
	r.mu.Unlock()
	r.person.mu.Lock()
	r.person.said = nil
	r.person.mu.Unlock()
	r.wish(g.wish())
	r.walk(r.over())
	if f := r.factsNow(); len(f.Company.Keys) != g.keys || f.rootKey("root-c") == nil {
		r.t.Errorf("the root keys: %+v; said %q", f.Company.Keys, r.person.said)
	}
	if due := r.waiting(); due != next.Nothing {
		r.t.Errorf("in the end the files wait for %v", due)
	}
	r.clean()
}

func TestEndingTheReplacementAtItsDay(t *testing.T) {
	t.Parallel()
	g := replacing(t)
	r := g.rig
	before := asJSON(t, r.tree(r.bundle()))
	r.wish(g.wish())
	r.walk(func(v View) bool {
		return v.Goal != nil && v.Goal.Steps[v.Goal.At].base().Kind == StepOverlapDay && v.Goal.Now.Phase == PhaseForm
	})
	words, _ := r.endNow()
	says(t, words, "No new root key is made, and your root keys are as they were.")
	if after := asJSON(t, r.tree(r.bundle())); after != before {
		t.Errorf("the folder is not as it was: %s\nbefore %s", after, before)
	}
	g.startsAgain()
}

// A card that ritueel refused gets nothing, and the folder of the root does not name it.
func TestEndingANewRootKeyAfterARefusedCard(t *testing.T) {
	t.Parallel()
	for name, goal := range newKeyGoals {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := goal(t)
			r := g.rig
			r.rootCard("strange", rootcardtest.Options{PIN: "hq4tz9"})
			r.wish(g.wish())
			r.walk(atCard("root-c", PhasePlug))
			r.plug("strange")
			r.walk(func(View) bool { return r.person.read("so it is not new") })
			words, _ := r.endNow()
			if text := strings.Join(words.Stays, " "); strings.Contains(text, "root-c") {
				t.Errorf("no card became root-c, and the page says %q", text)
			}
			r.nothingOf("root-c")
			r.unplug("strange")
			g.startsAgain()
		})
	}
}

// The card has its PIN and its name, and nothing else. It stops the writes of the whole program, so it runs alone.
func TestEndingANewRootKeyWithThePINSet(t *testing.T) {
	for name, goal := range newKeyGoals {
		t.Run(name, func(t *testing.T) {
			g := goal(t)
			r := g.rig
			r.wish(g.wish())
			r.endAfterThePIN("root-c")
			words, _ := r.endStopped()
			says(t, words, "root-c got no key. It has the PIN that you chose for it.", "ykman piv reset")
			r.nothingOf("root-c")
			// the person empties the card, as the page says
			r.unplug("root-c")
			r.rootCard("root-c", rootcardtest.Options{})
			g.startsAgain()
		})
	}
}

// The set-up of the card stopped after its file was locked. The card stays on the list, and the next new root key goes on it.
func TestEndingANewRootKeyInTheSetUpOfItsCard(t *testing.T) {
	for name, goal := range newKeyGoals {
		t.Run(name, func(t *testing.T) {
			g := goal(t)
			r := g.rig
			r.wish(g.wish())
			stopped := false
			if !r.endWhen(func(v View) bool { return stopped && v.Goal != nil && !v.Goal.Open && v.Goal.End != nil },
				func() bool { return len(r.glob("sealed/cards/root-c-*")) > 0 }, func() { stopped = true }) {
				t.Fatal("the set-up has no write after its locked file")
			}
			words, _ := r.endStopped()
			if text := strings.Join(words.Stays, " "); strings.Contains(text, "ykman piv reset") || !strings.Contains(text, "goes on it") {
				t.Errorf("the page says %q", text)
			}
			if r.asksFor("root-c") || !r.onTheList("root-c") || !slices.Equal(r.named("root-c"), []string{cardPath("root-c")}) {
				t.Errorf("asks %v, on the list %v, named by %q", r.asksFor("root-c"), r.onTheList("root-c"), r.named("root-c"))
			}
			g.startsAgain()
		})
	}
}

// The card is set up, and its key is not made.
func TestEndingANewRootKeyBeforeTheKey(t *testing.T) {
	t.Parallel()
	for name, goal := range newKeyGoals {
		for _, title := range []string{"Choose two places for files", "Make the new root key"} {
			t.Run(name+"/"+title, func(t *testing.T) {
				t.Parallel()
				g := goal(t)
				r := g.rig
				r.wish(g.wish())
				r.walk(atStep(title))
				words, _ := r.endNow()
				says(t, words, "root-c is set up, and it has no root key. The next new root key of this window goes on it. Do not empty it.")
				if text := strings.Join(words.Stays, " "); strings.Contains(text, "ykman piv reset") {
					t.Errorf("the page has the card emptied: %q", text)
				}
				if r.asksFor("root-c") || !r.onTheList("root-c") || r.waiting() != next.Nothing {
					t.Errorf("asks %v, on the list %v, due %v", r.asksFor("root-c"), r.onTheList("root-c"), r.waiting())
				}
				g.startsAgain()
			})
		}
	}
}

// The key is made, and the second copy of its files is not. Nothing is taken back.
func TestEndingANewRootKeyAfterTheKey(t *testing.T) {
	t.Parallel()
	for name, goal := range newKeyGoals {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := goal(t)
			r := g.rig
			r.wish(g.wish())
			r.walk(atStep("Save the files that can end a key"))
			words, _ := r.endNow()
			if name == "replace" {
				says(t, words, "The new root key on root-c signs beside the others. That cannot be taken back.")
			}
			if f := r.factsNow(); len(f.Company.Keys) != g.keys || f.rootKey("root-c") == nil || !r.asksFor("root-c") || !r.onTheList("root-c") {
				t.Errorf("the root keys: %+v", f.Company.Keys)
			}
			if due := r.waiting(); due != next.Nothing {
				t.Errorf("the files wait for %v", due)
			}
			r.clean()
		})
	}
}

// A ritueel.yaml that a person changed stays as it is. The plan ends all the same, and the page says how the entry is taken out.
func TestEndingANewRootKeyKeepsARitueelYamlThatWasChangedByHand(t *testing.T) {
	t.Parallel()
	for name, goal := range newKeyGoals {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := goal(t)
			r := g.rig
			r.wish(g.wish())
			r.walk(atStep("Choose two places for files"))
			file := filepath.Join(r.bundle(), wanted.SettingsPath)
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			mine := strings.Replace(string(data), "\nroot_keys:\n", "\nroot_keys:\n  # mine\n", 1)
			if err := os.WriteFile(file, []byte(mine), 0o600); err != nil {
				t.Fatal(err)
			}
			words, _ := r.endNow()
			says(t, words, "it still asks for a new root key on root-c", "take the entry with root-c out of root_keys in ritueel.yaml", cardPath("root-c"))
			if now, err := os.ReadFile(file); err != nil || string(now) != mine {
				t.Errorf("the file was changed: %s, %v", now, err)
			}
			if !r.onTheList("root-c") || r.waiting() != next.CompanyAdd {
				t.Errorf("on the list %v, due %v", r.onTheList("root-c"), r.waiting())
			}
		})
	}
}

// One card was to take the GPG key and the root key of the lost one. Its GPG key is made, and the goal ends before the root key.
func TestEndingALostCardOfBothKindsBeforeTheNewRootKey(t *testing.T) {
	t.Parallel()
	for _, title := range []string{"End the root key on root-a", "Let your root use root-c", "Make the new root key"} {
		t.Run(title, func(t *testing.T) {
			t.Parallel()
			r := aKeyOnTwoRootCards(t)
			r.rootOnMyCards()
			r.walk(madeRoot)
			r.newRootCard("root-c")
			wish := r.lostRoot("root-a")
			r.unplug("root-a")
			r.plug("root-b")
			r.wish(wish)
			r.walk(atTitle(title))
			words, _ := r.endNow()
			if text := strings.Join(words.Stays, " "); strings.Contains(text, "ykman") || strings.Contains(text, "got no key") {
				t.Errorf("root-c holds a main key, and the page says %q", text)
			}
			if !r.onTheList("root-c") {
				t.Error("root-c is off the list")
			}
			root := r.rootFacts()
			if k := pendingRootKey(root); k != nil {
				t.Errorf("ritueel.yaml still asks for a key on %s", k.Card)
			}
			if p := r.preview(wish); !p.CanStart {
				t.Fatalf("the goal does not start again: %s", asJSON(t, p))
			}
			r.wish(wish)
			r.walk(r.over())
			if root := r.rootFacts(); root.rootKey("root-c") == nil || root.rootKey("root-a") != nil || len(root.Company.Keys) != 2 {
				t.Errorf("the root keys: %+v; said %q", root.Company.Keys, r.person.said)
			}
		})
	}
}

// The set-up of the new root card stops, and the card gets a key while it is out. After “Try again” it gets no command that changes
// it and none with a secret, and the person reads what to do.
func TestANewRootCardThatGotAKeyBeforeTryAgainIsSentNothing(t *testing.T) {
	t.Parallel()
	for name, goal := range newKeyGoals {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := goal(t)
			r := g.rig
			r.wish(g.wish())
			r.walk(atCard("root-c", PhasePlug))
			r.roots[serials["root-c"]].PullBefore(rootcardtest.Point{Command: rootcardtest.SetManagementKey})
			r.walk(atCard("root-c", PhaseMissed))
			r.unplug("root-c")
			aGPGKey(r, "root-c")
			before := r.writes("root-c")
			r.plug("root-c")
			r.hears(cardHoldsGPG + nothingChanged + " Or end this plan, and start the goal again with another card.")
			if after := r.writes("root-c"); after != before {
				t.Errorf("the card got %d commands with a secret or a change", after-before)
			}
		})
	}
}

// The card is set up, its plan is ended, and it gets a key of somebody else. The next start does not use it, and the way that the page
// names leads to another card.
func TestASetUpRootCardThatGotAKeyBetweenTwoPlansIsNotUsed(t *testing.T) {
	t.Parallel()
	for name, goal := range newKeyGoals {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := goal(t)
			r := g.rig
			r.wish(g.wish())
			r.walk(atStep("Choose two places for files"))
			r.endNow()
			r.unplug("root-c")
			aGPGKey(r, "root-c")
			before := r.writes("root-c")
			r.wish(g.wish())
			r.hears(cardHoldsGPG + nothingChanged + " Or end this plan, and start the goal again with another card. If " + cardPath("root-c"))
			r.endStopped()
			if after := r.writes("root-c"); after != before || r.asksFor("root-c") {
				t.Errorf("the card got %d commands with a secret or a change, and asked for %v", after-before, r.asksFor("root-c"))
			}
			r.s.goals.Wait() // the end of the plan still reads the folder
			if err := os.Remove(filepath.Join(r.bundle(), cardPath("root-c"))); err != nil {
				t.Fatal(err)
			}
			r.unplug("root-c")
			r.newRootCard("root-d")
			r.person.mu.Lock()
			r.person.said = nil
			r.person.mu.Unlock()
			r.wish(g.wish())
			r.walk(r.over())
			if f := r.factsNow(); len(f.Company.Keys) != g.keys || f.rootKey("root-d") == nil || r.waiting() != next.Nothing {
				t.Errorf("due %v, the root keys: %+v; said %q", r.waiting(), f.Company.Keys, r.person.said)
			}
		})
	}
}

// Two new cards are in the computer: the person picks the one for the new root key, and the other one gets nothing.
func TestTheCardOfANewRootKeyIsPicked(t *testing.T) {
	t.Parallel()
	for name, goal := range newKeyGoals {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := goal(t)
			r := g.rig
			r.newRootCard("root-d")
			r.wish(g.wish())
			r.walk(atCard("root-c", PhasePlug))
			r.plug("root-c")
			r.plug("root-d")
			v := r.wait(func(v View) bool {
				n := 0
				for _, p := range v.Goal.Now.Pick {
					if pickable(p) {
						n++
					}
				}
				return v.Goal.Now.Phase == PhasePick && n == 2
			})
			r.take(idOf(t, v, "root-d"))
			r.walk(func(v View) bool { return v.Goal != nil && v.Goal.Steps[v.Goal.At].base().Title == "Set up root-c" })
			if got := r.factsNow().Cards["root-c"].Serial; uint32(got) != serials["root-d"] || !r.asksFor("root-c") {
				t.Errorf("root-c is the card %v, and asked for %v", got, r.asksFor("root-c"))
			}
			if slices.ContainsFunc(r.kept().Cards, func(k KnownCard) bool { return uint32(k.Serial) == serials["root-c"] }) {
				t.Error("the card that was not picked got a name")
			}
		})
	}
}
