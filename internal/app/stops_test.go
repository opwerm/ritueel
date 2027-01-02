//go:build linux

package app

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// The goal is stopped at every step and at every touch, and must end each time as if nothing had happened.

// The ways to stop in the middle.
const (
	byButton = "the button"
	byKill   = "the end of the program"
	byPull   = "a card that is pulled out"
	byWait   = "a touch that does not come"
)

// finishedWell holds that a goal ended well: two main keys, the keys of each day-to-day card, a clean history, and no card that was not asked for.
func (r *rig) finishedWell(days ...string) {
	r.t.Helper()
	r.clean()
	b, _ := r.keeper.Read()
	f, err := readFacts(r.t.Context(), b, b.Owners[len(b.Owners)-1].Bundles[0])
	if err != nil {
		r.t.Fatal(err)
	}
	if f.Published != "root-a" || f.Standby != "root-b" || f.Open != "" || !f.Encrypted || b.Plan != nil {
		r.t.Errorf("the end: published %q, standby %q, open %q, plan %v", f.Published, f.Standby, f.Open, b.Plan)
	}
	for _, name := range days {
		if c := f.Cards[name]; !c.Ready || !c.Keys || !c.Loaded {
			r.t.Errorf("%s: %+v", name, c)
		}
		card := r.days[serials[name]].model
		for _, slot := range []openpgpcardtest.Slot{openpgpcardtest.Signature, openpgpcardtest.Decryption, openpgpcardtest.Authentication} {
			if card.Public(slot) == nil {
				r.t.Errorf("%s has no key in slot %d", name, slot)
			}
		}
	}
	if slices.Contains(r.opened, serials["strange"]) {
		r.t.Error("a card that nobody named was opened")
	}
	if len(r.person.said) > 0 {
		r.t.Errorf("the person had to read %q", r.person.said)
	}
}

// slow is true for every stop in every way. Without it each stop comes once, because every try opens locked files, which takes seconds.
var slow = os.Getenv("RITUEEL_SLOW_TESTS") == "1"

func TestTheGoalGoesOnAfterAStopAtEachTouch(t *testing.T) {
	t.Parallel()
	ways := []string{byButton, byPull, byWait, byKill}
	for turn, way := range ways {
		t.Run(way, func(t *testing.T) {
			t.Parallel()
			r := newRig(t)
			touches, owed := map[string]bool{}, ""
			r.on = func(v View) { // the sitting is locked here
				g := v.Goal
				if g == nil {
					return
				}
				if g.Now.Stop != nil && owed != "" {
					if g.Now.Stop.Why != owed {
						t.Errorf("the page says %q, want %q", g.Now.Stop.Why, owed)
					}
					owed = ""
				}
				if g.Now.Phase == PhaseMissed { // the person is back
					for _, c := range r.roots {
						c.Touch()
					}
					for _, c := range r.days {
						c.untouched = false
					}
				}
				if !g.Open || g.Now.Waits == nil {
					return
				}
				name := g.Now.Waits.Name
				key := fmt.Sprint(g.Steps[g.At].base().Title, g.Now.Touched)
				if touches[key] {
					return
				}
				touches[key] = true
				if !slow && len(touches)%len(ways) != turn {
					return
				}
				root, day := r.roots[serials[name]], r.days[serials[name]]
				if strings.HasPrefix(name, "day") { // the part that waits for the touch
					root = nil
				}
				switch way {
				case byButton:
					r.s.lead(errStopped)
				case byKill:
					r.kill()
				case byPull:
					owed = StopUnplugged
					if root != nil {
						root.PullBefore(rootcardtest.Point{})
					} else {
						day.there = false
					}
					go r.unplug(name)
				case byWait:
					owed = StopLate
					if root != nil {
						root.NoTouch()
					} else {
						day.untouched = true
					}
				}
			}
			r.start()
			r.walk(finished)
			if want := 2 + mainKeyTouches + dayTouches + encryptionTouches; len(touches) < want { // a run after a stop can have more: it deletes a key
				t.Errorf("the goal had %d touches, want %d", len(touches), want)
			}
			if way == byButton && !slow {
				r.holdViews(map[string]func(View) bool{"goal-stopped": func(v View) bool {
					return v.Goal != nil && !v.Goal.Open && v.Goal.Now.Stop != nil
				}})
			}
			if owed != "" {
				t.Errorf("the page never said %q", owed)
			}
			if r.person.count("Delete the unfinished key") == 0 {
				t.Error("no key was left behind and deleted")
			}
			r.finishedWell("day-a")
		})
	}
}

func TestTheGoalGoesOnAfterAStopAtEachStep(t *testing.T) {
	t.Parallel()
	for turn, way := range []string{byButton, byKill} {
		if turn > 0 && !slow {
			break
		}
		t.Run(way+" first", func(t *testing.T) {
			t.Parallel()
			r := newRig(t)
			r.want = `{"way":"gpg","place":"cards","days":2,"old":true,"cloudSign":false}`
			r.start()
			stopped, steps, n := map[string]bool{}, map[string]bool{}, turn // steps has every step, and whether it was stopped
			last := ""
			r.walk(func(v View) bool {
				g := v.Goal
				if g == nil {
					return finished(v)
				}
				if !g.Open {
					// Before the old key is in the bundle everything begins again. After that only what lives in one try is asked again, and the
					// files are copied once more when nothing came after them. The page "Publish" is shown again: it asks the servers what they have.
					// "Use it on this computer" leaves no trace in the bundle, so it can be asked once more too.
					step := g.Steps[g.At].base()
					if last != "" && step.Title != last && !slices.Contains([]string{StepOldKey, StepPassphrase, StepEndPlaces, "files", "publish", stepUseCard}, step.Kind) {
						t.Errorf("it was stopped at %q and goes on at %q", last, step.Title)
					}
					if step.Kind == StepOldKey && r.s.facts.Adopted {
						t.Error("the old key is asked again")
					}
					last = ""
					return false
				}
				if g.Now.Phase == PhaseRun || g.Now.Phase == PhaseWork || g.Now.Phase == PhaseTouch || g.Now.Phase == PhaseDone {
					return false
				}
				title := g.Steps[g.At].base().Title
				for _, s := range g.Steps {
					steps[s.base().Title] = steps[s.base().Title] || s.base().Title == title
				}
				if key := fmt.Sprint(title, g.Now.Phase, r.s.dir != ""); !stopped[key] {
					stopped[key] = true
					if last = title; n%2 == 0 {
						if err := r.do(`{"do":"stop"}`); err != nil {
							t.Errorf("a stop at %q: %v", title, err)
						}
					} else {
						r.kill()
					}
					n++
				}
				return false
			})
			for title, was := range steps {
				if !was {
					t.Errorf("the goal was never stopped at %q", title)
				}
			}
			if len(steps) != 18 || len(stopped) < len(steps) {
				t.Errorf("%d stops at %d steps", len(stopped), len(steps))
			}
			r.finishedWell("day-a", "day-b")
		})
	}
}
