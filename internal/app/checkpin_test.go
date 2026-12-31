//go:build linux

package app

import (
	"context"
	"testing"

	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/window/question"
)

const checkTitle = "Check the PIN of root-a"

// spendRootPIN types a wrong PIN at root-a, as a person did before this moment.
func (r *rig) spendRootPIN(times int) {
	r.t.Helper()
	for range times {
		c, err := r.root(context.Background(), serials["root-a"], 0, rootcard.JobCheckPIN)
		if err != nil {
			r.t.Fatal(err)
		}
		if err := c.CheckPIN(context.Background(), []byte("nv3km8")); !rootcard.WrongSecret(err) {
			r.t.Fatal(err)
		}
		_ = c.Close()
	}
}

// A root card with too few tries for a ceremony: with two the page asks for the PIN and the step goes on, with one it says what
// remains and sends nothing.
func TestAMistypedPINOfARootCard(t *testing.T) {
	for name, tc := range map[string]struct {
		spent   int
		answer  string // at the check: "" for the right PIN
		said    string // a sentence that ends the walk, "" for a walk to the end of the goal
		asked   int
		triesAt int // the tries of root-a after the walk
	}{
		"two tries, the right PIN": {spent: 1, asked: 1, triesAt: 3},
		"two tries, a wrong PIN":   {spent: 1, answer: "nv3km8", said: "One try left. Stop and look up the PIN", asked: 1, triesAt: 1},
		"two tries, no":            {spent: 1, answer: "no", asked: 2, triesAt: 3},
		"one try":                  {spent: 2, said: "One try left. Stop and look up the PIN", triesAt: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRig(t)
			r.start()
			ready := func(v View) bool {
				return v.Goal != nil && v.Goal.Open && v.Goal.Now.Phase == PhaseReady && v.Goal.Steps[v.Goal.At].base().Title == "Make the two main keys"
			}
			r.walk(ready)
			r.spendRootPIN(tc.spent)
			if tc.answer != "" {
				once := false
				r.person.instead = func(title string) (string, error, bool) {
					// the PINs of a page are answered by the card, so the first one of root-a after the spent one is the check
					if title != "PIN of root-a" || once {
						return "", nil, false
					}
					once = true
					if tc.answer == "no" {
						return "", question.ErrNo, true
					}
					return tc.answer, nil, true
				}
			}
			if tc.said != "" {
				r.walk(func(View) bool { return r.person.read(tc.said) })
			} else {
				r.walk(finished)
			}
			r.stop()
			if n := r.person.count(checkTitle); n != tc.asked {
				t.Errorf("the check was asked %d times, want %d", n, tc.asked)
			}
			if tc.said != "" {
				if n := r.roots[serials["root-a"]].State().PIN.TriesLeft; n != tc.triesAt {
					t.Errorf("%d tries", n)
				}
				r.clean()
				return
			}
			r.finishedWell("day-a")
		})
	}
}
