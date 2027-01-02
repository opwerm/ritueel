//go:build linux

package cli

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/cloudkms/kmstest"
)

// A person ends the plan of a goal at the terminal, without the window.

const (
	mgGoOn   = "Press Enter to go on, type end to end this plan, or type stop."
	mgYesEnd = "Type yes and press Enter to end this plan."
	mgEnded  = "you ended the plan; what was made stays"
)

// mgEnds ends the plan: the first yes is a no, after which the plan is still there.
func mgEnds() func(news string) (string, bool) {
	no := false
	return func(news string) (string, bool) {
		switch last := mgLast(news); {
		case strings.HasPrefix(last, mgGoOn):
			return "end", true
		case strings.HasPrefix(last, mgYesEnd) && !no:
			no = true
			return "", true
		case strings.HasPrefix(last, mgYesEnd):
			return "yes", true
		}
		return "", false
	}
}

// mgStops types stop at the first question of a step.
func mgStops(news string) (string, bool) {
	return "stop", strings.Contains(news, "\nStep ") && strings.HasSuffix(mgLast(news), "or type stop.")
}

// mgStopAndEnd stops a goal, and ends its plan with the same command.
func mgStopAndEnd(t *testing.T, m *mgComputer, run func(say func(string) (string, bool)) result) {
	t.Helper()
	r := run(mgStops)
	if r.code != ExitNotConfirmed || !strings.Contains(r.stderr, "goes on from there, or ends the plan") || mgPlanFile(t, m.home) == "" {
		t.Fatalf("not stopped with a plan: (%d)\n%s", int(r.code), r.stderr)
	}
	r = run(mgEnds())
	t.Logf("%s", r.stderr)
	if r.code != ExitNotConfirmed || !strings.Contains(r.stderr, mgEnded) || strings.Count(r.stderr, mgYesEnd) != 2 {
		t.Fatalf("not ended: (%d)\n%s", int(r.code), r.stderr)
	}
	if strings.Count(r.stderr, mgGoOn) != 2 {
		t.Errorf("after a no the plan does not stand:\n%s", r.stderr)
	}
	if text := mgPlanFile(t, m.home); text != "" {
		t.Errorf("the plan is still there: %s", text)
	}
}

func TestEndingAPlanAtATerminal(t *testing.T) {
	t.Run("the keys of a person", func(t *testing.T) {
		m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
		mgStopAndEnd(t, m, func(say func(string) (string, bool)) result {
			r, _, _ := mgMake(t, m, func(news string) (string, bool) {
				if !strings.Contains(news, "Step 4 of") && !strings.Contains(news, mgGoOn) && !strings.Contains(news, mgYesEnd) {
					return "", false // the first steps keep no plan
				}
				return say(news)
			})
			return r
		})
	})
	t.Run("a certificate root", func(t *testing.T) {
		m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
		mgStopAndEnd(t, m, func(say func(string) (string, bool)) result {
			r, _, _ := mgMakeRoot(t, m, func(news string) (string, bool) {
				if strings.Contains(news, "Step 1 of") {
					return "", false
				}
				return say(news)
			}, "--place", "cards")
			return r
		})
	})
	t.Run("keys that are there", func(t *testing.T) {
		m := mgMade(t)
		for _, args := range [][]string{{"keys", "add"}, {"cards", "lost", "day-a"}} {
			mgStopAndEnd(t, m, func(say func(string) (string, bool)) result {
				r, _ := mgGoal(t, m, say, args...)
				return r
			})
		}
	})
}

// A wrong account or role is written once. The advice at the stop is a way that works at once.
func TestTheAdviceToEndAPlanWorksAtATerminal(t *testing.T) {
	m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
	w := kmstest.New(clAccount)
	for _, name := range []string{"admin", "ceremony", "glass", "deletion"} {
		w.Principal(clRole(name)) // the admin role may make no key
	}
	ends := mgEnds()
	missed := 0
	r, p := mgRunCloud(t, m, w, func(news string) (string, bool) {
		if strings.Contains(news, "Press Enter to try the step again, type end to end this plan, or type stop.") {
			missed++
			return "end", true
		}
		return ends(news)
	}, "keys", "make", "root", "--place", "cloud")
	t.Logf("%s", p.all.String())
	if r.code != ExitNotConfirmed || missed != 1 || !strings.Contains(r.stderr, "do not try again: type end, and begin again") || !strings.Contains(r.stderr, mgEnded) {
		t.Fatalf("(%d), stopped %d times\n%s", int(r.code), missed, p.all.String())
	}
	if text := mgPlanFile(t, m.home); text != "" {
		t.Errorf("the plan is still there: %s", text)
	}
}

// The end of a practice at the terminal ends its plan too, and says how the cards are emptied.
func TestEndingAPracticeAtATerminal(t *testing.T) {
	m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
	run := func(say func(string) (string, bool)) result {
		r, _ := mgGoal(t, m, func(news string) (string, bool) {
			if strings.HasSuffix(mgLast(news), "Type a number from 1 to 2 and press Enter.") {
				return "2", true
			}
			if strings.Contains(news, "Step 1 of") {
				return mgRoot(news)
			}
			if line, ok := say(news); ok {
				return line, true
			}
			return mgRoot(news)
		}, "practise")
		return r
	}
	mgStopAndEnd(t, m, run)
	if r := run(mgStops); !strings.Contains(r.stderr, "What do you want to practise?") || strings.Contains(r.stderr, "not finished") {
		t.Errorf("the practice is still there:\n%s", r.stderr)
	}
}
