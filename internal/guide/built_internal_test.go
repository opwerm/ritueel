package guide

import (
	"slices"
	"testing"
)

// Every row of the table is of a goal and a kind of key that the catalogue has, stands once and is whole.
func TestBuiltTodayFitsTheGoals(t *testing.T) {
	seen := map[[2]string]bool{}
	for _, w := range builtToday() {
		id := [2]string{string(w.goal), string(w.key)}
		if seen[id] {
			t.Errorf("%v stands twice", id)
		}
		seen[id] = true
		goal, ok := GoalOf(w.goal)
		if !ok {
			t.Errorf("%v is of no goal", id)
			continue
		}
		way, ok := goal.Way(w.key)
		if !ok || !slices.Equal(way.Built, w.built) || !slices.Equal(way.Today, w.today) || way.Limit != w.limit {
			t.Errorf("%v: the catalogue says %+v", id, way)
		}
		if len(w.built) == 0 || len(w.today) == 0 || w.limit == notBuilt || w.steps == nil {
			t.Errorf("%v is not whole", id)
		}
	}
	works := 0
	for _, g := range Goals() {
		for _, w := range g.Keys {
			if len(w.Built) > 0 {
				works++
			} else if w.Limit != notBuilt || w.Today != nil {
				t.Errorf("%s with %s has no row and says %q %q", g.ID, w.Key, w.Limit, w.Today)
			}
		}
	}
	if works != len(seen) {
		t.Errorf("%d kinds of key work in the catalogue, and the table has %d rows", works, len(seen))
	}
}

// What a caller changes in the catalogue does not stay.
func TestGoalsAreFreshEachTime(t *testing.T) {
	first := Goals()
	first[0].Keys[0].Built[0], first[0].Keys[0].Today[0] = "changed", "changed"
	if again := Goals()[0].Keys[0]; again.Built[0] == "changed" || again.Today[0] == "changed" {
		t.Errorf("%+v", again)
	}
}
