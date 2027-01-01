package app

import (
	"slices"
	"testing"

	"ritueel.id/ritueel/internal/guide"
)

func TestEveryGoalOfTheWindowIsOneOfTheList(t *testing.T) {
	t.Parallel()
	for _, g := range goals {
		l, ok := g.(lister)
		if !ok {
			t.Fatalf("the goal %s does not say which goal of the list it is (Listed)", g.ID())
		}
		if !slices.ContainsFunc(guide.Goals(), func(of guide.Goal) bool { return of.ID == l.Listed() }) {
			t.Errorf("the goal %s says it is %q, which is not in the list", g.ID(), l.Listed())
		}
	}
}

func TestTheListOfTheFirstPage(t *testing.T) {
	t.Parallel()
	list := menu(false)
	if len(list) != len(guide.Goals()) {
		t.Fatalf("%d goals, want %d", len(list), len(guide.Goals()))
	}
	for i, of := range guide.Goals() {
		got := list[i]
		if got.ID != string(of.ID) || got.Title != of.Title || got.Summary != of.Summary || len(got.Ways) == 0 {
			t.Errorf("%d: %+v", i, got)
		}
		built := []guide.GoalID{guide.GoalMakeGPG, guide.GoalMakeRoot, guide.GoalMakeSoftware, guide.GoalSignIntermediate, guide.GoalAddCard, guide.GoalLostCard, guide.GoalRenew, guide.GoalReplace, guide.GoalEnd, guide.GoalPractise}
		if got.Built != slices.Contains(built, of.ID) {
			t.Errorf("%s: built %v", got.ID, got.Built)
		}
	}
	// "Publish my public key" is a page of a program that has the network, and no goal of the package
	for _, got := range menu(true) {
		if got.ID == string(guide.GoalPublish) && !got.Built {
			t.Error("a program with a Publish page says that publishing is not built")
		}
	}
}
