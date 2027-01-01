package app

import "ritueel.id/ritueel/internal/guide"

// The goals of the first page, "What do you want to do?". They are the one list of goals in package guide, in its order. This
// package only says which of them this window can lead.

// MenuGoal is one of the goals as the first page shows it. Ways are the kinds of keys that it is about.
type MenuGoal struct {
	ID      string       `json:"id"`
	Title   string       `json:"title"`
	Summary string       `json:"summary"`
	Ways    List[string] `json:"ways"`
	Built   bool         `json:"built"`
}

// lister is a [Goal] that is one of the goals of the list. Every Goal is one.
type lister interface{ Listed() guide.GoalID }

// menu is the list for the page. publishes says whether this program has a Publish page: that goal is a page, and no [Goal].
func menu(publishes bool) List[MenuGoal] {
	built := map[guide.GoalID]bool{guide.GoalPublish: publishes}
	for _, g := range goals {
		if l, ok := g.(lister); ok {
			built[l.Listed()] = true
		}
	}
	out := List[MenuGoal]{}
	for _, g := range guide.Goals() {
		ways := List[string]{}
		for _, w := range g.Keys {
			ways = append(ways, string(w.Key))
		}
		out = append(out, MenuGoal{ID: string(g.ID), Title: g.Title, Summary: g.Summary, Ways: ways, Built: built[g.ID]})
	}
	return out
}
