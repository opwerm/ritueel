package guide

import "slices"

// Mark returns a copy of the steps with the state of each. A step whose ID is in done is done. The first other step that waits for nothing is next, and
// every other one waits. An ID in done that no step has is not read.
//
// A step that is not built is marked like any other: it is next when its turn comes, and Built says that this version cannot do it.
//
// The page has the same function in TypeScript. Both are held to testdata/mark.json.
func Mark(steps []Step, done []string) []Step {
	out := slices.Clone(steps)
	isDone := func(id string) bool { return slices.Contains(done, id) }
	found := false
	for i := range out {
		s := &out[i]
		switch {
		case isDone(s.ID):
			s.State = StateDone
		case !found && !slices.ContainsFunc(s.After, func(id string) bool { return !isDone(id) }):
			s.State, found = StateNext, true
		default:
			s.State = StateWaits
		}
	}
	return out
}
