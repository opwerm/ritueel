package appcmd

import (
	"slices"

	"ritueel.id/ritueel/internal/app"
	"ritueel.id/ritueel/internal/guide"
)

// The goals about one root key of a certificate root. Their plans name two root cards: the card of the key that is replaced
// or that ends, and the new card or a card that stays. The day of an overlap stands in ritueel.yaml, not here.
const (
	goalReplaceRoot = "replace-root"
	goalEndRoot     = "end-root"
)

// The plan of the end of the main key that was brought along names no card. It is the one plan of an end of a GPG key that
// says there was a key before; the name of what was lost says that the key is stolen. Both are members that the plan file
// has already.
const (
	goalEndBrought = "end-brought"
	endsStolen     = "stolen"
	// endsReplaced stands in the same member, in the plan that finishes an end of a root key that stopped half way.
	endsReplaced = "replaced"
)

func broughtAnswers(p app.Plan, a *guide.Answers) {
	a.Goal, a.OldKey, a.Names = guide.GoalEnd, true, guide.Names{}
	if slices.Contains(p.Days, endsStolen) {
		a.Lost = endsStolen
	}
}

func broughtPlanOf(a guide.Answers) (app.Plan, bool) {
	if a.Goal != guide.GoalEnd || a.Key != guide.KeyGPG || a.Place != guide.PlaceCards || !a.OldKey {
		return app.Plan{}, false
	}
	p := app.Plan{Goal: goalEndBrought}
	if a.Lost == endsStolen {
		p.Days = []string{endsStolen}
	}
	return p, true
}

// The plan of a new pair of main keys of a GPG key names the card of the present published key, the two new root cards and the
// new day-to-day card. The last day of the overlap, once it is given, stands in the member of what was lost, which such a plan
// has no other use for.
const goalNewPair = "new-pair"

func pairAnswers(p app.Plan, a *guide.Answers) {
	// a list of answers has two root cards: the card of the present standby is not one of the plan, and has a name beside the other
	a.Goal, a.NewPlace = guide.GoalReplace, guide.PlaceCards
	a.Names = guide.Names{Root: []string{p.Roots[0], p.Roots[0] + "-standby"}, NewPair: p.Roots[1:], NewDaily: p.Days[:1]}
	if len(p.Days) > 1 {
		a.Lost = p.Days[1]
	}
}

func pairPlanOf(a guide.Answers) (app.Plan, bool) {
	n := a.Names
	if a.Goal != guide.GoalReplace || a.Key != guide.KeyGPG || a.Place != guide.PlaceCards || len(n.Root) != 2 || len(n.NewPair) != 2 || len(n.NewDaily) != 1 {
		return app.Plan{}, false
	}
	p := app.Plan{Goal: goalNewPair, Roots: []string{n.Root[0], n.NewPair[0], n.NewPair[1]}, Days: []string{n.NewDaily[0]}}
	if a.Lost != "" {
		p.Days = append(p.Days, a.Lost)
	}
	return p, true
}

// rootKeyAnswers are the answers of such a plan.
func rootKeyAnswers(p app.Plan, a *guide.Answers) {
	a.Goal, a.Key = guide.GoalEnd, guide.KeyRoot
	if p.Goal == goalReplaceRoot {
		a.Goal, a.NewPlace = guide.GoalReplace, guide.PlaceCards
		return
	}
	// an end that stopped half way is finished for the reason that the person chose, also after a new start of the program
	for _, how := range []string{endsStolen, endsReplaced} {
		if slices.Contains(p.Days, how) {
			a.Lost = how
		}
	}
}

// rootKeyPlan is the plan of such answers.
func rootKeyPlan(a guide.Answers, p *app.Plan) {
	p.Goal, p.Root = goalEndRoot, true
	if a.Goal == guide.GoalReplace {
		p.Goal = goalReplaceRoot
		return
	}
	if a.Lost == endsStolen || a.Lost == endsReplaced {
		p.Days = []string{a.Lost}
	}
}
