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

// rootKeyAnswers are the answers of such a plan.
func rootKeyAnswers(p app.Plan, a *guide.Answers) {
	a.Goal, a.Key = guide.GoalEnd, guide.KeyRoot
	if p.Goal == goalReplaceRoot {
		a.Goal, a.NewPlace = guide.GoalReplace, guide.PlaceCards
	}
}

// rootKeyPlan is the plan of such answers.
func rootKeyPlan(a guide.Answers, p *app.Plan) {
	p.Goal, p.Root = goalEndRoot, true
	if a.Goal == guide.GoalReplace {
		p.Goal = goalReplaceRoot
	}
}
