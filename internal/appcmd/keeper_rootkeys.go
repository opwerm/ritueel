package appcmd

import (
	"ritueel.id/ritueel/internal/app"
	"ritueel.id/ritueel/internal/guide"
)

// The goals about one root key of a certificate root. Their plans name two root cards: the card of the key that is replaced
// or that ends, and the new card or a card that stays. The day of an overlap stands in ritueel.yaml, not here.
const (
	goalReplaceRoot = "replace-root"
	goalEndRoot     = "end-root"
)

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
