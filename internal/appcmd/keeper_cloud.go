package appcmd

import (
	"ritueel.id/ritueel/internal/app"
	"ritueel.id/ritueel/internal/guide"
)

// The goals of a certificate root whose key is in AWS KMS. Such a root has no card, so a plan file says only which goal
// it is and that the place is the cloud: the account, the Regions and the roles stand in ritueel.yaml of the folder, and
// no profile is kept, so the person names them again.

const goalRootCloud = "first-root-cloud"

// cloudAnswersOf are the answers of a plan of such a goal, and false for any other plan.
func cloudAnswersOf(p app.Plan) (guide.Answers, bool) {
	a := guide.Answers{Key: guide.KeyRoot, Place: guide.PlaceCloud}
	noCard := len(p.Roots) == 0
	switch {
	case p.Goal == goalRootCloud:
		a.Goal = guide.GoalMakeRoot
	case p.Goal == goalRenew && p.Root && noCard:
		a.Goal = guide.GoalRenew
	case p.Goal == goalSign && noCard:
		a.Goal, a.Request, a.Service = guide.GoalSignIntermediate, p.Request, p.Service
	default:
		return guide.Answers{}, false
	}
	return a, true
}

// cloudPlanOf is the plan of answers whose place is the cloud, and false for one that the app cannot go on with.
func cloudPlanOf(a guide.Answers) (app.Plan, bool) {
	var p app.Plan
	switch {
	case a.Key != guide.KeyRoot || len(a.Names.Root) != 0:
		return p, false
	case a.Goal == guide.GoalMakeRoot:
		p.Goal = goalRootCloud
	case a.Goal == guide.GoalRenew:
		p.Goal, p.Root = goalRenew, true
	case a.Goal == guide.GoalSignIntermediate && a.Request != "":
		p.Goal, p.Request, p.Service = goalSign, a.Request, a.Service
	default:
		return p, false
	}
	return p, true
}
