package app

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/owners"
	"ritueel.id/ritueel/internal/window"
)

// goals are the goals that the app can lead. A new goal is one more line here and a file of its own.
// signGoal is first: the wishes to make keys name no goal.
var goals = []Goal{signGoal{}, gpgGoal{}, rootGoal{}, cloudRootGoal{}, addCardGoal{}, lostCardGoal{}, renewGoal{}, lostRootGoal{}, replaceRootGoal{}, newPairGoal{}, endRootGoal{}, endBroughtGoal{}, foundKeysGoal{}, practiseGoal{}, softwareGoal{}, signingKeyGoal{}}

// Goal is something that a person can want: see the package comment for how to add one.
type Goal interface {
	// ID names the goal in the plan file and in the state for the page. It never changes.
	ID() string
	// Read takes a wish of the page, and gives no job for a wish that is not for this goal.
	Read(wish window.Message) (Job, error)
	// Resume takes the plan of a goal that stopped.
	Resume(p Plan) (Job, error)
}

// Job is a goal with the answers of the person.
type Job interface {
	// Preview is the plan for the page. It changes nothing.
	Preview(f *Facts) (any, error)
	// Outline are the words of the goal for the page, and its steps for what the bundle holds now. It is asked when the goal
	// starts and each time it goes on, and changes nothing. The titles must not depend on what is done.
	Outline(f *Facts) Outline
}

// Outline is a goal with its steps in their order.
type Outline struct {
	Title, Way, Place string
	Parts             []string
	Steps             []Work
	// Later is true for a goal that may end without the passphrase of the owner: a step that needs it asks for it.
	Later bool
}

// Work is one step: what the page shows of it, and what the Leader does.
type Work struct {
	View Step
	// Done says that the bundle proves the step. A step is also done when a later one is. nil is a step that leaves no trace.
	Done func(f *Facts) bool
	// Do does the step and returns when it is finished. It waits for the person itself. A person who wants to try again after a
	// stop stays inside Do; an error ends the sitting of the goal, which can be continued later.
	Do func(ctx context.Context, l *Leader) error
}

// first is the first step that is not done.
func (o Outline) first(f *Facts) int {
	for i := len(o.Steps) - 1; i >= 0; i-- {
		if done := o.Steps[i].Done; done != nil && done(f) {
			return i + 1
		}
	}
	return 0
}

// view is the goal for the page.
func (o Outline) view(id string, at int) *GoalView {
	g := &GoalView{ID: id, Title: o.Title, Way: o.Way, Place: o.Place, Parts: o.Parts, At: at, Open: true, Now: Now{Phase: PhaseWork}}
	for _, w := range o.Steps {
		g.Steps = append(g.Steps, w.View)
	}
	return g
}

// Plan is what the plan file keeps of a goal that was agreed on and is not finished (record 0028). It is no yes, it does not say
// what is done, and it holds no secret, no serial number and no place of a key file.
type Plan struct {
	// Goal is the ID of the goal.
	Goal string
	// Owner is the name of the owner in the list, and Dir the bundle folder.
	Owner, Dir string
	AgreedAt   time.Time
	// Roots and Days are the names of the cards.
	Roots, Days []string
	// Request is the program that holds the intermediate, and Service the name of its request, for "sign an intermediate".
	Request guide.RequestID
	Service string
	// NoOldKey is true for the goal of a person who has no GPG key yet.
	NoOldKey bool
	// Root is true for a goal about a certificate root, when its ID does not say which sort of key it is about.
	Root bool
	// Below is where the signing key of a software key lives.
	Below guide.Place
	// FoundKeys is what the goal of "Keys we found" keeps, and nil for every other goal. Public material only.
	FoundKeys []owners.FoundKeys
}

// GoalIDs are the IDs of the goals that this version has. A [Keeper] keeps the plan of each one that writes a plan.
func GoalIDs() []string {
	ids := make([]string, len(goals))
	for i, g := range goals {
		ids[i] = g.ID()
	}
	return ids
}

// readWish finds the goal of a wish.
func readWish(wish window.Message) (Goal, Job, error) {
	for _, g := range goals {
		job, err := g.Read(wish)
		if err != nil {
			return nil, nil, err
		}
		if job != nil {
			return g, job, nil
		}
	}
	return nil, nil, window.ErrNotNow
}

// resume finds the goal of a plan file.
func resume(p Plan) (Goal, Job, error) {
	for _, g := range goals {
		if g.ID() == p.Goal {
			job, err := g.Resume(p)
			return g, job, err
		}
	}
	return nil, nil, fmt.Errorf("app: the plan file names a goal that this version does not have")
}

// messageOf is a value of the page as a message again.
func messageOf(v any) (window.Message, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return window.Message{}, err
	}
	return window.NewMessage(string(b))
}
