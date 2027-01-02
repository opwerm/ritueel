package goalterm

import (
	"context"
	"errors"

	"ritueel.id/ritueel/internal/app"
)

// The end of a plan at a terminal: the same as "End this plan" in the window, for every goal.

// ErrEnded is a goal whose plan the person ended. The same command begins a new one.
var ErrEnded = errors.New("you ended the plan; what was made stays")

const (
	// typeEnd is what a person types to end the plan of a goal.
	typeEnd = "end"
	// newPlan is what comes after the end of a plan that says nothing else.
	newPlan = "To do the rest later you start a new plan, from its first step."
)

// stopped waits for what the person wants with a goal that is stopped: to go on, to end its plan, or to leave it.
func (w *walker) stopped(ctx context.Context, g *app.GoalView) error {
	for {
		line, err := w.enter(ctx, "Press Enter to go on, type end to end this plan, or type stop.", typeEnd)
		if err != nil {
			return err
		}
		if line != typeEnd {
			w.step = -1
			return w.act(ctx, `{"do":"continue"}`)
		}
		if ended, err := w.endPlan(ctx, g); err != nil || ended {
			return err
		}
	}
}

// stopAndEnd ends the plan of a goal that is led. After a no the goal is a stopped one, which can go on.
func (w *walker) stopAndEnd(ctx context.Context) error {
	g, err := w.halt(ctx)
	if err != nil || g == nil { // a goal of which nothing was kept is gone with the stop
		return err
	}
	_, err = w.endPlan(ctx, g)
	return err
}

// endPlan says what the end of the plan leaves, and ends it after a yes. ended is false after a no. The end can fail or ask a
// question of its own, and a no to that leaves the goal stopped: the next state says which it was.
func (w *walker) endPlan(ctx context.Context, g *app.GoalView) (ended bool, err error) {
	w.c.say("\nYou cannot go on with a plan that you ended. What is made stays, and ritueel erases no card.")
	later := newPlan
	if g.End != nil {
		for _, line := range g.End.Stays {
			w.c.say("%s", line)
		}
		if g.End.Later != "" {
			later = g.End.Later
		}
	}
	w.c.say("%s", later)
	w.c.say("Type yes and press Enter to end this plan. Any other answer keeps it.")
	line, err := w.c.line()
	if err != nil || line == "stop" {
		return false, w.stop(ctx)
	}
	if line != "yes" {
		return false, nil
	}
	if err := w.act(ctx, `{"do":"end-plan"}`); err != nil {
		return false, err
	}
	w.step = -1
	w.s.Settle() // the states until then are those of the stopped goal still
	return true, ctx.Err()
}
