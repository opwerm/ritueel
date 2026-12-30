package cli

import (
	"context"

	"ritueel.id/ritueel/internal/goalterm"
)

// The goal command `ritueel practise`: a whole goal with test keys on spare cards, kept apart from the real keys.

var practiseSpec = spec{
	name:    "practise",
	usage:   "practise a whole goal with test keys on spare cards, one question at a time; nothing of it is a real key",
	run:     runPractise,
	secrets: opensSecrets,
}

func runPractise(ctx context.Context, c *Call) (*Result, error) {
	if len(c.Args) > 0 {
		return nil, UsageError{Msg: "practise takes no argument"}
	}
	return runGoal(ctx, c, "practise", goalterm.Practise)
}
