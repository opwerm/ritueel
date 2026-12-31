package cli

import (
	"context"

	"ritueel.id/ritueel/internal/goalterm"
)

// The goal command `ritueel cards lost` (record 0022).

var lostCardSpec = spec{
	name:      "lost",
	usage:     "end the keys of a card that is lost or stolen, a root card too, one question at a time (test keys on test cards only)",
	argsUsage: "[CARD]",
	run:       runLostCard,
	secrets:   opensSecrets,
}

func runLostCard(ctx context.Context, c *Call) (*Result, error) {
	if len(c.Args) > 1 {
		return nil, UsageError{Msg: "cards lost takes one card at most"}
	}
	name := ""
	if len(c.Args) == 1 {
		name = c.Args[0]
	}
	return runGoal(ctx, c, "cards lost", func(ctx context.Context, s goalterm.Setup) (goalterm.Done, error) {
		return goalterm.LostCard(ctx, s, name)
	})
}
