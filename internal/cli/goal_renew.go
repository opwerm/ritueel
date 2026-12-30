package cli

import (
	"context"

	"ritueel.id/ritueel/internal/goalterm"
)

// The goal command `ritueel keys renew` (record 0022).

var renewSpec = spec{
	name:    "renew",
	usage:   "give your keys, or a certificate root, a later last day, one question at a time (test keys on test cards only)",
	run:     runRenew,
	secrets: opensSecrets,
}

func runRenew(ctx context.Context, c *Call) (*Result, error) {
	if len(c.Args) > 0 {
		return nil, UsageError{Msg: "keys renew takes no argument"}
	}
	return runGoal(ctx, c, "keys renew", goalterm.Renew)
}
