package cli

import (
	"context"

	"ritueel.id/ritueel/internal/goalterm"
)

// The goal commands `ritueel keys replace` and `ritueel keys end` (record 0022).

var replaceSpec = spec{
	name:    "replace",
	usage:   "put a new root key of a certificate root beside the present ones, one question at a time (test keys on test cards only)",
	run:     runReplace,
	secrets: opensSecrets,
}

var endSpec = spec{
	name:    "end",
	usage:   "end a replaced root key or the GPG key that you brought along, one question at a time (test keys only)",
	run:     runEnd,
	secrets: opensSecrets,
}

func runReplace(ctx context.Context, c *Call) (*Result, error) {
	if len(c.Args) > 0 {
		return nil, UsageError{Msg: "keys replace takes no argument"}
	}
	return runGoal(ctx, c, "keys replace", goalterm.Replace)
}

func runEnd(ctx context.Context, c *Call) (*Result, error) {
	if len(c.Args) > 0 {
		return nil, UsageError{Msg: "keys end takes no argument"}
	}
	return runGoal(ctx, c, "keys end", goalterm.End)
}
