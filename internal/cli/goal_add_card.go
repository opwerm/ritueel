package cli

import (
	"context"
	"errors"
	"strings"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/goalterm"
)

// The goal command `ritueel keys add` (record 0022), and what the goal commands for keys that are there have in common.

var addCardSpec = spec{
	name:    "add",
	usage:   "add a day-to-day card to your GPG key, one question at a time (test keys on test cards only)",
	run:     runAddCard,
	secrets: opensSecrets,
}

func runAddCard(ctx context.Context, c *Call) (*Result, error) {
	if len(c.Args) > 0 {
		return nil, UsageError{Msg: "keys add takes no argument"}
	}
	return runGoal(ctx, c, "keys add", goalterm.AddCard)
}

// runGoal leads a goal at the terminal for the command word. It is for a person: it has no --confirm and no JSON, and it
// keeps the keys in the folder that the list of owners names (record 0022, rule 10).
func runGoal(ctx context.Context, c *Call, word string, lead func(context.Context, goalterm.Setup) (goalterm.Done, error)) (*Result, error) {
	// protected first: what follows may be refused, and none of it may be said by a process that cannot open a key
	ctx, err := c.protect(ctx)
	if err != nil {
		return nil, err
	}
	switch {
	case c.Global.Output == OutputJSON:
		return nil, UsageError{Msg: word + " is for a person and has no JSON output: a script uses apply and revoke"}
	case c.Global.Dir != "":
		return nil, UsageError{Msg: word + " takes no --dir: it takes the folder that your list of owners names"}
	case c.Env.Goals == nil:
		return nil, errors.New("this program cannot reach the cards and folders of the computer")
	}
	terminal := terminalOf(c)
	if !terminal.IsTerminal() || !c.Env.StdinIsTerminal {
		return nil, UsageError{Msg: word + " asks you one thing at a time, and standard input is not a terminal: a script uses apply and revoke"}
	}
	done, err := lead(ctx, goalterm.Setup{
		Computer: c.Env.Goals, Home: c.Env.Home, Settings: c.Env.ConfigDir, Now: c.Env.Now, Env: ceremony.Env{Now: c.Env.Now, Self: c.Env.Self}, Change: changeInputs(c),
		Terminal: terminal, In: c.Env.Stdin, Person: c.Env.Stderr, Out: c.Env.Stdout, Cloud: goalCloud(c),
	})
	var notBuilt *goalterm.NotBuilt
	switch {
	case errors.As(err, &notBuilt):
		return nil, UsageError{Msg: notBuilt.Msg}
	case errors.Is(err, goalterm.ErrStopped):
		return nil, goalStopped{errors.New("you stopped before the end; what was done stays, and ritueel " + word + " goes on from there, or ends the plan")}
	case errors.Is(err, goalterm.ErrNoStart), errors.Is(err, goalterm.ErrEnded):
		return nil, goalStopped{err}
	case err != nil:
		return nil, err
	}
	var text strings.Builder
	if len(done.Same) > 0 {
		text.WriteString("\nSame as:\n")
	}
	for _, line := range done.Same {
		text.WriteString("  " + line + "\n")
	}
	for _, note := range done.Notes {
		text.WriteString(note + "\n")
	}
	return &Result{ExitCode: ExitOK, Text: text.String()}, nil
}
