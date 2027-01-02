package cli

import (
	"context"
	"errors"
	"slices"
	"strings"

	ucli "github.com/urfave/cli/v3"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/goalterm"
	"ritueel.id/ritueel/internal/guide"
)

// The goal commands `ritueel keys make gpg`, `ritueel keys make root`, `ritueel keys make software` and `ritueel keys sign
// intermediate` (record 0022). What they need of the computer is [Env.Goals].

const flagPlace = "place"

var makeGPGSpec = spec{
	name:      "gpg",
	usage:     "make your own GPG key with day-to-day cards, one question at a time (test keys on test cards only)",
	argsUsage: "[--place cards]",
	flags: func() []ucli.Flag {
		return []ucli.Flag{&ucli.StringFlag{Name: flagPlace, Usage: "where the main key lives: cards, cloud or file; asked when left out; only `PLACE` cards is built"}}
	},
	run:     runMakeGPG,
	secrets: opensSecrets,
}

var makeRootSpec = spec{
	name:      "root",
	usage:     "make your own certificate root, on two cards or with its key in AWS KMS, one question at a time (test keys only)",
	argsUsage: "[--place cards|cloud]",
	flags: func() []ucli.Flag {
		return []ucli.Flag{&ucli.StringFlag{Name: flagPlace, Usage: "where the root keys live: cards, cloud or file; asked when left out; only `PLACE` cards and cloud are built"}}
	},
	run:     runMakeRoot,
	secrets: opensSecrets,
}

var makeSoftwareSpec = spec{
	name:      "software",
	usage:     "make a GPG key for your software, one question at a time (test keys on test cards only)",
	argsUsage: "[--place cards]",
	flags: func() []ucli.Flag {
		return []ucli.Flag{&ucli.StringFlag{Name: flagPlace, Usage: "where the main key lives: cards, cloud or file; asked when left out; only `PLACE` cards is built"}}
	},
	run:     runMakeSoftware,
	secrets: opensSecrets,
}

var signIntermediateSpec = spec{
	name:    "intermediate",
	usage:   "let your certificate root sign the request of a service, one question at a time (test keys on test cards only)",
	run:     runSignIntermediate,
	secrets: opensSecrets,
}

var keysSignSpec = spec{
	name:    "sign",
	usage:   "sign with your keys",
	secrets: opensNothing,
	subs:    []spec{signIntermediateSpec},
	run: func(_ context.Context, c *Call) (*Result, error) {
		if err := noArguments("keys sign", c.Args); err != nil {
			return nil, err
		}
		return nil, UsageError{Msg: "keys sign needs a second word"}
	},
}

func runSignIntermediate(ctx context.Context, c *Call) (*Result, error) {
	return runMake(ctx, c, "keys sign intermediate", goalterm.SignIntermediate)
}

var makeSpec = spec{
	name:    "make",
	usage:   "make new keys",
	secrets: opensNothing,
	subs:    []spec{makeGPGSpec, makeRootSpec, makeSoftwareSpec},
	run: func(_ context.Context, c *Call) (*Result, error) {
		if err := noArguments("keys make", c.Args); err != nil {
			return nil, err
		}
		return nil, UsageError{Msg: "keys make needs a second word"}
	},
}

func runMakeGPG(ctx context.Context, c *Call) (*Result, error) {
	return runMake(ctx, c, "keys make gpg", goalterm.MakeGPG)
}

func runMakeRoot(ctx context.Context, c *Call) (*Result, error) {
	return runMake(ctx, c, "keys make root", goalterm.MakeRoot)
}

func runMakeSoftware(ctx context.Context, c *Call) (*Result, error) {
	return runMake(ctx, c, "keys make software", goalterm.MakeSoftware)
}

// runMake is a goal command. It is for a person at a terminal: it has no --confirm and no JSON (record 0022, rule 10).
// Only the commands that make keys have the flag --place.
func runMake(ctx context.Context, c *Call, name string, lead func(context.Context, goalterm.Setup) (goalterm.Done, error)) (*Result, error) {
	if len(c.Args) > 0 {
		return nil, UsageError{Msg: name + " takes no argument"}
	}
	// protected first: what follows may be refused, and none of it may be said by a process that cannot open a key
	ctx, err := c.protect(ctx)
	if err != nil {
		return nil, err
	}
	placed := slices.Contains(c.flags, flagPlace)
	switch {
	case placed && c.FlagCount(flagPlace) > 1:
		return nil, UsageError{Msg: "--" + flagPlace + " is given once"}
	case c.Global.Output == OutputJSON:
		return nil, UsageError{Msg: name + " is for a person and has no JSON output: a script uses apply"}
	case c.Global.Dir != "":
		return nil, UsageError{Msg: name + " takes no --dir: it keeps your keys in the folder that your list of owners names"}
	}
	var place guide.Place
	if placed {
		place = guide.Place(c.FlagString(flagPlace))
		if c.FlagSet(flagPlace) && !slices.Contains([]guide.Place{guide.PlaceCards, guide.PlaceCloud, guide.PlaceFile}, place) {
			return nil, UsageError{Msg: "--place is cards, cloud or file"}
		}
	}
	if c.Env.Goals == nil {
		return nil, errors.New("this program cannot reach the cards and folders of the computer")
	}
	terminal := terminalOf(c)
	if !terminal.IsTerminal() || !c.Env.StdinIsTerminal {
		return nil, UsageError{Msg: name + " asks you one thing at a time, and standard input is not a terminal: a script uses apply"}
	}
	done, err := lead(ctx, goalterm.Setup{
		Computer: c.Env.Goals, Home: c.Env.Home, Settings: c.Env.ConfigDir, Now: c.Env.Now, Env: ceremony.Env{Now: c.Env.Now, Self: c.Env.Self}, Change: changeInputs(c),
		Terminal: terminal, In: c.Env.Stdin, Person: c.Env.Stderr, Out: c.Env.Stdout, Place: place, Cloud: goalCloud(c),
	})
	var notBuilt *goalterm.NotBuilt
	switch {
	case errors.As(err, &notBuilt):
		return nil, UsageError{Msg: notBuilt.Msg}
	case errors.Is(err, goalterm.ErrStopped), errors.Is(err, goalterm.ErrNoStart), errors.Is(err, goalterm.ErrNotSigned), errors.Is(err, goalterm.ErrEnded):
		return nil, goalStopped{err}
	case err != nil:
		return nil, err
	}
	var text strings.Builder
	text.WriteString("\nSame as:\n")
	for _, line := range done.Same {
		text.WriteString("  " + line + "\n")
	}
	for _, note := range done.Notes {
		text.WriteString(note + "\n")
	}
	return &Result{ExitCode: ExitOK, Text: text.String()}, nil
}

// goalStopped is a goal that the person did not confirm to the end: exit code 5, with what the person can do.
type goalStopped struct{ error }

// ExitCode returns ExitNotConfirmed.
func (goalStopped) ExitCode() ExitCode { return ExitNotConfirmed }

// Outcome returns OutcomeNotConfirmed.
func (goalStopped) Outcome() Outcome { return OutcomeNotConfirmed }

// ReasonCodes returns none.
func (goalStopped) ReasonCodes() []string { return nil }
