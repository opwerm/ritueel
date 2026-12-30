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

// The goal command `ritueel keys make gpg` (record 0022). The words are only there in a program that was given what a goal
// needs of the computer ([Env.Goals]). The other goals of `keys make` are not built, and say so.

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

var makeSpec = spec{
	name:    "make",
	usage:   "make new keys",
	secrets: opensNothing,
	subs:    []spec{makeGPGSpec},
	run: func(_ context.Context, c *Call) (*Result, error) {
		if err := noArguments("keys make", c.Args); err != nil {
			return nil, err
		}
		return nil, UsageError{Msg: "keys make needs a second word"}
	},
}

// goalWords are the words of the table with the goals that this program can lead.
func goalWords(env Env, words []spec) []spec {
	if env.Goals == nil {
		return words
	}
	out := slices.Clone(words)
	for i := range out {
		if out[i].name == keysSpec.name {
			out[i].subs = append(slices.Clone(out[i].subs), makeSpec)
		}
	}
	return out
}

// builtHere reports whether the typed words are those of a goal that this program can lead.
func builtHere(env Env, words []string) bool {
	return env.Goals != nil && strings.HasPrefix(strings.Join(words, " ")+" ", "keys make gpg ")
}

// runMakeGPG is `ritueel keys make gpg`. It is for a person at a terminal: it has no --confirm and no JSON (record 0022,
// rule 10).
func runMakeGPG(ctx context.Context, c *Call) (*Result, error) {
	switch {
	case len(c.Args) > 0:
		return nil, UsageError{Msg: "keys make gpg takes no argument"}
	case c.FlagCount(flagPlace) > 1:
		return nil, UsageError{Msg: "--" + flagPlace + " is given once"}
	case c.Global.Output == OutputJSON:
		return nil, UsageError{Msg: "keys make gpg is for a person and has no JSON output: a script uses apply"}
	case c.Global.Dir != "":
		return nil, UsageError{Msg: "keys make gpg takes no --dir: it keeps your keys in the folder that your list of owners names"}
	}
	place := guide.Place(c.FlagString(flagPlace))
	if c.FlagSet(flagPlace) && !slices.Contains([]guide.Place{guide.PlaceCards, guide.PlaceCloud, guide.PlaceFile}, place) {
		return nil, UsageError{Msg: "--place is cards, cloud or file"}
	}
	terminal := terminalOf(c)
	if !terminal.IsTerminal() || !c.Env.StdinIsTerminal {
		return nil, UsageError{Msg: "keys make gpg asks you one thing at a time, and standard input is not a terminal: a script uses apply"}
	}
	ctx, err := c.protect(ctx)
	if err != nil {
		return nil, err
	}
	done, err := goalterm.MakeGPG(ctx, goalterm.Setup{
		Computer: c.Env.Goals, Home: c.Env.Home, Now: c.Env.Now, Env: ceremony.Env{Now: c.Env.Now, Self: c.Env.Self}, Change: changeInputs(c),
		Terminal: terminal, In: c.Env.Stdin, Person: c.Env.Stderr, Out: c.Env.Stdout, Place: place,
	})
	var notBuilt *goalterm.NotBuilt
	switch {
	case errors.As(err, &notBuilt):
		return nil, UsageError{Msg: notBuilt.Msg}
	case errors.Is(err, goalterm.ErrStopped), errors.Is(err, goalterm.ErrNoStart):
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
