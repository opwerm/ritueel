package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"ritueel.id/ritueel/internal/folderoff"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/owners"
)

// This file is ritueel files forget: a folder of keys goes off the list of owners, after the person typed the name of the
// owner. No file is deleted. The words and the refusals are those of package folderoff, which the app uses too. There is
// no flag that says yes (record 0018, rule 7).

var filesForgetSpec = spec{
	name:      "forget",
	usage:     "take a folder of keys off your list, after you typed the owner's name; no file is deleted",
	argsUsage: "DIR",
	run:       runFilesForget,
	secrets:   opensNothing,
}

// maxTyped is the most bytes of the line with the name of an owner.
const maxTyped = 64*utf8.UTFMax + 2

// folderKept is a folder that stays on the list because a check refused: exit code 3.
type folderKept struct{ error }

// ExitCode returns ExitRefused.
func (folderKept) ExitCode() ExitCode { return ExitRefused }

// Outcome returns OutcomeRefused.
func (folderKept) Outcome() Outcome { return OutcomeRefused }

// ReasonCodes returns none.
func (folderKept) ReasonCodes() []string { return nil }

func runFilesForget(ctx context.Context, c *Call) (*Result, error) {
	switch {
	case len(c.Args) != 1:
		return nil, UsageError{Msg: "files forget needs one argument, a folder of your list; ritueel files shows them"}
	case c.Global.Output == OutputJSON:
		return nil, UsageError{Msg: "files forget is for a person and has no JSON output"}
	case c.Global.Dir != "":
		return nil, UsageError{Msg: "files forget takes the folder as its argument and no --dir"}
	case !terminalOf(c).IsTerminal() || !c.Env.StdinIsTerminal:
		return nil, UsageError{Msg: "files forget asks for your yes, and standard input is not a terminal: run it at a terminal"}
	case c.Env.Home == "":
		return nil, UsageError{Msg: "this program does not know your home folder, so it cannot find the list of your owners"}
	}
	store, err := owners.Open(c.Env.Home, c.Env.ConfigDir)
	if err != nil {
		return nil, err
	}
	practice, err := owners.OpenPractice(c.Env.Home, c.Env.ConfigDir)
	if err != nil {
		return nil, err
	}
	facts, err := folderoff.LookBoth(ctx, store, practice, c.Args[0])
	if err != nil {
		return nil, forgetError(err)
	}
	said := strings.Join(facts.Lines(jsonset.Escape), "\n") + "\n"
	if facts.Refused != "" {
		_, _ = io.WriteString(c.Env.Stderr, said)
		return nil, forgetError(facts.Refused)
	}
	ask := "Type the name of the owner, " + jsonset.Escape(facts.Owner) + ","
	if facts.Answer() != facts.Owner {
		ask = "Type " + facts.Answer()
	}
	_, _ = fmt.Fprintf(c.Env.Stderr, "%s\n%s to take the folder off the list: ", said, ask)
	line, err := bufio.NewReaderSize(io.LimitReader(c.Env.Stdin, maxTyped), maxTyped).ReadString('\n')
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, goalStopped{errors.New("no name was typed, and nothing was changed")}
	}
	if err := facts.Forget(ctx, strings.TrimSpace(line)); err != nil {
		return nil, forgetError(err)
	}
	return &Result{ExitCode: ExitOK, Text: strings.Join(facts.Done(jsonset.Escape), "\n") + "\n"}, nil
}

// forgetError gives an error of package folderoff its exit code.
func forgetError(err error) error {
	var refused folderoff.Refused
	switch {
	case errors.Is(err, folderoff.ErrName):
		return goalStopped{err}
	case errors.Is(err, folderoff.ErrNotListed), errors.Is(err, folderoff.ErrTwice):
		return UsageError{Msg: err.Error()}
	case errors.Is(err, folderoff.ErrChanged), errors.Is(err, owners.ErrBusy), errors.As(err, &refused):
		return folderKept{err}
	}
	return err
}
