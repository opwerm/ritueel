// Package cli is the ritueel command line: the commands, the exit codes and the JSON output
// of docs/reference/cli.md. It writes only to the streams it is given and never exits.
//
// A command that refuses returns a Refusal or a BackendRefusal error. This is the way for a command whose
// refusal has no data members of its own (verify root-list, check history). Run writes "ritueel: " and the
// message of the error on standard error, after the warning lines, and the codes stand in when Msg is empty.
// A command that has one line for each finding writes those lines itself, to Env.Stderr, before it returns
// the Refusal; Run adds only the last line.
//
// A command whose refusal also carries data members (the checks of check request, the findings of status)
// returns a Result with the exit code 3 or 4, its Reasons and its data members. Run writes the Message of
// that Result in the same form, after the warning lines, in both output modes; with an empty Message it
// writes "refused: " and the codes, as a Refusal does.
package cli

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// ExitCode is the number the program returns to its caller.
type ExitCode int

// The exit codes of the table "Exit codes" in docs/reference/cli.md.
const (
	// ExitOK is success; for status, nothing due.
	ExitOK ExitCode = 0
	// ExitFailure is a failure.
	ExitFailure ExitCode = 1
	// ExitUsage is a usage error.
	ExitUsage ExitCode = 2
	// ExitRefused is a refusal by a check or by the policy.
	ExitRefused ExitCode = 3
	// ExitBackend is a refusal by the card, its PIN state or the key store backend.
	ExitBackend ExitCode = 4
	// ExitNotConfirmed is a ceremony that the person did not confirm.
	ExitNotConfirmed ExitCode = 5
	// ExitNotice is status only: the highest finding is a notice.
	ExitNotice ExitCode = 10
	// ExitAlert is status only: the highest finding is an alert.
	ExitAlert ExitCode = 11
	// ExitCritical is status only: the highest finding is critical.
	ExitCritical ExitCode = 12
	// ExitSwapLoss is a run that stopped because swap appeared: the code with which atoom.id/common/harden ends the
	// process.
	ExitSwapLoss ExitCode = 70
)

// Outcome is the word of the "outcome" member of the JSON output.
type Outcome string

// The outcomes of the JSON output. Each matches an exit code; outcomeOf is the table.
const (
	// OutcomeDone matches the exit code 0.
	OutcomeDone Outcome = "done"
	// OutcomeRefused matches the exit codes 3 and 4.
	OutcomeRefused Outcome = "refused"
	// OutcomeNotConfirmed matches the exit code 5.
	OutcomeNotConfirmed Outcome = "not-confirmed"
	// OutcomeUsage matches the exit code 2.
	OutcomeUsage Outcome = "usage"
	// OutcomeFailed matches the exit code 1.
	OutcomeFailed Outcome = "failed"
	// OutcomeNotice, OutcomeAlert and OutcomeCritical match the exit codes 10, 11 and 12 of status: the levels of its findings,
	// the highest of which is the code.
	OutcomeNotice   Outcome = "notice"
	OutcomeAlert    Outcome = "alert"
	OutcomeCritical Outcome = "critical"
)

// outcomeOf is the one table that ties an exit code to its outcome, the "matching the exit code"
// of the member "outcome" in docs/reference/cli.md: 0 success (done), 1 failure (failed), 2 usage error
// (usage), 3 refused by a check or the policy and 4 refused by the card or the backend (refused), 5 not
// confirmed (not-confirmed), and for status 10, 11 and 12 the level of the highest finding (notice, alert,
// critical). A code that is not in the table is a mistake of the programmer, and outcomeOf panics with a
// text that says which.
func outcomeOf(code ExitCode) Outcome {
	switch code {
	case ExitOK:
		return OutcomeDone
	case ExitFailure, ExitSwapLoss:
		return OutcomeFailed
	case ExitUsage:
		return OutcomeUsage
	case ExitRefused, ExitBackend:
		return OutcomeRefused
	case ExitNotConfirmed:
		return OutcomeNotConfirmed
	case ExitNotice:
		return OutcomeNotice
	case ExitAlert:
		return OutcomeAlert
	case ExitCritical:
		return OutcomeCritical
	default:
		panic(fmt.Sprintf("cli: the exit code %d is not in the table of docs/reference/cli.md", int(code)))
	}
}

// agreed returns the outcome of an exit code and makes it impossible for the two to disagree:
// the outcome is derived from the code, here and nowhere else. A given outcome that is not the
// one of the code, or a code that outcomeOf refuses, is a mistake of the programmer, and agreed
// panics with a text that says which; a run turns it into exit code 1. An empty given outcome
// means "the one of the code".
func agreed(code ExitCode, given Outcome) Outcome {
	want := outcomeOf(code)
	if given != "" && given != want {
		panic(fmt.Sprintf("cli: the exit code %d goes with the outcome %q, and the command gave %q", int(code), string(want), string(given)))
	}
	return want
}

// Coded is an error that carries its exit code. A command returns one to end with that code;
// any other error ends with ExitFailure.
type Coded interface {
	error
	// ExitCode is the code the program returns.
	ExitCode() ExitCode
	// Outcome is the word of the "outcome" member.
	Outcome() Outcome
	// ReasonCodes are the codes of the "reasons" member; empty unless refused.
	ReasonCodes() []string
}

// UsageError is a wrong command line: exit code 2.
type UsageError struct{ Msg string }

// Error returns the message.
func (e UsageError) Error() string { return e.Msg }

// ExitCode returns ExitUsage.
func (UsageError) ExitCode() ExitCode { return ExitUsage }

// Outcome returns OutcomeUsage.
func (UsageError) Outcome() Outcome { return OutcomeUsage }

// ReasonCodes returns none.
func (UsageError) ReasonCodes() []string { return nil }

// Refusal is a refusal by a check or by the policy: exit code 3.
type Refusal struct {
	// Reasons are the codes of the refusal: at least one, or Run panics.
	Reasons []string
	// Msg is the message for a person; when empty the codes stand in.
	Msg string
}

// Error returns the message, or the reasons when there is none.
func (e Refusal) Error() string { return refusalText("refused", e.Msg, e.Reasons) }

// ExitCode returns ExitRefused.
func (Refusal) ExitCode() ExitCode { return ExitRefused }

// Outcome returns OutcomeRefused.
func (Refusal) Outcome() Outcome { return OutcomeRefused }

// ReasonCodes returns the reasons.
func (e Refusal) ReasonCodes() []string { return e.Reasons }

// BackendRefusal is a refusal by the card, its PIN state or the key store backend: exit code 4.
type BackendRefusal struct {
	// Reasons are the codes of the refusal: at least one, or Run panics.
	Reasons []string
	// Msg is the message for a person; when empty the codes stand in.
	Msg string
}

// Error returns the message, or the reasons when there is none.
func (e BackendRefusal) Error() string {
	return refusalText("refused by the card or the backend", e.Msg, e.Reasons)
}

// ExitCode returns ExitBackend.
func (BackendRefusal) ExitCode() ExitCode { return ExitBackend }

// Outcome returns OutcomeRefused.
func (BackendRefusal) Outcome() Outcome { return OutcomeRefused }

// ReasonCodes returns the reasons.
func (e BackendRefusal) ReasonCodes() []string { return e.Reasons }

// NotConfirmed is a ceremony that the person did not confirm: exit code 5.
type NotConfirmed struct{}

// Error says that nothing was confirmed.
func (NotConfirmed) Error() string { return "not confirmed" }

// ExitCode returns ExitNotConfirmed.
func (NotConfirmed) ExitCode() ExitCode { return ExitNotConfirmed }

// Outcome returns OutcomeNotConfirmed.
func (NotConfirmed) Outcome() Outcome { return OutcomeNotConfirmed }

// ReasonCodes returns none.
func (NotConfirmed) ReasonCodes() []string { return nil }

// ExitFor maps the error a command returned to its exit code and outcome. It takes the first error
// of the tree that carries a code; Run refuses a tree that holds more than one (checkOneCode), so
// no command sees that choice made. An error that carries
// the exit code 0 reports success and is a mistake of the programmer: ExitFor panics. No error is
// ExitOK and OutcomeDone; an error that carries a code (Coded) gives that code and the outcome
// of that code (it panics when the error's own outcome disagrees, see agreed); any other error is
// ExitFailure and OutcomeFailed.
func ExitFor(err error) (ExitCode, Outcome) {
	if err == nil {
		return ExitOK, OutcomeDone
	}
	var c Coded
	if errors.As(err, &c) {
		if c.ExitCode() == ExitOK {
			panic(fmt.Sprintf("cli: the error %T carries the exit code 0, which reports success; an error ends a command with a code of 1 or more", c))
		}
		return c.ExitCode(), agreed(c.ExitCode(), c.Outcome())
	}
	return ExitFailure, OutcomeFailed
}

// reasonsOf returns the reason codes of the error, if it carries any.
func reasonsOf(err error) []string {
	var c Coded
	if errors.As(err, &c) {
		return c.ReasonCodes()
	}
	return nil
}

// warnedError is an error together with the warnings that its caller added to it. It holds only
// its own warnings; those of the errors inside it are found by warningsOf.
type warnedError struct {
	err      error
	warnings []string
}

// Error returns the text of the error it wraps, unchanged.
func (e *warnedError) Error() string { return e.err.Error() }

// Unwrap returns the error it wraps, so ExitFor, errors.Is and errors.As see through it.
func (e *warnedError) Unwrap() error { return e.err }

// WithWarnings returns err with warnings attached, for a command that raised warnings and then
// ended with an error: a refusal, a failure or a usage error. The exit code, the outcome, the
// reasons and the text of the result are those of err; the warnings are the member "warnings" of
// the JSON object and a line each on standard error, as the warnings of a Result are.
//
// The warnings of an error are all that its tree holds: the tree is walked as errors.Is walks it
// (an error with Unwrap() error, and one with Unwrap() []error such as the result of errors.Join or
// of fmt.Errorf with two %w), depth first and left to right, and what an error inside carries comes
// before what a wrapper around it adds. So wrapping twice gives the inner warnings first, and two
// joined errors that both carry warnings give those of the left one, then those of the right one.
// Nothing is removed: an error value that the caller put into the tree twice gives its warnings
// twice, as a warning given twice is shown twice. With no warnings WithWarnings returns err itself.
// A nil err is a mistake of the programmer (nil means success, and then the warnings go in
// Result.Warnings), and WithWarnings panics.
func WithWarnings(err error, warnings ...string) error {
	if err == nil {
		panic("cli: WithWarnings was given no error; a command that ended well gives its warnings in Result.Warnings")
	}
	if len(warnings) == 0 {
		return err
	}
	return &warnedError{err: err, warnings: slices.Clone(warnings)}
}

// warningsOf returns the warnings that the tree of err carries (see WithWarnings), in the order
// of the walk described there; nil when there is none.
func warningsOf(err error) []string {
	var out []string
	collectWarnings(err, &out)
	return out
}

// walkTree calls visit on every error of the tree of err, an error inside before the error that
// wraps it, depth first and left to right: it follows Unwrap() error and Unwrap() []error as
// errors.Is does, and visits each node itself, not what errors.As would find. An error value that is
// in the tree twice is visited twice.
func walkTree(err error, visit func(error)) {
	if err == nil {
		return
	}
	switch u := err.(type) { //nolint:errorlint // the walk visits each node itself, as errors.Is does
	case interface{ Unwrap() error }:
		walkTree(u.Unwrap(), visit)
	case interface{ Unwrap() []error }:
		for _, inner := range u.Unwrap() {
			walkTree(inner, visit)
		}
	}
	visit(err)
}

// collectWarnings appends the warnings of err to out: first those of the errors inside it, in the
// order the walk gives them, then its own.
func collectWarnings(err error, out *[]string) {
	walkTree(err, func(e error) {
		if w, ok := e.(*warnedError); ok { //nolint:errorlint // this node, not one inside it
			*out = append(*out, w.warnings...)
		}
	})
}

// codedIn returns the errors of the tree of err that carry an exit code (implement Coded), in the
// order of the walk. An error that wraps a Coded error without being one itself (fmt.Errorf with
// %w, WithWarnings) is not counted, and the same value in the tree twice is counted twice.
func codedIn(err error) []Coded {
	var out []Coded
	walkTree(err, func(e error) {
		if c, ok := e.(Coded); ok { //nolint:errorlint // this node, not one inside it
			out = append(out, c)
		}
	})
	return out
}

// checkOneCode makes the exit code and the reasons of a returned error come from one error. What the
// code and the reasons of two refusals should be (the first, the highest, the union) is decided by
// no page, so a tree of err with more than one coded error is a mistake of the programmer, and
// checkOneCode panics with a text that says what to do; it runs inside the run that turns a panic
// into exit code 1. A type of this package that implements Coded and unwraps to another Coded error
// would count as two; none does.
func checkOneCode(word string, err error) {
	coded := codedIn(err)
	if len(coded) < 2 {
		return
	}
	types := make([]string, len(coded))
	for i, c := range coded {
		types[i] = fmt.Sprintf("%T", c)
	}
	panic(fmt.Sprintf("cli: the command %q returned an error that holds %d errors with an exit code (%s), and no page says which code and which reasons win; a command that refuses for several reasons returns one Refusal that lists all the reason codes, and joins no other error that has an exit code", word, len(coded), strings.Join(types, ", ")))
}

func refusalText(prefix, msg string, reasons []string) string {
	if msg != "" {
		return msg
	}
	if len(reasons) == 0 {
		return prefix
	}
	return prefix + ": " + strings.Join(reasons, ", ")
}
