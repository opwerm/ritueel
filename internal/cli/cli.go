package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync/atomic"

	ucli "github.com/urfave/cli/v3"

	"ritueel.id/ritueel/internal/jsonset"
)

const programName = "ritueel"

// Global holds the flags every command accepts, before or after the command word.
type Global struct {
	// Dir is the bundle folder; empty when --dir was not given.
	Dir string
	// Output is the output mode, OutputText or OutputJSON.
	Output OutputMode
}

// Call is what a command gets.
type Call struct {
	Env    Env
	Global Global
	// Args are the arguments after the command word (after the second word, for a word with
	// second words) that are not flags.
	Args []string

	cmd   *ucli.Command // the library's command of the word that runs, for the flag accessors
	word  string        // the words that ran, for the text of a programmer error
	flags []string      // the flag names the word may read: its own, those of the words above it, and the global ones

	inv *invocation // the run, which a loss of swap ends
}

// The accessors below are for the flags that the word that runs declares, those of the words
// above it, and the two global flags (dir and output). A name that none of them declares, and a
// Call that holds no command (one that was not made by Run), are a mistake of the programmer, so
// they panic with a text that says which; Run then ends with the exit code 1 and the text. A
// silent "" or false for a misspelt name would read as "no pin" or "not given".

// FlagString returns the value of the string flag name of the word that runs, or of a global
// flag. It is "" when the flag was not given and has no default.
func (c *Call) FlagString(name string) string { return c.declared(name).String(name) }

// FlagStrings returns the values of the repeatable string flag name in the order they were
// given on the command line; a comma is part of a value, not a separator. It is empty when the
// flag was not given.
func (c *Call) FlagStrings(name string) []string { return c.declared(name).StringSlice(name) }

// FlagBool returns the value of the boolean flag name; false when it was not given.
func (c *Call) FlagBool(name string) bool { return c.declared(name).Bool(name) }

// FlagSet reports whether the flag name was given on the command line.
func (c *Call) FlagSet(name string) bool { return c.declared(name).IsSet(name) }

// FlagCount returns how many times the flag name was given on the command line: 0 when it was not given.
func (c *Call) FlagCount(name string) int { return c.declared(name).Count(name) }

// declared returns the library's command for the accessors, after it has checked the name.
func (c *Call) declared(name string) *ucli.Command {
	if c.cmd == nil {
		panic(fmt.Sprintf("cli: the flag %q was asked of a Call that holds no command; only the Call that Run gives to a command has flags", name))
	}
	if !slices.Contains(c.flags, name) {
		panic(fmt.Sprintf("cli: the word %q has no flag %q; the flags that can be asked are %q", c.word, name, c.flags))
	}
	return c.cmd
}

// commandFunc is the body of one command. It returns the Result of a command that ended as
// it should, or an error; ExitFor maps the error to an exit code. It never returns both nil: a
// command that has nothing to say still returns a Result (help is shown by the library, before the
// command runs). It writes nothing to
// standard output itself in JSON mode: the object is written once, by Run. A command that raised
// warnings gives them in Result.Warnings when it returns a Result, and with WithWarnings when it
// returns an error; it never prints one itself.
type commandFunc func(ctx context.Context, c *Call) (*Result, error)

// spec is one command word.
type spec struct {
	name      string
	usage     string
	argsUsage string // the usage line after the word, for help
	// flags makes the flags of this word only. It is a function because a flag of the library
	// keeps what it was given ("was set", its count) in the flag value itself, so every run
	// needs flag values of its own, not the ones a run before it has used.
	flags func() []ucli.Flag
	subs  []spec      // second words ("verify root-list")
	run   commandFunc // a word without subs has one, and a word with subs may have one for itself alone ("keys")
	// secrets says whether a run of the word opens a key or reads a PIN or a passphrase; a word with a run has it.
	secrets secretUse
}

// specs are the command words that exist. Usage lists only these.
var specs = []spec{
	{name: "version", usage: "print the version and the commit", run: runVersion, secrets: opensNothing},
	verifySpec,
	checkSpec,
	statusSpec,
	closeSpec,
	newSpec,
	applySpec,
	keysSpec,
	cardsSpec,
	filesSpec,
	signSpec,
	appSpec,
}

// invocation is the state of one run, so that two runs share nothing.
type invocation struct {
	env     Env
	args    []string // the arguments as they were given, without the program name
	dir     string
	output  string // the raw value of --output
	command string // the first word of the command being run, "" when none was named
	result  *Result

	phase atomic.Int32  // phaseOn, then phaseLost or phaseEnding
	said  chan struct{} // closed when the hook has written the line of a loss of swap
	ended chan struct{} // closed when Run has written the end of the run
}

// Run runs ritueel with the arguments that follow the program name and returns the exit
// code. It writes only to env's streams and never exits. With --output json it writes
// exactly one JSON object to env.Stdout when the command ends; text for people goes to
// env.Stderr. There are three exceptions, and no object is written in any. One is arguments
// so broken that the output mode is not known. One is a fault in the table of words (a flag
// name that clashes with a global flag or is declared twice): it panics when the command line
// is built, before the flags are read, so even with --output json the run writes the line on
// standard error and ends with exit code 1. It is a mistake of the programmer, and it shows in
// every run, the tests included. The last is a run that does not end within 5 seconds after swap
// appeared: the protection ends the process (see [Call.protect]).
//
// What a command may rely on. Every error text that reaches a person or a script goes through
// jsonset.Escape in finish, the one place where it is written: the line on standard error and the
// "error" member of the JSON object hold printable ASCII only, a character outside it shown as
// \uXXXX. So a command may put a file name, a member name or a piece of a document into an error
// or a panic without escaping it, and may not rely on a line break inside the message (it is
// shown as \u000a); the newline that finish writes after the message stays. What a command puts
// in Result.Text is written as it is on standard output, and is the command's own to escape when
// it holds text from a document.
//
// Warnings. The object always has the member "warnings", [] when there is none. A command gives
// warnings in Result.Warnings when it returns a Result, and with WithWarnings(err, ...) when it
// returns an error of any kind; each is written once on standard error, as "ritueel: warning:
// TEXT", before the line of the error, in the order given and through the same escape, in both
// output modes, and the exit code is not changed by them. The object holds the member "error" only
// for a failed or a misused command (the outcomes failed and usage); a refusal has "reasons" and
// no "error", and its message goes to standard error. The member "reasons" is there exactly when the
// command refused: a refusal with no reason code, and reason codes with any other outcome, are
// mistakes of the programmer and end the run with a panic.
func Run(ctx context.Context, args []string, env Env) ExitCode {
	inv := &invocation{env: env.withDefaults(), args: args, said: make(chan struct{}), ended: make(chan struct{})}
	defer close(inv.ended)
	return inv.finish(inv.afterSwapLoss(inv.execute(ctx, args)))
}

// execute runs the command line library. A panic in a command or in the library ends the run
// like any other failure: it comes back as an error, so finish writes it through the same
// path and the exit code is ExitFailure, not the code of a usage error. The stack trace is
// not printed.
func (inv *invocation) execute(ctx context.Context, args []string) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("internal error: %v", r)
		}
	}()
	return inv.newRoot().Run(ctx, append([]string{programName}, args...))
}

func (inv *invocation) newRoot() *ucli.Command {
	words := goalWords(inv.env, append(slices.Clone(specs), revokeSpec))
	cmds := make([]*ucli.Command, 0, len(words))
	for _, s := range words {
		cmds = append(cmds, inv.newCommand(s, nil, nil))
	}
	return &ucli.Command{
		Name:            programName,
		Usage:           "make, check and use the roots of trust of a bundle",
		UsageText:       programName + " [--dir DIR] [--output text|json] [COMMAND [ARGUMENTS]]\n\nWithout a command it shows what is left to do.",
		Reader:          inv.env.Stdin,
		Writer:          inv.env.Stdout,
		ErrWriter:       inv.env.Stderr,
		HideHelpCommand: true, // --help is a flag; "help" is not a command word
		Flags:           inv.globalFlags(),
		Commands:        cmds,
		// The library must never exit by itself: Run maps the error to the code.
		ExitErrHandler: func(context.Context, *ucli.Command, error) {},
		OnUsageError:   inv.onUsageError,
		// The root's own action runs when no command word matched.
		Action: func(ctx context.Context, cmd *ucli.Command) error {
			if cmd.NArg() == 0 {
				return inv.runWord(ctx, cmd, overviewSpec, programName, nil)
			}
			if err := notBuiltGoal(cmd.Args().Slice()); err != nil {
				return err
			}
			return UsageError{Msg: fmt.Sprintf("unknown command %+q", cmd.Args().First())}
		},
	}
}

// reservedFlags are the flag names that no word may declare: the two global flags, which a word
// would shadow (Call.Global would then stay empty and --output json would be ignored), and the
// help flags of the library.
var reservedFlags = []string{"dir", "output", "help", "h"}

// newCommand builds the library's command for one word and, recursively, for its second
// words. parents are the words above it; the first of them, or its own name, is the word that
// the JSON object calls "command" (a second word does not change it). inherited are the flag
// names of the words above it. A flag name that is reserved, or that the word or a word above it
// declares already, is a mistake in the table of words, and newCommand panics with a text that
// says which; the first run of the program shows it, and a test that builds the table finds it.
func (inv *invocation) newCommand(s spec, parents, inherited []string) *ucli.Command {
	first := s.name
	if len(parents) > 0 {
		first = parents[0]
	}
	path := append(slices.Clone(parents), s.name)
	cmd := &ucli.Command{
		Name:      s.name,
		Usage:     s.usage,
		ArgsUsage: s.argsUsage,
		// A repeated flag is one value for each use; a comma is part of a value.
		DisableSliceFlagSeparator: true,
		HideHelpCommand:           true, // --help is a flag; "help" is not a command word
		OnUsageError: func(_ context.Context, _ *ucli.Command, err error, _ bool) error {
			inv.command = first
			return inv.usageError(err)
		},
	}
	askable := slices.Clone(inherited)
	if s.flags != nil {
		cmd.Flags = s.flags()
		for _, f := range cmd.Flags {
			for _, name := range f.Names() {
				switch {
				case slices.Contains(reservedFlags, name):
					panic(fmt.Sprintf("cli: the word %q declares the flag %q, which is reserved for the program (dir, output) and for help (help, h); choose another name", strings.Join(path, " "), name))
				case slices.Contains(askable, name):
					panic(fmt.Sprintf("cli: the word %q declares the flag %q twice, or a word above it declares it already; choose another name", strings.Join(path, " "), name))
				}
				askable = append(askable, name)
			}
		}
	}
	if len(s.subs) > 0 {
		for _, sub := range s.subs {
			cmd.Commands = append(cmd.Commands, inv.newCommand(sub, path, askable))
		}
		if s.run == nil {
			cmd.Action = func(_ context.Context, c *ucli.Command) error {
				inv.command = first
				if c.NArg() == 0 {
					return UsageError{Msg: fmt.Sprintf("%s needs a second word", strings.Join(path, " "))}
				}
				return UsageError{Msg: fmt.Sprintf("%s: unknown command %+q", strings.Join(path, " "), c.Args().First())}
			}
			return cmd
		}
	}
	cmd.Action = func(ctx context.Context, c *ucli.Command) error {
		inv.command = first
		return inv.runWord(ctx, c, s, strings.Join(path, " "), askable)
	}
	return cmd
}

// runWord runs the body of a word and keeps its result. word is the words that ran, and askable are the names of their flags.
func (inv *invocation) runWord(ctx context.Context, c *ucli.Command, s spec, word string, askable []string) error {
	res, err := s.run(ctx, &Call{
		Env:    inv.env,
		Global: Global{Dir: inv.dir, Output: OutputMode(inv.output)},
		Args:   c.Args().Slice(),
		cmd:    c,
		word:   word,
		flags:  append(slices.Clone(askable), "dir", "output"),
		inv:    inv,
	})
	if err != nil {
		// The panic of a code and an outcome that disagree must happen here, inside the run
		// that turns a panic into exit code 1, and not in finish.
		checkOneCode(word, err)
		code, outcome := ExitFor(err)
		checkReasons(word, code, outcome, reasonsOf(err))
		return err
	}
	if res == nil {
		// Help is shown by the library before the action runs, so no command returns nothing
		// on purpose; a command that does has forgotten its result.
		panic(fmt.Sprintf("cli: the command %q returned neither a result nor an error", word))
	}
	if res.Error != "" {
		// Only a failed or a misused command has an "error" member, and Run writes it from the
		// error the command returns.
		panic(fmt.Sprintf("cli: the command %q put a text in Result.Error; a command that failed returns an error, and the text of a refusal is the Msg of its error", word))
	}
	res.Outcome = agreed(res.ExitCode, res.Outcome)
	checkReasons(word, res.ExitCode, res.Outcome, res.Reasons)
	inv.result = res
	return nil
}

// checkReasons makes the member "reasons" what the page says: "When refused: the codes". A
// refused command (the outcome refused, the exit codes 3 and 4) names at least one reason code,
// and a command with any other outcome names none. Either way it is a mistake of the programmer,
// and checkReasons panics with a text that says what to do; it runs inside the run that turns a
// panic into exit code 1. The check is on the number of codes: what a code looks like is not
// decided (see escaped).
func checkReasons(word string, code ExitCode, outcome Outcome, reasons []string) {
	switch {
	case outcome == OutcomeRefused && len(reasons) == 0:
		panic(fmt.Sprintf("cli: the command %q refused (exit code %d) and gave no reason code; a refusal names at least one code, in the Reasons of its Refusal or BackendRefusal or of its Result", word, int(code)))
	case outcome != OutcomeRefused && len(reasons) > 0:
		panic(fmt.Sprintf("cli: the command %q gave reason codes with the outcome %q (exit code %d); only a refusal (exit code 3 or 4) has reasons, so a command that did not refuse leaves Reasons empty", word, string(outcome), int(code)))
	}
}

// onUsageError turns a bad flag, a flag without its value or a bad flag value of the root into
// a usage error. The library prints nothing for it; finish does. The commands have their own,
// which also names the command.
func (inv *invocation) onUsageError(_ context.Context, _ *ucli.Command, err error, _ bool) error {
	return inv.usageError(err)
}

// usageError is the error of flags that could not be read. A goal that is not built is typed with the flags that it will
// have, which no word declares yet, and the answer is that it is not built (record 0022, rule 13).
func (inv *invocation) usageError(err error) error {
	words := typedWords(inv.args)
	if notBuilt := notBuiltGoal(words); notBuilt != nil && !builtHere(inv.env, words) {
		return notBuilt
	}
	return UsageError{Msg: err.Error()}
}

// typedWords are the words of the arguments up to the first flag that is not a global one.
func typedWords(args []string) []string {
	var words []string
	for i := 0; i < len(args); i++ {
		name, _, inline := strings.Cut(args[i], "=")
		switch {
		case name == "--dir" || name == "--output":
			if !inline {
				i++ // its value
			}
		case strings.HasPrefix(args[i], "-"):
			return words
		default:
			words = append(words, args[i])
		}
	}
	return words
}

// escaped returns the reason or warning codes with every character outside printable ASCII
// written as \uXXXX, so that the "reasons" and "warnings" members, and the lines of standard error
// that repeat them, hold nothing that could reach a terminal raw. A reason or a warning is a code
// that the program chooses, not free text, and every code of docs/reference/cli.md and of the pages
// it points to is lower-case words joined with hyphens; but no page states that shape as a rule, so
// one that does not fit it is escaped, not refused, until a page decides. The result is a new list;
// the list of the command is not changed.
func escaped(codes []string) []string {
	if codes == nil {
		return nil
	}
	out := make([]string, len(codes))
	for i, c := range codes {
		out[i] = jsonset.Escape(c)
	}
	return out
}

// escapedWarnings is escaped for the "warnings" member, which is never absent: a list with no
// warning is [], not nothing.
func escapedWarnings(warnings []string) []string {
	if out := escaped(warnings); out != nil {
		return out
	}
	return []string{}
}

// writeWarnings writes each warning on a line of standard error, in both output modes: what a
// person reads goes to standard error (docs/reference/cli.md, "Machine-readable output"). The
// warnings are already escaped, and are written in the order given.
func (inv *invocation) writeWarnings(warnings []string) {
	for _, w := range warnings {
		_, _ = fmt.Fprintf(inv.env.Stderr, "%s: warning: %s\n", programName, w)
	}
}

// writeRefusal writes the line of a refused Result on standard error, in both output modes: its Message,
// or "refused: " and the codes when there is none (the codes of the card or the backend after the
// words "refused by the card or the backend"), as the text of a Refusal or a BackendRefusal reads. The
// reasons are already escaped; the message goes through the same escape as the text of an error.
func (inv *invocation) writeRefusal(res *Result) {
	prefix := "refused"
	if res.ExitCode == ExitBackend {
		prefix = "refused by the card or the backend"
	}
	msg := refusalText(prefix, "", res.Reasons)
	if res.Message != "" {
		msg = jsonset.Escape(res.Message)
	}
	_, _ = fmt.Fprintf(inv.env.Stderr, "%s: %s\n", programName, msg)
}

// finish writes what the end of the run needs and returns the exit code.
func (inv *invocation) finish(err error) ExitCode {
	mode, known := outputMode(inv.output)

	if err == nil {
		if inv.result == nil {
			return ExitOK // help was shown; it is not a command
		}
		res := inv.result
		res.Reasons = escaped(res.Reasons)
		res.Warnings = escapedWarnings(res.Warnings)
		inv.writeWarnings(res.Warnings)
		if res.Outcome == OutcomeRefused {
			inv.writeRefusal(res)
		}
		res.Output = FormatVersion
		res.Command = inv.command
		var werr error
		if mode == OutputJSON {
			werr = writeJSON(inv.env.Stdout, res)
		} else if res.Text != "" {
			_, werr = io.WriteString(inv.env.Stdout, res.Text)
		}
		if werr != nil {
			// The result did not reach the caller, so the run did not succeed.
			_, _ = fmt.Fprintf(inv.env.Stderr, "%s: write the result: %s\n", programName, jsonset.Escape(werr.Error()))
			return ExitFailure
		}
		return res.ExitCode
	}

	code, outcome := ExitFor(err)
	// The one place where the text of an error is written: standard error and, for a failed or a
	// misused command, the "error" member. The warnings come first on standard error, as they
	// were raised before the error.
	warnings := escapedWarnings(warningsOf(err))
	inv.writeWarnings(warnings)
	msg := jsonset.Escape(err.Error())
	// The line of a loss of swap is on standard error already: the hook wrote it. Only the error of the run follows.
	var loss swapLossError
	switch {
	case !errors.As(err, &loss):
		_, _ = fmt.Fprintf(inv.env.Stderr, "%s: %s\n", programName, msg)
	case loss.err != nil:
		_, _ = fmt.Fprintf(inv.env.Stderr, "%s: %s\n", programName, jsonset.Escape(loss.err.Error()))
	}
	if outcome == OutcomeUsage {
		_, _ = fmt.Fprintf(inv.env.Stderr, "Run \"%s --help\" for the usage.\n", programName)
	}
	if known && mode == OutputJSON {
		res := &Result{
			Output:   FormatVersion,
			Command:  inv.command,
			ExitCode: code,
			Outcome:  outcome,
			Reasons:  escaped(reasonsOf(err)),
			Warnings: warnings,
		}
		// The page gives "error" to a failed or a misused command only; the text of a refusal or
		// of a command that was not confirmed is for standard error.
		if outcome == OutcomeFailed || outcome == OutcomeUsage {
			res.Error = msg
		}
		var nj *notJudged
		if errors.As(err, &nj) {
			res.Checks = nj.checks
		}
		var carrier interface{ carried() *Result }
		if errors.As(err, &carrier) {
			// a run that reached its verdict and then failed still says it
			v := carrier.carried()
			res.Steps, res.Verdict, res.Fingerprint, res.LastRecord = v.Steps, v.Verdict, v.Fingerprint, v.LastRecord
			res.Ceremony, res.Record, res.Closes = v.Ceremony, v.Record, v.Closes
			res.Servers, res.GitHub, res.FoundKeys = v.Servers, v.GitHub, v.FoundKeys
		}
		var advised interface{ AdviceText() string }
		if errors.As(err, &advised) {
			res.Advice = advised.AdviceText()
		}
		_ = writeJSON(inv.env.Stdout, res)
	} else if known && mode == OutputText {
		var nj *notJudged
		if errors.As(err, &nj) {
			_, _ = io.WriteString(inv.env.Stdout, nj.text)
		}
		var carrier interface{ carried() *Result }
		if errors.As(err, &carrier) {
			_, _ = io.WriteString(inv.env.Stdout, carrier.carried().Text)
		}
	}
	return code
}
