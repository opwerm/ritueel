package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"syscall"

	ucli "github.com/urfave/cli/v3"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/drills"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/passfd"
	"ritueel.id/ritueel/internal/prompt"
)

// The flags of check restore. --key-dir and --passphrase-fd are the names that apply uses.
const (
	flagExpectLast   = "expect-last"
	flagAcceptNotRun = "accept-not-run"
)

// restoreSteps is how many steps the check has; --accept-not-run takes a number from 1 to it.
const restoreSteps = 7

// checkRestoreSpec is the second word restore of check: is this copy of the key directory the kept key of the personal bundle,
// whole and usable? It reads the bundle and the copy, writes nothing into the copy and signs nothing. A run that reaches a verdict
// about the copy writes one report into the bundle, drills/<time>-restore.json, and nothing else.
var checkRestoreSpec = spec{
	name:      "restore",
	usage:     "check that a copy of the key directory holds the adopted key of a personal bundle and its recorded revocations, write a report of the check into the bundle, and sign nothing",
	argsUsage: "--key-dir COPY [--passphrase-fd N] [--expect-last DIGEST] [--accept-not-run N]...",
	flags:     checkRestoreFlags,
	run:       runCheckRestore,
	secrets:   opensSecrets,
}

func checkRestoreFlags() []ucli.Flag {
	return []ucli.Flag{
		&ucli.StringFlag{Name: flagKeyDir, Usage: "the copy of the key directory `DIR` to check: it is read and never written, and may be on a medium that cannot be written; needed"},
		&ucli.StringFlag{Name: flagPassphraseFD, Usage: "the descriptor number `N` that gives the passphrase of the key files to a script: one line, read once; 0 is standard input; without it the passphrase is typed once at a terminal"},
		&ucli.StringFlag{Name: flagExpectLast, Usage: "the `DIGEST` of the newest ceremony record that you kept apart, 64 lower-case hexadecimal digits: step 2 holds the bundle to it"},
		&ucli.StringSliceFlag{Name: flagAcceptNotRun, Usage: "accept that the step `N` (1 to 7) did not run, so that it does not stop the copy from passing; it can be given more than once"},
	}
}

// runCheckRestore is check restore. The usage errors come first, in the order of the page, and before any file or the terminal is
// touched: a flag given twice, an argument, a missing --key-dir, a digest or a step number that is not in its form, and a
// passphrase that has no source (no --passphrase-fd, and standard input is not a terminal). The copy is opened for reading
// only, and the bundle is held for the one report; the passphrase is asked once.
func runCheckRestore(ctx context.Context, c *Call) (*Result, error) {
	for _, name := range []string{flagKeyDir, flagPassphraseFD, flagExpectLast} {
		if c.FlagCount(name) > 1 {
			return nil, UsageError{Msg: "--" + name + " is given once"}
		}
	}
	if len(c.Args) > 0 {
		return nil, UsageError{Msg: "check restore takes no argument; the copy is given with --key-dir and the bundle folder with --dir"}
	}
	if c.FlagString(flagKeyDir) == "" {
		return nil, UsageError{Msg: "check restore needs --key-dir DIR, the copy of the key directory to check"}
	}
	expect := c.FlagString(flagExpectLast)
	if c.FlagSet(flagExpectLast) && !isLowerHex64(expect) {
		return nil, UsageError{Msg: "--expect-last needs the whole digest, 64 lower-case hexadecimal digits"}
	}
	accept, err := acceptedSteps(c.FlagStrings(flagAcceptNotRun))
	if err != nil {
		return nil, err
	}
	// before the source of the passphrase of the key files
	ctx, err = c.protect(ctx)
	if err != nil {
		return nil, attempted(err)
	}
	source, clean, err := restoreSource(c)
	if err != nil {
		// a usage error stays one; a fault of the terminal is a run that was meant to check a copy and could not start
		return nil, attempted(err)
	}
	defer clean()
	dir, err := bundleDir(c)
	if err != nil {
		return nil, attempted(err)
	}
	// The report is written into the bundle at the end, so the bundle is held from here, before the passphrase is asked for.
	w, err := next.OpenToWrite(dir)
	if err != nil {
		return restoreFailure(err)
	}
	defer func() {
		// The report was flushed when it was written, so a failed close loses nothing.
		_ = w.Close()
	}()
	rep, err := ceremony.CheckRestore(ctx, ceremony.RestoreIn{
		FS: w.FS, KeyDir: c.FlagString(flagKeyDir), BundleDir: dir, Passphrases: source,
		Now: c.Env.Now(), Clock: c.Env.Now, ExpectLast: expect, Accept: accept,
	})
	if err != nil {
		return restoreFailure(err)
	}
	res := restoreResult(rep)
	path, err := writeReport(rep, w.FS, c.Env.Self)
	if err != nil {
		return nil, reportNotWritten(res, err)
	}
	res.Report = path
	res.Text += "\nReport written: " + path + "\n"
	return res, nil
}

// writeReport writes the report of a check that reached its verdict into the bundle folder, as drills/<time>-restore.json, and returns
// its path in the bundle, through the file system that the check read from.
func writeReport(rep *ceremony.RestoreReport, fsys fsx.FS, self func() (buildinfo.Program, error)) (string, error) {
	program, err := ceremony.DescribeProgram(self)
	if err != nil {
		return "", selfFault{err}
	}
	file, err := rep.File(program)
	if err != nil {
		return "", err
	}
	// The report goes through the file system that the check read the bundle from, and not through a second open of the path, so
	// that it is written into the folder that was judged. The caller releases the folder.
	return drills.WriteRestore(&fsx.Writer{FS: fsys}, file)
}

// selfFault is the failure to describe the running program, for the member ritueel of the report.
type selfFault struct{ err error }

func (e selfFault) Error() string { return e.err.Error() }
func (e selfFault) Unwrap() error { return e.err }

// reportFault is the error of a run that reached its verdict and could not write the report: exit code 1. It carries the result of
// the verdict, so that the lines and the object still say it, and the advice only when the copy did not pass.
type reportFault struct {
	msg string
	res *Result
}

func (e *reportFault) Error() string { return e.msg }

// AdviceText is the advice when the verdict was not passed, and nothing when the copy passed.
func (e *reportFault) AdviceText() string { return e.res.Advice }

// carried is the result of the verdict, for the lines and the members that the run still prints.
func (e *reportFault) carried() *Result { return e.res }

// reportNotWritten says in fixed words that no report was written and why, after the verdict of the copy.
func reportNotWritten(res *Result, err error) error {
	why := "the report could not be written"
	var self selfFault
	switch {
	case errors.As(err, &self):
		// the program could not be described: whatever the cause says (a permission, say), it is not a fault of the bundle folder
	case errors.Is(err, drills.ErrExists):
		why = "a report of that name exists already"
	case errors.Is(err, fs.ErrPermission), errors.Is(err, syscall.EROFS):
		why = "the bundle folder cannot be written to"
	}
	msg := "the copy passed the restore check, but no report was written: " + why
	if res.Verdict != verdictPassed {
		msg = "the copy did not pass the restore check, and no report was written: " + why
	}
	if res.Advice != "" {
		msg = withAdvice(msg)
	}
	return &reportFault{msg: msg, res: res}
}

// keepOriginal is said whenever the check was attempted and the copy did not pass, whatever the reason and whatever the exit code but
// a usage error (exit code 2): a person who sees only a failure must not take the original key out of their own OpenPGP program. It
// is in the text on standard error and in the object, as the member "advice".
const keepOriginal = ceremony.KeepOriginalAdvice

// withAdvice puts the advice after a message as its own sentence: the message may end with a full stop or not, and the result has one.
func withAdvice(msg string) string {
	return strings.TrimRight(msg, ". ") + ". " + keepOriginal
}

// adviceError is a fault of the check that carries the advice in its text, for the exit code 1 and the member "error".
type adviceError struct{ err error }

func (e adviceError) Error() string { return withAdvice(e.err.Error()) }
func (e adviceError) Unwrap() error { return e.err }

// AdviceText is the advice, for the member "advice" of the object of a failed run.
func (adviceError) AdviceText() string { return keepOriginal }

// attempted marks the fault of a run that was meant to check a copy and could not start (the bundle folder cannot be opened). A
// usage error stays as it is: nothing was attempted.
func attempted(err error) error {
	var usage UsageError
	if errors.As(err, &usage) {
		return err
	}
	return adviceError{err: err}
}

// restoreFailure maps the error of an attempted check. Every one is a run that ended other than passed, and carries the advice: a
// refusal (a bundle with nothing to check, exit code 3; the key store, exit code 4) is a Result with the member "advice", and any
// other fault (exit code 1) has the advice in its text and in the member "advice".
func restoreFailure(err error) (*Result, error) {
	var refused *ceremony.RefusedError
	if errors.As(err, &refused) {
		return &Result{ExitCode: ExitRefused, Reasons: refused.Reasons, Message: withAdvice(refused.Msg), Advice: keepOriginal}, nil
	}
	var backend *ceremony.BackendError
	if errors.As(err, &backend) {
		return &Result{ExitCode: ExitBackend, Reasons: backend.Reasons, Message: withAdvice(backend.Msg), Advice: keepOriginal}, nil
	}
	return nil, adviceError{err: err}
}

// restoreSource gives the source of the one passphrase: the descriptor of --passphrase-fd, or the terminal, which must be one.
// The clean function that it returns closes the descriptor and wipes the source; the caller calls it on every path out.
func restoreSource(c *Call) (software.PassphraseSource, func(), error) {
	if c.FlagSet(flagPassphraseFD) {
		input, err := ParsePassphraseFD(c.FlagCount(flagPassphraseFD), c.FlagString(flagPassphraseFD), c.Env)
		if err != nil {
			return nil, nil, err
		}
		src := passfd.ForOpening(input)
		return src, func() { _ = src.Close(); _ = input.Close() }, nil
	}
	terminal := c.Env.Terminal
	if terminal == nil {
		terminal = prompt.NewTerminal(c.Env.Stdin, c.Env.Stderr)
	}
	if !terminal.IsTerminal() {
		return nil, nil, UsageError{Msg: "check restore asks for the passphrase of the key files, and standard input is not a terminal: run it at a terminal, or give the passphrase with --passphrase-fd N"}
	}
	src, err := prompt.NewSource(terminal)
	if err != nil {
		return nil, nil, err
	}
	return src, func() {}, nil
}

// acceptedSteps reads the values of --accept-not-run: each is a decimal number from 1 to the number of steps.
func acceptedSteps(values []string) ([]int, error) {
	var out []int
	for _, v := range values {
		n, err := strconv.Atoi(v)
		if err != nil || v != strconv.Itoa(n) || n < 1 || n > restoreSteps {
			return nil, UsageError{Msg: fmt.Sprintf("--%s needs a step number from 1 to %d", flagAcceptNotRun, restoreSteps)}
		}
		out = append(out, n)
	}
	return out, nil
}

// isLowerHex64 reports whether s is 64 lower-case hexadecimal digits.
func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// StepState is one entry of Result.Steps (the member "steps" of check restore): the number and the name of a step, its result
// ("passed", "failed" or "not-run") and, for a step that did not pass, the reason in plain words. Accepted is true for a step that
// did not run and that --accept-not-run named.
type StepState struct {
	N        int    `json:"n"`
	Name     string `json:"name"`
	Result   string `json:"result"`
	Reason   string `json:"reason,omitempty"`
	Accepted bool   `json:"accepted,omitempty"`
}

// The words of the verdict of check restore (the member "verdict").
const (
	verdictPassed    = "passed"
	verdictNotPassed = "not-passed"
)

// endedKeyWords is said after the steps when the person ended the adopted key with revoke. The key file of an adoption holds the main key and no
// subkey, so the words must not promise old mail.
const endedKeyWords = "\nThis key is ended: it was revoked as %s with ritueel revoke. That is no fault of this copy, so step 4 does not count it.\n" +
	"This copy is for the key file, which holds the old main key, and the revocation files. It opens no old mail: it holds no key for mail. " +
	"For old mail, keep the old day-to-day cards, and the old encryption key where you have it, such as in your GnuPG, in an exported file, or in a backup in the bundle.\n"

// restoreResult is the result of a check that ran to its verdict: exit code 0 when every step passed or did not run and was
// accepted, and exit code 3, with the codes of the steps that stand in the way, when not. The lines for a person are on standard
// output in both cases; with --output json it is the object.
func restoreResult(rep *ceremony.RestoreReport) *Result {
	res := &Result{ExitCode: ExitOK, Fingerprint: rep.Fingerprint, LastRecord: rep.Last, Verdict: verdictPassed}
	var text strings.Builder
	var reasons []string
	first, firstFailed := "", false
	for _, s := range rep.Steps {
		res.Steps = append(res.Steps, StepState{N: s.N, Name: s.Name, Result: s.Result, Reason: s.Reason, Accepted: s.Accepted})
		fmt.Fprintf(&text, "%d. %s: %s\n", s.N, s.Name, jsonset.Escape(stepWords(s)))
		if s.Result != ceremony.RestorePassed && !s.Accepted {
			if at := fmt.Sprintf("step %d, %s", s.N, strings.ToLower(s.Name[:1])+s.Name[1:]); first == "" || (s.Result == ceremony.RestoreFailed && !firstFailed) {
				first, firstFailed = at, s.Result == ceremony.RestoreFailed
			}
			for _, code := range s.Codes {
				if !slices.Contains(reasons, code) {
					reasons = append(reasons, code)
				}
			}
		}
	}
	if rep.EndedAs != "" {
		fmt.Fprintf(&text, endedKeyWords, jsonset.Escape(rep.EndedAs))
	}
	if rep.Passed {
		fmt.Fprintf(&text, "\nThe copy passed the restore check.\n"+
			"It holds the adopted key, fingerprint %s, and its recorded revocations, and they opened with the passphrase that was typed. Compare that fingerprint with the one you know for your key.\n"+
			"The newest ceremony record of the bundle has the digest %s.\n", rep.Fingerprint, rep.Last)
		if len(rep.Steps) > 1 && rep.Steps[1].Result == ceremony.RestoreNotRun {
			text.WriteString("The bundle itself was not held to a digest that you kept apart from it (--expect-last), so this shows that the copy matches this bundle, not that the bundle is the one you made.\n")
		}
		text.WriteString("It does not show that another copy is the same: run this check on each copy.\n" +
			"It does not decide whether the original key may be removed from your own OpenPGP program.\n")
		res.Text = text.String()
		return res
	}
	said := "refused: the copy did not pass the restore check (" + first + ")"
	if firstFailed {
		text.WriteString("\nThe copy did not pass the restore check. " + keepOriginal + "\n")
	} else {
		text.WriteString(notComplete(rep.Steps) + keepOriginal + "\n")
		said = "refused: the restore check is not complete, and nothing wrong was found (" + first + " did not run)"
	}
	res.ExitCode, res.Verdict, res.Reasons, res.Text, res.Advice = ExitRefused, verdictNotPassed, reasons, text.String(), keepOriginal
	res.Message = withAdvice(said)
	return res
}

// runAgainLine is the line of the check that apply prints after an adoption, with the places and the digest left as words: the digest that the person
// kept apart is the value of --expect-last, so it is never filled in from the bundle that the check judges.
const runAgainLine = "ritueel check restore --key-dir <the copy> --expect-last DIGEST --accept-not-run 3 --dir <the bundle>"

// notComplete says why a check in which no step failed did not pass: each step that did not run and was not accepted, what it needs, and the line to run.
func notComplete(steps []ceremony.RestoreStep) string {
	var text strings.Builder
	text.WriteString("\nThe check is not complete, so the copy has not passed it yet. Nothing wrong was found.\n")
	for _, s := range steps {
		if s.Result != ceremony.RestoreNotRun || s.Accepted {
			continue
		}
		need := jsonset.Escape(s.Reason)
		switch s.N {
		case ceremony.RestoreStepLast:
			need = "it needs --expect-last with the digest of the newest ceremony record, which you wrote down apart from the bundle"
		case ceremony.RestoreStepCommits:
			need = "this check is not built yet, so accept it with --accept-not-run 3"
		}
		fmt.Fprintf(&text, "Step %d, %s, did not run: %s.\n", s.N, strings.ToLower(s.Name[:1])+s.Name[1:], need)
	}
	text.WriteString("Run the check again with the full line that apply printed:\n  " + runAgainLine + "\n")
	return text.String()
}

// stepWords is the result of a step in plain words, with its reason.
func stepWords(s ceremony.RestoreStep) string {
	switch {
	case s.Result == ceremony.RestorePassed:
		return "passed" + ranNote(s)
	case s.Result == ceremony.RestoreNotRun && s.Accepted:
		return "not run, accepted (" + s.Reason + ")"
	case s.Result == ceremony.RestoreNotRun:
		return "not run (" + s.Reason + ")"
	}
	return "failed (" + s.Reason + ")" + ranNote(s)
}

// ranNote says that an acceptance was given for a step that ran: it changes nothing, and the person is told.
func ranNote(s ceremony.RestoreStep) string {
	if s.AcceptedButRan {
		return " (accepted, but it ran)"
	}
	return ""
}
