package cli

import (
	"context"
	"fmt"
	"io"

	ucli "github.com/urfave/cli/v3"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/next"
)

// flagReason is the name of the flag of close that gives the reason.
const flagReason = "reason"

// closeSpec is the word close: it settles the attempt of a ceremony that stopped. It reads the attempt, the plan and the two journals of that
// ceremony from the bundle, prints what they show, asks for the confirmation (the first eight characters of the digest of the plan of the
// attempt at a terminal, or --confirm with the whole digest) and writes one closing record with its transcript. It reads no key directory,
// opens no key and asks for no passphrase. A cut at any moment leaves the bundle as it was or closed, and the same close can be run again.
//
// It holds the bundle alone while it runs, so a close during a live run of the same ceremony is refused. The lock is of one computer: a run on
// another one, over a shared drive, is not seen.
var closeSpec = spec{
	name:      "close",
	usage:     "settle the attempt of a ceremony that stopped: print its journals and write a closing record that names the attempt and the reason",
	argsUsage: "CEREMONY --reason TEXT [--confirm DIGEST]",
	flags:     closeFlags,
	run:       runClose,
	secrets:   opensNothing,
}

func closeFlags() []ucli.Flag {
	return []ucli.Flag{
		&ucli.StringFlag{Name: flagReason, Usage: "why the attempt is closed, as a few words (at most 200 bytes); it is stored in the ceremony record of the bundle and is read by whoever reads the bundle, so put no secret and no private detail in it; needed"},
		&ucli.StringFlag{Name: flagConfirm, Usage: "confirm the close from a script: the whole `DIGEST` of the plan of the attempt, 64 lower-case hexadecimal digits; without it the person types the first eight characters at a terminal"},
	}
}

// ClosesRef is the member "closes" of the result of close: the ceremony that was closed and the digest of its attempt.
type ClosesRef struct {
	Ceremony      string `json:"ceremony"`
	AttemptSHA256 string `json:"attempt_sha256"`
	// Set is the folder name, without trust/, of the trust set of the stopped run that the closing record lists (a closed set, which stands in the bundle and is not
	// trust); absent when the record lists none.
	Set string `json:"set,omitempty"`
}

// closeCeremony is the close of the engine; a test changes it to make a run fail after its record was written.
var closeCeremony = ceremony.Close

// closeFault is the failure of a close that wrote its closing record and still failed: exit code 1, and the object of the failure also says the
// record, so that a script can see that it stands. The error is the one of the run, unchanged.
type closeFault struct {
	err  error
	done *ceremony.CloseDone
}

func (e *closeFault) Error() string { return e.err.Error() }
func (e *closeFault) Unwrap() error { return e.err }

// carried is the closing record, for the members that the object of the failure still holds.
func (e *closeFault) carried() *Result { return closeResult(e.done) }

// closeResult is the result of a close that wrote its record.
func closeResult(done *ceremony.CloseDone) *Result {
	res := &Result{
		ExitCode: ExitOK,
		Ceremony: done.Ceremony,
		Record:   &RecordRef{Path: done.RecordPath, SHA256: done.RecordSHA256},
		Closes:   &ClosesRef{Ceremony: done.Closed, AttemptSHA256: done.AttemptSHA256, Set: done.Set},
	}
	for _, a := range done.Artifacts {
		res.Artifacts = append(res.Artifacts, ArtifactRef{Path: a.Path, SHA256: a.SHA256})
	}
	return res
}

// runClose is close. The usage errors come first and read nothing: a flag given twice, a missing CEREMONY, a missing or bad reason.
func runClose(ctx context.Context, c *Call) (*Result, error) {
	for _, name := range []string{flagReason, flagConfirm} {
		if c.FlagCount(name) > 1 {
			return nil, UsageError{Msg: "--" + name + " is given once"}
		}
	}
	if len(c.Args) != 1 {
		return nil, UsageError{Msg: "close takes the name of one ceremony, as ritueel status shows it: the folder of the attempt in history/"}
	}
	if !c.FlagSet(flagReason) {
		return nil, UsageError{Msg: "close needs --reason TEXT, why the attempt is closed"}
	}
	reason, err := ceremony.CheckCloseReason(c.FlagString(flagReason))
	if err != nil {
		return nil, applyError(err)
	}
	dir, err := bundleDir(c)
	if err != nil {
		return nil, err
	}
	w, err := next.OpenToWrite(dir)
	if err != nil {
		return nil, applyError(err)
	}
	released := false
	defer func() {
		if !released {
			_ = w.Close()
		}
	}()
	stdout := c.Env.Stdout
	if c.Global.Output == OutputJSON {
		// With --output json standard output holds the object only.
		stdout = io.Discard
	}
	console := ceremony.NewConsole(c.Env.Stderr, stdout)
	in := ceremony.CloseIn{
		Writer:   w,
		Env:      ceremony.Env{Now: c.Env.Now, In: c.Env.Stdin, InIsTerminal: c.Env.StdinIsTerminal, Out: console},
		Ceremony: c.Args[0],
		Reason:   reason,
	}
	if c.FlagSet(flagConfirm) {
		in.Confirm = ceremony.Confirm{Flag: true, Digest: c.FlagString(flagConfirm)}
	}
	done, err := closeCeremony(ctx, in)
	released = true
	if cerr := w.Close(); cerr != nil && err == nil {
		err = fmt.Errorf("the bundle folder could not be released: %w", cerr)
		if done != nil {
			err = fmt.Errorf("the closing record %s is written, but the bundle folder could not be released: %w", jsonset.EscapeExact(done.Ceremony), cerr)
		}
	}
	if err != nil {
		if done != nil {
			return nil, &closeFault{err: applyError(err), done: done}
		}
		return nil, applyError(err)
	}
	return closeResult(done), nil
}
