package cli

import (
	"context"
	"errors"
	"fmt"
	"io"

	"atoom.id/common/harden"
)

// secretUse says, for a word of the table, whether its run opens a key or reads a PIN or a passphrase. Every word
// that has a run declares one of the two; a test holds the table to it.
type secretUse int

const (
	// opensNothing marks a word that opens no key and reads no PIN and no passphrase. It runs on a computer with swap.
	opensNothing secretUse = iota + 1
	// opensSecrets marks a word that does, in some run or in all. It calls [Call.protect] before the first of them.
	opensSecrets
)

// nothingDone ends the text of a run that could not be protected.
const nothingDone = "no key, PIN or passphrase was read, and nothing was written"

// swapLossLine is the line of a run that stops because swap appeared.
const swapLossLine = "swap appeared, or can no longer be ruled out: the run stops; unplug the card; then run ritueel status and ritueel close"

// protect makes the process safe for secrets with [Env.Harden]. A command calls it before the first key, PIN,
// passphrase or card is touched, and returns its error: exit code 1. It goes on with the context that protect
// returns, which ends when swap appears.
func (c *Call) protect(ctx context.Context) (context.Context, error) {
	if c.Env.Harden == nil {
		return nil, errors.New("this program cannot protect its memory, so it opens no key; " + nothingDone)
	}
	run, stop := context.WithCancel(ctx)
	err := c.Env.Harden(func(error) {
		if c.inv == nil {
			stop()
			return
		}
		c.inv.swapLost(stop)
	})
	if err != nil {
		stop()
		return nil, hardenFault(err)
	}
	return run, nil
}

// hardenFault is the text of a failed step of the protection.
func hardenFault(err error) error {
	var step *harden.StepError
	switch {
	case errors.Is(err, harden.ErrUnsupported):
		return fmt.Errorf("a key is opened on Linux only, and this system is not Linux; %s: %w", nothingDone, err)
	case errors.As(err, &step) && step.Step == harden.StepMemoryLock:
		return fmt.Errorf("this computer has swap, or it cannot be ruled out, so an opened key could be written to its disk; switch swap off, or give the program the right to lock its memory; %s: %w", nothingDone, err)
	case step != nil:
		return fmt.Errorf("the step %s of the protection of the process failed: %w; %s", step.Step, step.Err, nothingDone)
	}
	return fmt.Errorf("the process could not be protected: %w; %s", err, nothingDone)
}

// swapLost is the hook of the swap watcher. It ends the context of the running command, so that the run stops at
// its next safe check and a hidden prompt puts the echo back. It returns when the run has ended: the process is
// ended when the hook returns, or a few seconds after it was called.
func (inv *invocation) swapLost(stop context.CancelFunc) {
	inv.lost.Store(true)
	_, _ = io.WriteString(inv.env.Stderr, programName+": "+swapLossLine+"\n")
	stop()
	<-inv.ended
}

// swapLossError is the error of a run during which swap appeared: exit code 70. It keeps the error of the run, with
// the members that it carries.
type swapLossError struct{ err error }

func (e swapLossError) Error() string {
	if e.err == nil {
		return swapLossLine
	}
	return swapLossLine + ": " + e.err.Error()
}
func (e swapLossError) Unwrap() error       { return e.err }
func (swapLossError) ExitCode() ExitCode    { return ExitSwapLoss }
func (swapLossError) Outcome() Outcome      { return OutcomeFailed }
func (swapLossError) ReasonCodes() []string { return nil }

// afterSwapLoss makes the end of a run during which swap appeared say so, with the exit code of the process.
func (inv *invocation) afterSwapLoss(err error) error {
	if !inv.lost.Load() {
		return err
	}
	if err == nil && inv.result != nil {
		// The command had ended: its members stay, and the code is the one that the process ends with.
		inv.result.ExitCode, inv.result.Outcome = ExitSwapLoss, OutcomeFailed
		inv.result.Reasons, inv.result.Error = nil, swapLossLine
		return nil
	}
	return swapLossError{err: err}
}
