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
const swapLossLine = "swap appeared, or can no longer be ruled out: the run stops; if a card is connected, unplug it; then run ritueel status, and ritueel close if it shows an open attempt"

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
		var step *harden.StepError
		var again error
		if c.Env.Again != nil && errors.As(err, &step) && step.Step == harden.StepMemoryLock {
			// Nothing was read and nothing was said yet. This returns only when the program could not start again.
			again = c.Env.Again()
		}
		return nil, hardenFault(err, again)
	}
	return run, nil
}

// hardenFault is the text of a failed step of the protection. again is why the program could not start again out of
// swap, or nil.
func hardenFault(err, again error) error {
	var step *harden.StepError
	switch {
	case errors.Is(err, harden.ErrUnsupported):
		return fmt.Errorf("a key is opened on Linux only, and this system is not Linux; %s: %w", nothingDone, err)
	case errors.As(err, &step) && step.Step == harden.StepMemoryLock:
		why := ""
		if again != nil {
			why = "ritueel could not start itself again without swap: " + again.Error() + "; "
		}
		return fmt.Errorf("this computer has swap, or it cannot be ruled out, so an opened key could be written to its disk; switch swap off with: sudo swapoff -a (afterwards sudo swapon -a switches it on again), then run the command again; %s%s: %w", why, nothingDone, err)
	case step != nil:
		return fmt.Errorf("the step %s of the protection of the process failed: %w; %s", step.Step, step.Err, nothingDone)
	}
	return fmt.Errorf("the process could not be protected: %w; %s", err, nothingDone)
}

// The phases of a run, for a loss of swap. A run leaves phaseOn once: for the loss, or for its end.
const (
	phaseOn     int32 = iota // the command runs
	phaseLost                // swap appeared while the command ran
	phaseEnding              // Run writes the end of the run
)

// swapLost is the hook of the swap watcher. It ends the context of the running command, so that the run stops at
// its next safe check and a hidden prompt puts the echo back. Only then it writes its line: a terminal that takes no
// line keeps nothing back. It returns when the run has ended: the process is ended when the hook returns, or a few
// seconds after it was called. When Run already writes the end of the run, the hook writes nothing and never returns,
// so that the program exits with the code of the run.
func (inv *invocation) swapLost(stop context.CancelFunc) {
	if !inv.phase.CompareAndSwap(phaseOn, phaseLost) {
		select {}
	}
	stop()
	func() {
		defer close(inv.said)
		_, _ = io.WriteString(inv.env.Stderr, programName+": "+swapLossLine+"\n")
	}()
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

// afterSwapLoss marks the start of the end of the run. A run during which swap appeared says so, with the exit code of
// the process, and writes its end after the line of the hook.
func (inv *invocation) afterSwapLoss(err error) error {
	if inv.phase.CompareAndSwap(phaseOn, phaseEnding) {
		return err
	}
	<-inv.said
	if err == nil && inv.result != nil {
		// The command had ended: its members stay, and the code is the one that the process ends with.
		inv.result.ExitCode, inv.result.Outcome = ExitSwapLoss, OutcomeFailed
		inv.result.Reasons, inv.result.Error = nil, swapLossLine
		return nil
	}
	return swapLossError{err: err}
}
