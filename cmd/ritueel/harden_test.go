package main

import (
	"errors"
	"slices"
	"testing"

	"atoom.id/common/harden"
)

func TestTheHookOfASwapLossIsRegisteredBeforeTheProcessIsProtected(t *testing.T) {
	register, protect := registerSwapLossHook, protectProcess
	t.Cleanup(func() { registerSwapLossHook, protectProcess = register, protect })
	var calls []string
	failed := errors.New("it said no")
	registerSwapLossHook = func(hook func(error)) {
		calls = append(calls, "register")
		hook(nil)
	}
	protectProcess = func() (harden.Report, error) {
		calls = append(calls, "protect")
		return harden.Report{}, failed
	}
	err := hardenProcess(func(error) { calls = append(calls, "the hook of the run") })
	if want := []string{"register", "the hook of the run", "protect"}; !slices.Equal(calls, want) {
		t.Errorf("the calls are %q, want %q", calls, want)
	}
	if !errors.Is(err, failed) {
		t.Errorf("the error of the protection: %v", err)
	}
}
