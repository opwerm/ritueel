//go:build !linux

package window

import (
	"context"

	"ritueel.id/ritueel/internal/window/browser"
	"ritueel.id/ritueel/internal/window/question"
)

// Window is the window of a system that is not Linux: [Open] never makes one.
type Window struct{}

var _ Asker = (*Window)(nil)

// Open returns a refusal: the memory of the browser can be protected on Linux only (record 0017, rule 8).
func Open(context.Context, Options) (*Window, error) {
	return nil, &browser.Refusal{Why: "it works on Linux only"}
}

// Secret returns [question.ErrClosed].
func (*Window) Secret(context.Context, question.Secret) ([]byte, error) {
	return nil, question.ErrClosed
}

// Choose returns [question.ErrClosed].
func (*Window) Choose(context.Context, question.Choice) ([]byte, error) {
	return nil, question.ErrClosed
}

// PINs returns [question.ErrClosed].
func (*Window) PINs(context.Context, question.PINs) ([][]byte, error) {
	return nil, question.ErrClosed
}

// Confirm returns [question.ErrClosed].
func (*Window) Confirm(context.Context, question.Plan) error { return question.ErrClosed }

// Begin returns [question.ErrClosed].
func (*Window) Begin(context.Context, question.Step) error { return question.ErrClosed }

// Hold returns [question.ErrClosed].
func (*Window) Hold(context.Context) (release func(), err error) { return nil, question.ErrClosed }

// Steps returns nil: no step ever comes.
func (*Window) Steps() <-chan string { return nil }

// Done returns a closed channel.
func (*Window) Done() <-chan struct{} {
	done := make(chan struct{})
	close(done)
	return done
}

// Close does nothing.
func (*Window) Close() error { return nil }
