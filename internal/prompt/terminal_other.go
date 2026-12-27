//go:build !linux && !darwin && !dragonfly && !freebsd && !netbsd && !openbsd

package prompt

import (
	"context"
	"errors"
	"io"
	"os"
)

// The terminal source is not built for this system: it is for Linux and the BSD family (macOS
// included). Nothing here is a terminal, and a read is refused.

// ErrUnsupported marks a system that the terminal source is not built for.
var ErrUnsupported = errors.New("prompt: reading a passphrase at a terminal is not supported on this system")

// IsTerminalFile says no: there is no terminal source here.
func IsTerminalFile(*os.File) bool { return false }

// IsTerminalFD says no: there is no terminal source here.
func IsTerminalFD(int) bool { return false }

// NewTerminal returns a terminal that is none.
func NewTerminal(io.Reader, io.Writer) Terminal { return noTerminal{} }

func newEchoTerminal(io.Reader, io.Writer) Terminal { return noTerminal{} }

type noTerminal struct{}

func (noTerminal) IsTerminal() bool                     { return false }
func (noTerminal) Write(string) error                   { return ErrUnsupported }
func (noTerminal) Hide(context.Context) (Hidden, error) { return nil, ErrUnsupported }
