package prompt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
)

// ErrNoScreen marks a terminal that cannot show a paper on its alternate screen.
var ErrNoScreen = errors.New("prompt: a paper is shown on the alternate screen of a terminal only: standard input and standard error " +
	"must be that terminal, and TERM must name one that is not dumb")

// The sequences of the alternate screen. The scrollback of the main screen is not touched.
const (
	enterScreen = "\x1b[?1049h"
	clearScreen = "\x1b[H\x1b[2J"
	leaveScreen = "\x1b[?1049l"
)

// CheckScreen refuses with [ErrNoScreen] unless in and out are terminals and term, the value of TERM, names a
// terminal that is not dumb. A paper that goes to a redirected out would stay in a file.
func CheckScreen(in io.Reader, out io.Writer, term string) error {
	i, _ := in.(*os.File)
	o, _ := out.(*os.File)
	if term == "" || term == "dumb" || !IsTerminalFile(i) || !IsTerminalFile(o) {
		return ErrNoScreen
	}
	return nil
}

// Screen is the alternate screen of the terminal, with the echo on. What it shows and reads goes to no other
// place. It writes bytes, so that the caller can wipe what it showed.
type Screen struct {
	h      Hidden
	out    io.Writer
	closed bool
	err    error
}

// OpenScreen switches to the alternate screen. The caller calls Close on every path.
func OpenScreen(ctx context.Context, in io.Reader, out io.Writer, term string) (*Screen, error) {
	if err := CheckScreen(in, out, term); err != nil {
		return nil, err
	}
	h, err := newEchoTerminal(in, out).Hide(ctx)
	if err != nil {
		return nil, err
	}
	s := &Screen{h: h, out: out}
	if err := s.write([]byte(enterScreen + clearScreen)); err != nil {
		return nil, errors.Join(err, s.Close())
	}
	return s, nil
}

func (s *Screen) write(text []byte) error {
	if s.closed {
		return ErrWrite
	}
	if _, err := s.out.Write(text); err != nil {
		return fmt.Errorf("%w: %w", ErrWrite, err)
	}
	return nil
}

// Page clears the screen, throws away what was typed ahead and writes the text.
func (s *Screen) Page(text []byte) error {
	if d, ok := s.h.(interface{ Discard() }); ok && !s.closed {
		d.Discard()
	}
	if err := s.write([]byte(clearScreen)); err != nil {
		return err
	}
	return s.write(text)
}

// Say writes the text below what stands.
func (s *Screen) Say(text []byte) error { return s.write(text) }

// ReadLine returns one typed line, which the caller clears, as [Hidden.ReadLine] does.
func (s *Screen) ReadLine() ([]byte, error) {
	if s.closed {
		return nil, ErrRead
	}
	return s.h.ReadLine()
}

// Close clears the screen, leaves it and puts the terminal back. It returns [ErrInterrupted] when a signal or the
// end of the context was taken while the screen was up. A second call returns what the first did.
func (s *Screen) Close() error {
	if s.closed {
		return s.err
	}
	werr := s.write([]byte(clearScreen + leaveScreen))
	s.closed = true
	rerr := s.h.Restore()
	switch {
	case rerr != nil:
		s.err = rerr
	case s.h.Interrupted():
		s.err = ErrInterrupted
	default:
		s.err = werr
	}
	return s.err
}
