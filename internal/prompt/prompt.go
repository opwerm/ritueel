package prompt

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"sync"

	"ritueel.id/ritueel/internal/keystore/software"
)

// The refusals of the package. Each text is fixed words: none holds a byte that was typed. A
// refusal of the rules of a passphrase is the error of [software.CheckPassphraseFor], whose text
// names the rule ([software.ErrPassphrase]).
var (
	// ErrNotTerminal marks an input that is not a terminal. Nothing was read and nothing was
	// written: a passphrase that a script gives comes through --passphrase-fd.
	ErrNotTerminal = errors.New("prompt: standard input is not a terminal, so no passphrase can be typed: a script gives it with --passphrase-fd")
	// ErrMismatch marks a new passphrase whose two entries differ. A new passphrase is typed twice
	// so that a slip of a key does not lock the person out of the file.
	ErrMismatch = errors.New("prompt: the two entries of the new passphrase differ")
	// ErrInterrupted marks a read that a signal or a cancelled context ended. The terminal was put
	// back as it was first.
	ErrInterrupted = errors.New("prompt: the entry was interrupted")
	// ErrRead marks a read of the terminal that failed: a read error, a hang-up, a line that is too
	// long.
	ErrRead = errors.New("prompt: the entry could not be read")
	// ErrNoEntry marks an end of input at the prompt (Ctrl-D on an empty line) and a line that did not
	// end with Enter: no entry was given. It says nothing of a rule, and the terminal was put back.
	ErrNoEntry = errors.New("prompt: no entry was given")
	// ErrWrite marks a question that could not be written, so that the person would not see what
	// is asked. Nothing is read then.
	ErrWrite = errors.New("prompt: the question could not be written")
)

// ErrRestore marks a terminal that could not be put back as it was. The echo may still be off: the
// person types stty sane.
var ErrRestore = errors.New("prompt: the terminal could not be put back; type stty sane")

// Terminal is the terminal that a person types at. A test replaces it with a script.
type Terminal interface {
	// IsTerminal reports whether there is a terminal to type at. When it is false nothing else is
	// called.
	IsTerminal() bool
	// Write writes a question or a line break to the person. It never writes what was typed.
	Write(text string) error
	// Hide switches the echo off, once for all the entries of one call, and returns the way to
	// read them. The caller calls Restore on the result on every path.
	Hide(ctx context.Context) (Hidden, error)
}

// Hidden is a terminal with its echo off.
type Hidden interface {
	// ReadLine returns one line without its line ending, as bytes that the caller clears. It
	// waits without blocking a read of the terminal. It returns [ErrInterrupted] when a signal or
	// the end of the context was taken, and then on every call.
	ReadLine() ([]byte, error)
	// Restore puts the terminal back as it was before Hide. It is safe to call twice.
	Restore() error
	// Interrupted reports, after Restore, whether a signal or the end of the context was taken
	// while the echo was off, also one that arrived after the last read.
	Interrupted() bool
}

// Source asks a person at a [Terminal]. It is a [software.PassphraseSource]. It asks twice for the
// role [software.Choose], because the passphrase is new, and once for the other roles. It keeps
// nothing and counts no tries (see the package comment). After [ErrInterrupted] and after [ErrRestore]
// it is unusable.
type Source struct {
	mu   sync.Mutex
	t    Terminal
	dead bool // an interrupt ended the source for good
	// restoreErr is the failure to put the terminal back, which ended the source for good: every
	// later call returns it, and nothing is read or written.
	restoreErr error
}

// NewSource returns the source of a terminal. A nil terminal is a [software.ErrParams].
func NewSource(t Terminal) (*Source, error) {
	if t == nil {
		return nil, fmt.Errorf("%w: there is no terminal", software.ErrParams)
	}
	return &Source{t: t}, nil
}

// Passphrase asks for the passphrase that p names and returns it.
//
// An input that is not a terminal is an [ErrNotTerminal], before anything is written or read.
// Each entry is judged with [software.CheckPassphraseFor] for the role before the next question,
// so a new passphrase that is too short is refused after the first entry, with the rule in the
// text and none of the input. An entry that holds a line feed, a carriage return or a NUL byte is
// refused too. For the role [software.Choose] the second entry must equal the first, or the call is
// an [ErrMismatch]. A role that is not one of the three is a [software.ErrParams].
//
// The echo is off from the first question to the end of the last entry, and is put back on every
// path. The question names what is asked in words and the label of the key file when it is one
// upper-case letter; a label that is anything else is left out. Every entry that is not returned is
// cleared; the one that is returned is the caller's to clear.
func (s *Source) Passphrase(ctx context.Context, p software.Purpose) ([]byte, error) {
	if p.Role > software.Choose {
		return nil, fmt.Errorf("%w: the role of the passphrase is not one of the three", software.ErrParams)
	}
	return s.ask(ctx, func(h Hidden) ([]byte, error) { return s.entries(h, p) })
}

// ask runs the questions of one call with the echo off, and puts the terminal back on every path. It is
// the one way to the terminal, for a passphrase and for a PIN. What it returns is the caller's to clear.
func (s *Source) ask(ctx context.Context, questions func(Hidden) ([]byte, error)) (out []byte, err error) {
	if ctx == nil {
		return nil, fmt.Errorf("%w: the context is nil", software.ErrParams)
	}
	if s == nil || s.t == nil {
		return nil, fmt.Errorf("%w: the source was not made by NewSource", software.ErrParams)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.restoreErr != nil {
		return nil, s.restoreErr
	}
	if s.dead {
		return nil, ErrInterrupted
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !s.t.IsTerminal() {
		return nil, ErrNotTerminal
	}
	h, err := s.t.Hide(ctx)
	if err != nil {
		return nil, err
	}
	defer func() {
		rerr := h.Restore()
		if errors.Is(err, ErrInterrupted) || h.Interrupted() {
			clear(out)
			out, err, s.dead = nil, ErrInterrupted, true
		}
		if rerr != nil {
			// The terminal may still be quiet, and a next Hide would save those settings as the ones
			// to restore: the source is dead. The error is the restore failure, which tells the person
			// how to get the echo back; it does not match ErrMismatch, a rule refusal or ErrInterrupted,
			// so a loop over tries cannot take it for a try. The error that was there is named in the
			// text only (error texts hold no passphrase).
			clear(out)
			out = nil
			if err != nil {
				rerr = fmt.Errorf("%w (the entry had also failed: %s)", rerr, err.Error())
			}
			s.restoreErr, err = rerr, rerr
		}
	}()
	return questions(h)
}

// entries asks the questions of one call with the echo off.
func (s *Source) entries(h Hidden, p software.Purpose) ([]byte, error) {
	if p.Role == software.Choose {
		// Record 0002, rule 28: the program says what it did not check.
		if err := s.t.Write(notice + "\n"); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrWrite, err)
		}
	}
	first, err := s.entry(h, p.Role, question(p, false))
	if err != nil {
		return nil, err
	}
	if p.Role != software.Choose {
		return first, nil
	}
	second, err := s.entry(h, p.Role, question(p, true))
	if err != nil {
		clear(first)
		return nil, err
	}
	defer clear(second)
	if subtle.ConstantTimeCompare(first, second) != 1 {
		clear(first)
		return nil, ErrMismatch
	}
	return first, nil
}

// entry asks for one line and judges it for the role. A line that fails is cleared here.
func (s *Source) entry(h Hidden, role software.Role, ask string) ([]byte, error) {
	line, err := s.line(h, ask)
	if err != nil {
		return nil, err
	}
	if bytes.ContainsAny(line, "\r\n\x00") {
		clear(line)
		return nil, software.RuleRefusal("the entry holds a line break or a NUL byte")
	}
	if err := software.CheckPassphraseFor(role, line); err != nil {
		clear(line)
		return nil, err
	}
	return line, nil
}

// line writes the question, reads one line and ends the line on the terminal.
func (s *Source) line(h Hidden, ask string) ([]byte, error) {
	if err := s.t.Write(ask); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrWrite, err)
	}
	line, err := h.ReadLine()
	if err != nil {
		clear(line)
		if errors.Is(err, ErrInterrupted) || errors.Is(err, ErrRead) || errors.Is(err, ErrNoEntry) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %w", ErrRead, err)
	}
	// The echo was off, so the person's Enter shows no line break: end the line.
	_ = s.t.Write("\n")
	return line, nil
}

// notice is said before a new passphrase is asked for (record 0002, rule 28): the program checks
// the length and the characters, and that the passphrase was generated is the holder's duty.
const notice = "A passphrase should be generated, not chosen: six random words or more. ritueel checks its length and its characters, not that."

// question is the text of one question, ending in a colon and a space, with no line break at its end.
func question(p software.Purpose, again bool) string {
	file := "key file"
	if len(p.Label) == 1 && p.Label[0] >= 'A' && p.Label[0] <= 'Z' {
		file += " " + p.Label
	}
	switch p.Role {
	case software.Import:
		return "Passphrase of the exported " + file + ": "
	case software.Choose:
		if again {
			return "Again: "
		}
		return fmt.Sprintf("A new passphrase for the %s, for this file only (at least %d characters).\n"+
			"Write it on paper first: without it this file cannot be opened.\n"+
			"Type it (it is not shown): ", file, software.MinPassphraseChars)
	}
	return "Passphrase of the " + file + ": "
}

// String is the text of a source with every verb of the formatter: fixed words.
func (*Source) String() string { return "prompt.Source" }

var _ software.PassphraseSource = (*Source)(nil)
