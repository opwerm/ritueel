package software

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"sync"
)

// ZeroRole says what a [Session] does with an ask of the zero role, [KeyFile], which is only the
// opening of a key file that exists.
type ZeroRole uint8

const (
	// ZeroPassesThrough hands every ask of the zero role to the inner source and remembers
	// nothing. It is the default: a ceremony that opens a key file once needs no memory.
	ZeroPassesThrough ZeroRole = iota
	// ZeroIsRemembered is for a ceremony that opens key files. The first ask of the zero role
	// goes to the inner source; the answer is remembered, and every later ask of the zero role,
	// for any label and any kind of file, gets a copy of it. This is the rule that serves "open
	// one key file and its stored revocations with one typing". A passphrase that did not open a
	// file is dropped with [Session.Forget].
	ZeroIsRemembered
	// ZeroIsChosen is for a ceremony that keeps a key file and opens it again under the passphrase that it just
	// chose for it (the adoption of a person's key): every ask of the zero role is answered with the passphrase
	// of the role [Choose], which a write asks of the inner source once; an opening that comes before any write is
	// refused ([ErrOpenBeforeChosen]), since it would have a person choose for an older file. The key file,
	// every file that the ceremony writes and every opening of them have ONE passphrase, and nothing a person types
	// for an opening can differ from it. [Store.OneNewPassphrase] tells a caller that its store has this source.
	ZeroIsChosen
)

// Session is a [PassphraseSource] for one ceremony: one session is one ceremony and one
// passphrase for each role, whatever the label and the kind of file. It wraps another source, the
// inner one, and asks it at most once for each role that has a memory: [Import], [Choose], and
// the zero role when the session was built with [ZeroIsRemembered]. Every later ask of that role
// is answered from memory, with a fresh copy that the store may clear. So every file that one
// ceremony writes (the store asks [Choose] for each) gets the same new passphrase, typed once. The
// inner source is the caller's: Close does not touch it.
//
// With [ZeroIsChosen] the zero role has no memory of its own: it is answered with the passphrase of [Choose].
//
// An answer is judged with [CheckPassphraseFor] before it is remembered, so a memory never holds
// what the store would refuse. A Session does not know whether a passphrase was right: a caller
// that gets [ErrWrongPassphrase] calls [Session.Forget] for [Import] or for the zero role, and the
// next ask goes to the inner source again. A new passphrase is never wrong, so [Choose] cannot be
// forgotten: that would give two files of one ceremony two passphrases.
//
// A Session is safe for several goroutines. It holds its lock while it asks the inner source, so
// that a role is asked once however many calls arrive, and so a Close or Forget waits as long as
// the inner source does. The memory is one slice for each role, cleared by Forget and by Close.
// An ask after Close is an [ErrParams]. Printing a Session shows fixed words, never memory.
type Session struct {
	mu     sync.Mutex
	inner  PassphraseSource
	zero   ZeroRole
	mem    [Choose + 1][]byte // by role; nil when nothing is remembered
	closed bool
}

// NewSession wraps inner for one ceremony. A nil inner source (also a nil pointer inside the
// interface) and a ZeroRole that is not one of the three are an [ErrParams].
func NewSession(inner PassphraseSource, zero ZeroRole) (*Session, error) {
	if nilSource(inner) {
		return nil, refuse(ErrParams, "a session needs a source of passphrases to wrap")
	}
	if zero > ZeroIsChosen {
		return nil, refuse(ErrParams, "the meaning of the zero role is not one of the three")
	}
	return &Session{inner: inner, zero: zero}, nil
}

// remembers says whether a role has a memory in this session. The role is one of the three.
func (s *Session) remembers(role Role) bool {
	return role != KeyFile || s.zero != ZeroPassesThrough
}

// Passphrase answers an ask. A role without a memory goes to the inner source and its answer is
// returned as it came. A role with a memory goes to the inner source once, then is answered from
// memory with a copy. The inner source gets the purpose as it was asked.
func (s *Session) Passphrase(ctx context.Context, p Purpose) ([]byte, error) {
	if ctx == nil {
		return nil, refuse(ErrParams, "the context is nil")
	}
	if s == nil {
		return nil, refuse(ErrParams, "the session was not made by NewSession")
	}
	if p.Role > Choose {
		return nil, refuse(ErrParams, "the role of the passphrase is not one of the three")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, refuse(ErrParams, "the session is closed")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if p.Role == KeyFile && s.zero == ZeroIsChosen {
		// An opening is answered with the chosen passphrase. Before anything was chosen it is refused: the mode is
		// for a run that writes first, and the inner source must not be asked to "choose" for an older file.
		if s.mem[Choose] == nil {
			return nil, refuse(ErrOpenBeforeChosen, "the mode ZeroIsChosen is for a ceremony that writes its files before it opens them")
		}
		p.Role = Choose
	}
	remembered := s.remembers(p.Role)
	if remembered && s.mem[p.Role] != nil {
		return bytes.Clone(s.mem[p.Role]), nil
	}
	pass, err := s.inner.Passphrase(ctx, p)
	if err != nil {
		clear(pass)
		return nil, err
	}
	if !remembered {
		return pass, nil
	}
	if err := CheckPassphraseFor(p.Role, pass); err != nil {
		clear(pass)
		return nil, err
	}
	// The slice is the source's gift to its caller ("a copy that the source does not keep"), so the
	// session keeps it as its memory and hands out copies.
	s.mem[p.Role] = pass
	return bytes.Clone(pass), nil
}

// Forget drops what is remembered for a role, so that the next ask of the role goes to the inner
// source again. It is for the answer that did not open a file: [Import], or the zero role under
// [ZeroIsRemembered]. The zero role under [ZeroPassesThrough] has no memory and is a no-op.
// Forgetting [Choose] is an [ErrParams] and changes nothing, and so is a role that is not one of
// the three. A closed session has nothing to forget.
func (s *Session) Forget(role Role) error {
	if s == nil {
		return refuse(ErrParams, "the session was not made by NewSession")
	}
	if role == Choose {
		return refuse(ErrParams, "a new passphrase is never wrong and is not forgotten: that would give two files of one ceremony two passphrases")
	}
	if role > Choose {
		return refuse(ErrParams, "the role of the passphrase is not one of the three")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if role == KeyFile && s.zero == ZeroIsChosen {
		return refuse(ErrParams, "under ZeroIsChosen an opening has the chosen passphrase, which is not forgotten: that would give two files of one ceremony two passphrases")
	}
	if s.remembers(role) {
		clear(s.mem[role])
		s.mem[role] = nil
	}
	return nil
}

// Try calls fn with a copy of the passphrase that the session remembers for a role, and clears the copy when fn ends,
// also with a panic. It asks the inner source nothing. It is false, and fn is not called, when nothing is remembered. It
// is for a file that the same passphrase may open: fn keeps no reference to the slice.
func (s *Session) Try(role Role, fn func(pass []byte)) bool {
	if s == nil || role > Choose || fn == nil {
		return false
	}
	s.mu.Lock()
	pass := bytes.Clone(s.mem[role])
	s.mu.Unlock()
	if pass == nil {
		return false
	}
	defer clear(pass)
	fn(pass)
	return true
}

// Close clears the memory and ends the session; the inner source is not closed. A second Close does
// nothing and returns nil.
func (s *Session) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.mem {
		clear(s.mem[i])
		s.mem[i] = nil
	}
	s.closed = true
	return nil
}

// String is the text of a session with every verb of the formatter: fixed words.
func (*Session) String() string { return "software.Session" }

// Format prints the fixed words for every verb, whatever the verb and the flags are.
func (s *Session) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, s.String())
}

var _ PassphraseSource = (*Session)(nil)
