package question

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"atoom.id/common/harden"
)

// Shower is the window that shows the page.
type Shower interface {
	// Safe returns nil when the window may ask for a secret now. The error is a sentence for the person, or [ErrClosed]
	// for a window that has ended.
	Safe(ctx context.Context) error
	// Show sends the window to the page of the question. The page is loaded anew.
	Show(ctx context.Context) error
	// Leave sends the window to where it belongs when no question is open: to the quiet page of this package while the
	// desk is held ([Desk.Hold]), and otherwise back to where it was before the question. It does nothing while a
	// question is open.
	Leave()
}

// kind is what is open at the desk.
type kind int

const (
	nothing kind = iota
	aSecret
	aPlan
	aStop // a page that only says why there is no field for a secret
)

// outcome is how a question ended.
type outcome struct {
	secret []byte // a secret, the receiver's to clear
	name   string // the name that was typed for a plan
	err    error
}

// Desk holds the one open question. It is safe for use by several goroutines.
type Desk struct {
	shower Shower
	asking sync.Mutex // held for the whole of one question

	mu      sync.Mutex
	typed   *harden.Locked
	size    int // the bytes of typed that hold the entry
	open    kind
	secret  Secret
	plan    Plan
	note    string // why the plan is asked again
	why     string // why there is no field
	number  string // the number of the page that was loaded last, empty before
	end     chan outcome
	held    int // the pieces of work that hold the window
	closed  error
	refused int // the messages that did not count
}

// NewDesk makes a desk with its locked memory. When the error is nil, the caller calls Close.
func NewDesk(shower Shower) (*Desk, error) {
	typed, err := harden.NewLocked(MaxSecret)
	if err != nil {
		return nil, fmt.Errorf("question: no locked memory for a secret: %w", err)
	}
	return &Desk{shower: shower, typed: typed}, nil
}

// Close ends the open question with a no, and every later one. It wipes the memory and gives it back.
func (d *Desk) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed != nil {
		return
	}
	d.closed = ErrClosed
	d.finish(outcome{err: ErrClosed})
	d.typed.Release()
}

// Hold keeps the window away from other pages for a whole piece of work: between two questions it shows a quiet page of
// this package, which says that nothing is asked and takes no answer. So a person who types on after an answer types into
// no other page. The caller calls release at the end of the work; a second call of it does nothing. Several pieces of
// work can hold the window at once, and the last release lets it go.
func (d *Desk) Hold(ctx context.Context) (release func(), err error) {
	d.mu.Lock()
	if d.closed != nil {
		defer d.mu.Unlock()
		return nil, d.closed
	}
	d.held++
	free := d.open == nothing
	d.mu.Unlock()
	release = sync.OnceFunc(d.letGo)
	if free {
		if err := d.shower.Show(ctx); err != nil {
			release()
			return nil, fmt.Errorf("question: the quiet page could not be shown: %w", err)
		}
	}
	return release, nil
}

func (d *Desk) letGo() {
	d.mu.Lock()
	d.held--
	// The page that says why there is no field stays until the person has read it.
	free := d.held == 0 && d.open == nothing && d.closed == nil
	d.mu.Unlock()
	if free {
		d.shower.Leave()
	}
}

// Held reports whether a piece of work holds the window.
func (d *Desk) Held() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.held > 0 && d.closed == nil
}

// Secret asks for a PIN or a passphrase and returns what was typed, which the caller clears. When the window may not ask
// for a secret, the page says why, stays, and the error is an [ErrUnsafe].
func (d *Desk) Secret(ctx context.Context, q Secret) ([]byte, error) {
	if err := q.check(); err != nil {
		return nil, err
	}
	if !d.asking.TryLock() {
		return nil, ErrBusy
	}
	defer d.asking.Unlock()
	if err := d.over(ctx); err != nil {
		return nil, err
	}
	q.Lines = append([]string(nil), q.Lines...)
	if err := d.shower.Safe(ctx); err != nil {
		if over := d.over(ctx); over != nil {
			return nil, over
		}
		if errors.Is(err, ErrClosed) {
			return nil, err
		}
		d.mu.Lock()
		d.stopPage(err)
		d.mu.Unlock()
		_ = d.shower.Show(ctx)
		return nil, fmt.Errorf("%w: %w", ErrUnsafe, err)
	}
	out := d.ask(ctx, func() { d.open, d.secret = aSecret, q })
	if !errors.Is(out.err, ErrUnsafe) {
		d.shower.Leave()
	}
	return out.secret, out.err
}

// Confirm asks for the yes to a plan and returns nil when the person gave it, the plan is still the one that was shown,
// and neither the window nor ctx ended in the meantime. Anything else is an error, and nothing may start.
func (d *Desk) Confirm(ctx context.Context, p Plan) error {
	if err := p.check(); err != nil {
		return err
	}
	if !d.asking.TryLock() {
		return ErrBusy
	}
	defer d.asking.Unlock()
	if err := d.over(ctx); err != nil {
		return err
	}
	defer d.shower.Leave()
	p = p.clone()
	note := ""
	for range NameTries {
		out := d.ask(ctx, func() { d.open, d.plan, d.note = aPlan, p, note })
		if out.err != nil {
			return out.err
		}
		if strings.TrimSpace(out.name) == p.Root {
			if err := p.unchanged(ctx); err != nil {
				return err
			}
			// Reading the plan takes time. A window that was closed meanwhile is a no.
			return d.over(ctx)
		}
		note = "What you typed is not the name of the root. Nothing has started."
	}
	return ErrWrongName
}

// over returns the error of a desk that takes no question.
func (d *Desk) over(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed != nil {
		return d.closed
	}
	return ctx.Err()
}

// ask opens a question, shows it and waits for its end.
func (d *Desk) ask(ctx context.Context, set func()) outcome {
	end := make(chan outcome, 1)
	d.mu.Lock()
	if d.closed != nil {
		defer d.mu.Unlock()
		return outcome{err: d.closed}
	}
	d.clean()
	set()
	d.end = end
	d.mu.Unlock()
	if err := d.shower.Show(ctx); err != nil {
		d.cancel(fmt.Errorf("question: the page could not be shown: %w", err))
	}
	select {
	case out := <-end:
		return out
	case <-ctx.Done():
		// An answer that came at the same moment does not count: the caller has given up.
		d.cancel(ctx.Err())
		out := <-end
		clear(out.secret)
		return outcome{err: ctx.Err()}
	}
}

// cancel ends the open question, if there is one, with an error.
func (d *Desk) cancel(why error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.finish(outcome{err: why})
}

// finish gives the end of the open question to the one who asked, and wipes what was typed. The lock is held.
func (d *Desk) finish(out outcome) {
	if d.end != nil {
		d.end <- out
		d.end = nil
	}
	d.clean()
}

// clean forgets the open question. The lock is held.
func (d *Desk) clean() {
	d.typed.Wipe()
	d.size, d.open, d.secret, d.plan = 0, nothing, Secret{}, Plan{}
	d.note, d.why, d.number = "", "", ""
}

// Unsafe takes the field for a secret away when one is there: the question ends with an [ErrUnsafe], and the page says
// why. A plan stays, because its answer is no secret. The caller shows the page again when Unsafe returns true.
func (d *Desk) Unsafe(why error) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.open != aSecret {
		return false
	}
	// Both under one lock: the next question opens after the stop page and takes its place, never the other way round.
	d.finish(outcome{err: fmt.Errorf("%w: %w", ErrUnsafe, why)})
	d.stopPage(why)
	return true
}

// stopPage opens the page that says why there is no field. The lock is held.
func (d *Desk) stopPage(why error) {
	if d.closed != nil {
		return
	}
	d.clean()
	d.open, d.why = aStop, why.Error()
}

// Open reports whether a question waits for an answer.
func (d *Desk) Open() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.end != nil
}

// Refused is how many messages did not count.
func (d *Desk) Refused() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.refused
}

// newNumber makes the number of a page: 256 random bits.
func newNumber() string {
	raw := make([]byte, 32)
	_, _ = rand.Read(raw) // It never fails: the program ends when the system has no random bytes.
	return base64.RawURLEncoding.EncodeToString(raw)
}

// Message takes one message of a page. origin is what the browser says of the page, never what the page says of itself.
// The message is the number of the page, a word and, for some words, a value, with one space between them. It returns
// false for one that does not count. It keeps no part of text.
//
//	add HEX    the person typed or pasted these characters (UTF-8, in hexadecimal digits)
//	back       the last character goes
//	clear      everything typed goes
//	done N     the entry is ready, and the page counted N characters
//	yes HEX    the person typed this name and pressed the button
//	no         the person said no
//	leave      the person has read why there is no field
func (d *Desk) Message(origin string, text []byte) bool {
	d.mu.Lock()
	leave, ok := d.message(origin, text)
	if !ok {
		d.refused++
	}
	d.mu.Unlock()
	if leave {
		// The caller is the handler of the browser's events, which the way back needs.
		go d.shower.Leave()
	}
	return ok
}

func (d *Desk) message(origin string, text []byte) (leave, ok bool) {
	number, rest, _ := bytes.Cut(text, []byte(" "))
	if origin != Origin || d.number == "" || subtle.ConstantTimeCompare(number, []byte(d.number)) != 1 {
		return false, false
	}
	verb, value, _ := bytes.Cut(rest, []byte(" "))
	word := string(verb)
	switch {
	case d.open == aStop:
		if word != "leave" {
			return false, false
		}
		d.clean()
		return true, true
	case word == "no":
		d.finish(outcome{err: ErrNo})
		return false, true
	case d.open == aPlan && word == "yes":
		return false, d.yes(value)
	case d.open == aSecret:
		return false, d.entry(word, value)
	}
	return false, false
}

// yes takes the typed name. The number is used up, whatever the name is.
func (d *Desk) yes(value []byte) bool {
	if len(value) > 2*MaxSecret {
		return false
	}
	name, err := hex.DecodeString(string(value))
	if err != nil {
		return false
	}
	d.finish(outcome{name: string(name)})
	return true
}

func (d *Desk) entry(word string, value []byte) bool {
	switch word {
	case "add":
		return d.add(value)
	case "back":
		_, last := utf8.DecodeLastRune(d.typed.Bytes()[:d.size])
		clear(d.typed.Bytes()[d.size-min(last, d.size) : d.size])
		d.size -= min(last, d.size)
		return true
	case "clear":
		d.typed.Wipe()
		d.size = 0
		return true
	case "done":
		return d.done(value)
	}
	return false
}

func (d *Desk) add(value []byte) bool {
	more := hex.DecodedLen(len(value))
	if more > MaxSecret-d.size {
		d.finish(outcome{err: ErrTooLong})
		return true
	}
	into := d.typed.Bytes()[d.size : d.size+more]
	if _, err := hex.Decode(into, value); err != nil || !utf8.Valid(into) {
		clear(into)
		return false
	}
	for left := into; len(left) > 0; {
		r, n := utf8.DecodeRune(left)
		if unicode.IsControl(r) {
			d.finish(outcome{err: ErrCharacter})
			return true
		}
		left = left[n:]
	}
	d.size += more
	return true
}

func (d *Desk) done(value []byte) bool {
	counted, err := strconv.Atoi(string(value))
	if err != nil {
		return false
	}
	entry := d.typed.Bytes()[:d.size]
	switch {
	case utf8.RuneCount(entry) != counted:
		d.finish(outcome{err: ErrLost})
	case counted == 0 && !d.secret.MayBeEmpty:
		return false
	default:
		d.finish(outcome{secret: append(make([]byte, 0, d.size), entry...)})
	}
	return true
}
