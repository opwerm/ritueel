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
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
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
	// desk is held ([Desk.Held]), and otherwise back to where it was before the question. It does nothing while a
	// question is open.
	Leave()
}

// How long no key may be pressed on the quiet page before the window goes back. A person who gave the answer is done. One
// whose question was taken away may look at the keys or at a paper and type on, so that takes longer.
const (
	restAfterAnswer = time.Second
	restAfterTaken  = 4 * time.Second
)

// kind is what is open at the desk.
type kind int

const (
	nothing kind = iota
	aForm        // fields for secrets
	aPlan
	aStep
	aStop // a page that only says why there is no field for a secret
)

// outcome is how a question ended.
type outcome struct {
	secrets  [][]byte // what was typed, the receiver's to clear
	problems []string // what is wrong with each field, so the same question comes again
	name     string   // the name that was typed for a plan
	err      error
}

// entry is what was typed into one field.
type entry struct {
	typed *harden.Locked
	size  int  // the bytes of typed that hold the entry
	over  bool // it did not fit, so nothing of it is kept until the field is cleared
}

func (e *entry) text() []byte { return e.typed.Bytes()[:e.size] }

func (e *entry) wipe() {
	e.typed.Wipe()
	e.size, e.over = 0, false
}

// Desk holds the one open question. It is safe for use by several goroutines.
type Desk struct {
	shower Shower
	asking sync.Mutex // held for the whole of one question

	mu      sync.Mutex
	entries [maxFields]entry
	open    kind
	form    form
	plan    Plan
	step    Step
	note    string // why the plan is asked again
	why     string // why there is no field
	number  string // the number of the page that was loaded last, empty before
	end     chan outcome
	held    int           // the pieces of work that hold the window
	rest    time.Duration // above 0 between the end of a question and the way back, see [Desk.leave]
	closed  error
	refused int // the messages that did not count
}

// NewDesk makes a desk with its locked memory. When the error is nil, the caller calls Close.
func NewDesk(shower Shower) (*Desk, error) {
	d := &Desk{shower: shower}
	for i := range d.entries {
		typed, err := harden.NewLocked(MaxSecret)
		if err != nil {
			for _, e := range d.entries[:i] {
				e.typed.Release()
			}
			return nil, fmt.Errorf("question: no locked memory for a secret: %w", err)
		}
		d.entries[i].typed = typed
	}
	return d, nil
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
	for i := range d.entries {
		d.entries[i].typed.Release()
	}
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
	d.rest = 0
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
		d.leave(restAfterAnswer)
	}
}

// leave sends the window away from a question that has ended. A key that comes now belongs to that question: its last keys
// are often under way when it ends. So the window goes to the quiet page first, and from there back when no key was pressed
// for the time rest. While the desk is held it stays on the quiet page.
func (d *Desk) leave(rest time.Duration) {
	d.mu.Lock()
	if d.held == 0 && d.open == nothing && d.closed == nil {
		d.rest = rest
	}
	d.mu.Unlock()
	d.shower.Leave()
}

// Held reports whether the window belongs on the quiet page while no question is open: a piece of work holds it, or a
// question ended a moment ago.
func (d *Desk) Held() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return (d.held > 0 || d.rest > 0) && d.closed == nil
}

// Secret asks for a PIN or a passphrase whose rules the page does not know and returns what was typed, which the caller
// clears. When the window may not ask for a secret, the page says why, stays, and the error is an [ErrUnsafe].
func (d *Desk) Secret(ctx context.Context, q Secret) ([]byte, error) {
	f, err := q.form()
	if err != nil {
		return nil, err
	}
	return first(d.fill(ctx, f))
}

// Choose asks for a new PIN or a new passphrase, typed twice, and returns it when both are the same and it keeps its rules.
// The caller clears it. The errors are those of [Desk.Secret].
func (d *Desk) Choose(ctx context.Context, c Choice) ([]byte, error) {
	f, err := c.form()
	if err != nil {
		return nil, err
	}
	return first(d.fill(ctx, f))
}

// PINs asks for one PIN or two on one page and returns them in the order of the question. Each has a length and characters
// that its card takes, so no try is spent on one that cannot be right. The caller clears them. The errors are those of
// [Desk.Secret].
func (d *Desk) PINs(ctx context.Context, p PINs) ([][]byte, error) {
	f, err := p.form()
	if err != nil {
		return nil, err
	}
	return d.fill(ctx, f)
}

func first(secrets [][]byte, err error) ([]byte, error) {
	if err != nil {
		return nil, err
	}
	return secrets[0], nil
}

// fill asks for the entries of a form. It asks again, with the reason at the field, while the form itself refuses them.
func (d *Desk) fill(ctx context.Context, f form) ([][]byte, error) {
	if !d.asking.TryLock() {
		return nil, ErrBusy
	}
	defer d.asking.Unlock()
	if err := d.over(ctx); err != nil {
		return nil, err
	}
	for shown := false; ; shown = true {
		if err := d.safe(ctx); err != nil {
			if shown && !errors.Is(err, ErrUnsafe) {
				d.leave(restAfterTaken)
			}
			return nil, err
		}
		out := d.ask(ctx, func() { d.open, d.form = aForm, f })
		if out.problems != nil {
			f.fields = slices.Clone(f.fields)
			for i := range f.fields {
				f.fields[i].problem = out.problems[i]
			}
			continue
		}
		switch {
		case errors.Is(out.err, ErrUnsafe): // The page says why, and stays.
		case out.err == nil || errors.Is(out.err, ErrNo):
			d.leave(restAfterAnswer)
		default:
			d.leave(restAfterTaken)
		}
		return out.secrets, out.err
	}
}

// safe asks the window whether it may ask for a secret now. When it may not, the page says why.
func (d *Desk) safe(ctx context.Context) error {
	err := d.shower.Safe(ctx)
	if err == nil {
		return nil
	}
	if over := d.over(ctx); over != nil {
		return over
	}
	if errors.Is(err, ErrClosed) {
		return err
	}
	d.mu.Lock()
	d.stopPage(err)
	d.mu.Unlock()
	_ = d.shower.Show(ctx)
	return fmt.Errorf("%w: %w", ErrUnsafe, err)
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
	defer d.leave(restAfterAnswer)
	p = p.clone()
	note := ""
	for range NameTries {
		out := d.ask(ctx, func() { d.open, d.plan, d.note = aPlan, p, note })
		if out.err != nil {
			return out.err
		}
		if entry := strings.TrimSpace(out.name); entry == p.typed() {
			if err := unchanged(ctx, p.Digest, p.Again); err != nil {
				return err
			}
			// Reading the plan takes time. A window that was closed meanwhile is a no.
			if err := d.over(ctx); err != nil {
				return err
			}
			if p.Typed != nil {
				p.Typed(entry)
			}
			return nil
		}
		note = "This is not what the page asks for. Type it as it is written here. Nothing has started."
	}
	return ErrWrongName
}

// Begin asks whether a step that signs nothing may start, and returns nil when the person pressed the button. For a step
// with a digest it is as strict as [Desk.Confirm]. The caller says that the step signs nothing; the desk cannot know it.
func (d *Desk) Begin(ctx context.Context, s Step) error {
	if err := s.check(); err != nil {
		return err
	}
	if !d.asking.TryLock() {
		return ErrBusy
	}
	defer d.asking.Unlock()
	if err := d.over(ctx); err != nil {
		return err
	}
	defer d.leave(restAfterAnswer)
	s.Lines = slices.Clone(s.Lines)
	if out := d.ask(ctx, func() { d.open, d.step = aStep, s }); out.err != nil {
		return out.err
	}
	if s.Again != nil {
		if err := unchanged(ctx, s.Digest, s.Again); err != nil {
			return err
		}
	}
	return d.over(ctx)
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
		for _, secret := range out.secrets {
			clear(secret)
		}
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
	d.wipe()
	d.open, d.form, d.plan, d.step = nothing, form{}, Plan{}, Step{}
	d.note, d.why, d.number, d.rest = "", "", "", 0
}

func (d *Desk) wipe() {
	for i := range d.entries {
		d.entries[i].wipe()
	}
}

// Unsafe takes the fields for secrets away when they are there: the question ends with an [ErrUnsafe], and the page says
// why. A plan and a step stay, because their answer is no secret. The caller shows the page again when Unsafe returns true.
func (d *Desk) Unsafe(why error) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.open != aForm {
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
// false for one that does not count. It keeps no part of text. AT is the place of a field on the page, from 0.
//
//	add AT HEX    the person typed or pasted these characters (UTF-8, in hexadecimal digits)
//	back AT       the last character goes
//	clear AT      everything typed there goes
//	done N ...    the entries are ready, and the page counted N characters in each field
//	yes HEX       the person typed this name and pressed the button
//	go            the person pressed the button of a step
//	no            the person said no
//	leave         the person has read why there is no field
//	rest          the question has ended, and no key was pressed for a while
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
	case d.open == nothing: // Only the quiet page after a question has a number.
		if word != "rest" {
			return false, false
		}
		d.clean()
		return true, true
	case d.open == aStop:
		if word != "leave" {
			return false, false
		}
		d.clean()
		if d.held == 0 {
			d.rest = restAfterAnswer
		}
		return true, true
	case word == "no":
		d.finish(outcome{err: ErrNo})
		return false, true
	case d.open == aPlan && word == "yes":
		return false, d.yes(value)
	case d.open == aStep && word == "go":
		d.finish(outcome{})
		return false, true
	case d.open == aForm && word == "done":
		return false, d.done(value)
	case d.open == aForm:
		return false, d.edit(word, value)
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

// edit changes what is typed in one field.
func (d *Desk) edit(word string, value []byte) bool {
	place, text, _ := bytes.Cut(value, []byte(" "))
	at, err := strconv.Atoi(string(place))
	if err != nil || at < 0 || at >= len(d.form.fields) {
		return false
	}
	e := &d.entries[at]
	switch word {
	case "add":
		return d.add(e, text)
	case "back":
		_, last := utf8.DecodeLastRune(e.text())
		clear(e.text()[e.size-min(last, e.size):])
		e.size -= min(last, e.size)
		return true
	case "clear":
		e.wipe()
		return true
	}
	return false
}

// add puts characters at the end of an entry. An entry that cannot be right ends a question whose caller judges. The page
// that judges by itself waits until the person is ready: a page that is loaded anew while somebody types takes the rest of
// the keys for a new entry.
func (d *Desk) add(e *entry, value []byte) bool {
	judges := d.form.judge != nil
	if e.over {
		return true
	}
	more := hex.DecodedLen(len(value))
	if more > MaxSecret-e.size {
		if judges {
			e.wipe()
			e.over = true
		} else {
			d.finish(outcome{err: ErrTooLong})
		}
		return true
	}
	into := e.typed.Bytes()[e.size : e.size+more]
	if _, err := hex.Decode(into, value); err != nil || !utf8.Valid(into) {
		clear(into)
		return false
	}
	for left := into; len(left) > 0 && !judges; {
		r, n := utf8.DecodeRune(left)
		if unicode.IsControl(r) {
			d.finish(outcome{err: ErrCharacter})
			return true
		}
		left = left[n:]
	}
	e.size += more
	return true
}

// done takes the entries when the page counted the same characters as the program. What the form refuses never leaves the
// locked memory.
func (d *Desk) done(value []byte) bool {
	counted := strings.Split(string(value), " ")
	fields := d.form.fields
	if len(counted) != len(fields) {
		return false
	}
	entries, problems, bad := make([][]byte, len(fields)), make([]string, len(fields)), false
	for i, f := range fields {
		e := &d.entries[i]
		n, err := strconv.Atoi(counted[i])
		if err != nil || n == 0 && f.none != "" {
			return false
		}
		entries[i] = e.text()
		switch {
		case e.over:
			problems[i], bad = f.long, true
		case utf8.RuneCount(e.text()) != n:
			problems[i], bad = d.form.lost, true
		}
	}
	switch {
	case bad && d.form.judge == nil:
		d.finish(outcome{err: ErrLost})
		return true
	case !bad && d.form.judge != nil:
		problems = d.form.judge(entries)
		bad = problems != nil
	}
	if bad {
		d.finish(outcome{problems: problems})
		return true
	}
	secrets := make([][]byte, d.form.give)
	for i := range secrets {
		secrets[i] = append(make([]byte, 0, len(entries[i])), entries[i]...)
	}
	d.finish(outcome{secrets: secrets})
	return true
}
