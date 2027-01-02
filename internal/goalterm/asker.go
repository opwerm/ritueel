package goalterm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/prompt"
	"ritueel.id/ritueel/internal/window"
	"ritueel.id/ritueel/internal/window/question"
)

// The lengths of the PINs, as the question page of the window has them.
const (
	shortestPIN    = 6
	longestRootPIN = 8
	longestGPGPIN  = 127
)

// tries is how often a new entry that breaks a rule is asked for again. No card is asked in between, so no try is spent.
const tries = 3

// console is the person at the terminal. It is the window of package app: each question of the goal is asked in plain
// text, one at a time, and no secret is shown.
type console struct {
	src *prompt.Source
	in  io.Reader
	out io.Writer

	// mu guards open and done, which say to the walker whether a question is open and how many were asked.
	mu   sync.Mutex
	open bool
	done int
	// halted is true once the goal said that it cannot go on.
	halted bool
	// stopped is true once the person typed stop to a question of the goal: the walker stops the goal then.
	stopped bool

	// The console owns what is typed: one read at a time, and a line goes to one taker. A line can be wanted by two at
	// once, because the list of new cards waits for a line and for the cards, and a question of the goal can open
	// meanwhile. The question goes first. reading is true while a read runs, got is a line that nobody took yet, and ended
	// is true after the end of the input. moved is closed and replaced when one of these or open changes.
	reading, ended bool
	got            *string
	moved          chan struct{}
}

var _ window.Asker = (*console)(nil)

// ask marks a question as open until the returned function is called.
func (c *console) ask() (over func()) {
	c.mu.Lock()
	c.open = true
	c.tell()
	c.mu.Unlock()
	return func() {
		c.mu.Lock()
		c.open = false
		c.done++
		c.tell()
		c.mu.Unlock()
	}
}

// tell wakes everybody who waits for a line. The caller holds the lock.
func (c *console) tell() {
	if c.moved != nil {
		close(c.moved)
		c.moved = nil
	}
}

// wantsStop reports whether the person typed stop to a question of the goal, or ended the input.
func (c *console) wantsStop() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stopped || c.ended
}

// state is whether a question is open, how many were asked, and whether the goal said that it cannot go on.
func (c *console) state() (open bool, done int, halted bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.open, c.done, c.halted
}

// say writes one line for the person. What a file or a card holds reaches no terminal raw.
func (c *console) say(format string, a ...any) {
	_, _ = fmt.Fprintln(c.out, printable(fmt.Sprintf(format, a...)))
}

// printable keeps the letters of every language and line breaks, and writes every other character that cannot be seen as
// its number, so that no name in a file can steer the terminal.
func printable(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\n' || (r != utf8.RuneError && unicode.IsPrint(r)) {
			b.WriteRune(r)
			continue
		}
		fmt.Fprintf(&b, "\\u%04x", r)
	}
	return b.String()
}

// errEnd is the end of the input: the person typed Ctrl-D.
var errEnd = errors.New("goalterm: the input ended")

// line gives the walker one line that is no secret.
func (c *console) line() (string, error) { return c.take(context.Background(), false) }

// take gives the next line that the person types. question is true for a question of the goal: while one is open, a line
// goes to it and not to the walker. When ctx ends first, the line that is being typed stays for the next taker.
func (c *console) take(ctx context.Context, question bool) (string, error) {
	for {
		c.mu.Lock()
		if question || !c.open {
			switch {
			case c.stopped:
				c.mu.Unlock()
				return "stop", nil
			case c.got != nil:
				line := *c.got
				c.got = nil
				c.mu.Unlock()
				return line, nil
			case c.ended:
				c.mu.Unlock()
				return "", errEnd
			case !c.reading:
				c.reading = true
				go c.fetch()
			}
		}
		if c.moved == nil {
			c.moved = make(chan struct{})
		}
		moved := c.moved
		c.mu.Unlock()
		select {
		case <-moved:
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
}

// fetch reads one line for take.
func (c *console) fetch() {
	line, err := c.read()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reading = false
	if err != nil {
		c.ended = true
	} else {
		c.got = &line
	}
	c.tell()
}

// pending reports whether a line is being read, or was read and not taken.
func (c *console) pending() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reading || c.got != nil
}

// answer is the line that the person types to a question of the goal. A stop is kept for the walker, which stops the goal.
func (c *console) answer(ctx context.Context) (string, error) {
	line, err := c.take(ctx, true)
	if err == nil && line == "stop" {
		c.mu.Lock()
		c.stopped = true
		c.mu.Unlock()
		return "", question.ErrNo
	}
	if errors.Is(err, errEnd) {
		return "", question.ErrNo
	}
	return line, err
}

// read takes one byte at a time, so that nothing of a line that comes later is taken from the typed yes of a ceremony,
// which reads the same input.
func (c *console) read() (string, error) {
	var b []byte
	one := make([]byte, 1)
	for len(b) < 4096 {
		n, err := c.in.Read(one)
		if n == 1 {
			if one[0] == '\n' {
				return strings.TrimSpace(string(b)), nil
			}
			b = append(b, one[0])
			continue
		}
		if err != nil {
			return "", errEnd
		}
	}
	return "", errEnd
}

// secret asks one line with the echo off. An empty line and Ctrl-D are a no.
func (c *console) secret(ctx context.Context, ask string) ([]byte, error) {
	line, err := c.src.Ask(ctx, printable(ask))
	if errors.Is(err, prompt.ErrNoEntry) || (err == nil && len(line) == 0) {
		return nil, question.ErrNo
	}
	return line, err
}

// Secret implements [window.Asker].
func (c *console) Secret(ctx context.Context, q question.Secret) ([]byte, error) {
	defer c.ask()()
	c.say("\n%s", q.Title)
	for _, l := range q.Lines {
		c.say("%s", l)
	}
	if q.Note != "" {
		c.say("%s", q.Note)
	}
	return c.secret(ctx, q.Label+" (it is not shown): ")
}

// rule says why a new entry cannot be taken, "" when it can.
func rule(what question.What, entry []byte) string {
	shortest, longest, name := software.MinPassphraseChars, question.MaxSecret, "A passphrase"
	switch what {
	case question.RootCardPIN:
		shortest, longest, name = shortestPIN, longestRootPIN, "The PIN of a root card"
	case question.GPGPIN:
		shortest, longest, name = shortestPIN, longestGPGPIN, "A GPG PIN"
	}
	if bytes.ContainsFunc(entry, func(r rune) bool { return !unicode.IsPrint(r) }) || !utf8.Valid(entry) {
		return "It holds a character that cannot be seen, such as a tab."
	}
	if n := utf8.RuneCount(entry); n < shortest || n > longest {
		if longest == question.MaxSecret {
			return fmt.Sprintf("%s has %d characters or more.", name, shortest)
		}
		return fmt.Sprintf("%s has %d to %d characters.", name, shortest, longest)
	}
	return ""
}

// Choose implements [window.Asker]: a new PIN or passphrase, typed twice.
func (c *console) Choose(ctx context.Context, q question.Choice) ([]byte, error) {
	defer c.ask()()
	c.say("\n%s", q.Title)
	for _, l := range q.Lines {
		c.say("%s", l)
	}
	if q.What != question.Passphrase {
		c.say("This is not the PIN that you use for websites.")
		c.say("Go on only if %s is a new card: ritueel writes on it. An empty line is no.", q.Card)
	}
	for range tries {
		first, err := c.secret(ctx, "Type it (it is not shown): ")
		if err != nil {
			return nil, err
		}
		if why := rule(q.What, first); why != "" {
			clear(first)
			c.say("%s", why)
			continue
		}
		second, err := c.secret(ctx, "Type it again: ")
		if err != nil {
			clear(first)
			return nil, err
		}
		same := bytes.Equal(first, second)
		clear(second)
		if same {
			return first, nil
		}
		clear(first)
		c.say("The two entries differ.")
	}
	return nil, question.ErrNo
}

// PINs implements [window.Asker].
func (c *console) PINs(ctx context.Context, q question.PINs) (out [][]byte, err error) {
	defer c.ask()()
	defer func() {
		if err != nil {
			for _, pin := range out {
				clear(pin)
			}
			out = nil
		}
	}()
	c.say("\n%s", q.Title)
	for _, l := range q.Lines {
		c.say("%s", l)
	}
	for _, p := range q.PINs {
		name := "the PIN of the root card " + p.Card
		if p.What == question.GPGPIN {
			name = "the GPG PIN of " + p.Card
		}
		for n := 1; ; n++ {
			pin, err := c.secret(ctx, fmt.Sprintf("Type %s, %d tries left (it is not shown): ", name, p.Tries))
			if err != nil {
				return out, err
			}
			why := rule(p.What, pin)
			if why == "" {
				out = append(out, pin)
				break
			}
			clear(pin)
			c.say("%s No try is spent.", why)
			if n == tries {
				return out, question.ErrNo
			}
		}
	}
	return out, nil
}

// Confirm implements [window.Asker]. The yes to a plan is typed to the ceremony itself, as on the command line. What is
// left for this question is a yes in the middle of a run, such as to two new fingerprints.
func (c *console) Confirm(ctx context.Context, q question.Plan) error {
	defer c.ask()()
	c.say("\n%s", q.Title)
	for _, l := range q.Words {
		c.say("%s", l)
	}
	c.say("Type yes and press Enter. Any other answer is no.")
	line, err := c.answer(ctx)
	if err == nil && line != "yes" {
		return question.ErrNo
	}
	return err
}

// Begin implements [window.Asker]: something to read before the goal goes on.
func (c *console) Begin(ctx context.Context, s question.Step) error {
	defer c.ask()()
	c.mu.Lock()
	c.halted = c.halted || s.Title == haltTitle
	c.mu.Unlock()
	c.say("\n%s", s.Title)
	for _, l := range s.Lines {
		c.say("%s", l)
	}
	c.say("Press Enter to go on, or type stop.")
	_, err := c.answer(ctx)
	return err
}

// haltTitle is the title under which package app says that a goal cannot go on.
const haltTitle = "ritueel cannot do this step"

// Hold implements [window.Asker]. A terminal has nothing to hold.
func (c *console) Hold(ctx context.Context) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return func() {}, nil
}

// typed is the input of the typed yes. It counts as a question, so that the walker asks again when a step comes back.
// A line that the console is reading already is the answer, so it is given from there.
type typed struct {
	c    *console
	rest []byte
}

func (t *typed) Read(p []byte) (int, error) {
	over := t.c.ask()
	defer over()
	if len(t.rest) == 0 && t.c.pending() {
		line, err := t.c.take(context.Background(), true)
		if err != nil {
			return 0, io.EOF
		}
		t.rest = []byte(line + "\n")
	}
	if len(t.rest) > 0 {
		n := copy(p, t.rest)
		t.rest = t.rest[n:]
		return n, nil
	}
	return t.c.in.Read(p)
}
