//go:build linux || darwin

package cli_test

import (
	"bytes"
	"context"
	"strconv"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/cli"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
	"ritueel.id/ritueel/internal/prompt"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
)

// ritueel cards check-pin, with made-up cards and a made-up terminal. No device is listed or opened.

const (
	cpPIN   = "zq7xw4"
	cpWrong = "nv3km8"
)

// cpTerminal is a person at a terminal who types one line for each question.
type cpTerminal struct {
	lines   []string
	before  func() // runs at the question, before the line is read
	written strings.Builder
}

func (t *cpTerminal) IsTerminal() bool        { return true }
func (t *cpTerminal) Write(text string) error { t.written.WriteString(text); return nil }
func (t *cpTerminal) Hide(context.Context) (prompt.Hidden, error) {
	return t, nil
}
func (t *cpTerminal) Restore() error    { return nil }
func (t *cpTerminal) Interrupted() bool { return false }

func (t *cpTerminal) ReadLine() ([]byte, error) {
	if t.before != nil {
		t.before()
	}
	if len(t.lines) == 0 {
		return nil, prompt.ErrNoEntry
	}
	line := t.lines[0]
	t.lines = t.lines[1:]
	return []byte(line), nil
}

type cpRig struct {
	t    *testing.T
	dir  string
	card *rootcardtest.Card // the card that is plugged in, nil for none
}

func cpNew(t *testing.T) *cpRig {
	t.Helper()
	t.Chdir(t.TempDir())
	serial, err := strconv.ParseUint(severaltest.Serial, 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	return &cpRig{t: t, dir: ovGPG(t, "gpg").Dir, card: rootcardtest.New(t, rootcardtest.Options{Serial: uint32(serial),
		PIN: cpPIN, PUK: "13572468", ManagementKey: []byte("old management key 24 by"), ManagementKeyTouch: true})}
}

func (r *cpRig) open(ctx context.Context, serial uint32, row int) (ceremony.PINCheckCard, error) {
	if r.card == nil {
		return nil, rootcard.ErrNoCard
	}
	o := r.card.Options(rootcard.JobCheckPIN)
	o.Serial, o.Row = serial, row
	c, err := rootcard.Open(ctx, o)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// check runs the command for a card, with the lines that the person types.
func (r *cpRig) check(card string, term *cpTerminal) (cli.ExitCode, string) {
	r.t.Helper()
	before := ovTree(r.t, r.dir)
	var out, errOut bytes.Buffer
	code := cli.Run(context.Background(), []string{"--dir", r.dir, "cards", "check-pin", card}, cli.Env{
		Stdout: &out, Stderr: &errOut, Terminal: term, PINCheckOpener: r.open,
		Harden: func(func(error)) error { return nil },
	})
	all := out.String() + errOut.String()
	for _, pin := range []string{cpPIN, cpWrong} {
		if strings.Contains(all+term.written.String(), pin) {
			r.t.Error("a PIN is shown")
		}
	}
	if ovTree(r.t, r.dir) != before {
		r.t.Error("the bundle changed")
	}
	return code, all
}

func (r *cpRig) tries() int { return r.card.State().PIN.TriesLeft }

func (r *cpRig) want(code, wantCode cli.ExitCode, text string, parts ...string) {
	r.t.Helper()
	if code != wantCode {
		r.t.Errorf("exit code %d, want %d: %s", int(code), int(wantCode), text)
	}
	for _, part := range parts {
		if !strings.Contains(text, part) {
			r.t.Errorf("no %q in: %s", part, text)
		}
	}
}

func TestCheckPINByTheTriesOfACard(t *testing.T) {
	r := cpNew(t)
	term := &cpTerminal{lines: []string{cpWrong}}
	code, text := r.check("root-a", term)
	r.want(code, cli.ExitBackend, text, "did not take the PIN", "Tries left: 2")

	term = &cpTerminal{lines: []string{cpPIN}}
	code, text = r.check("root-a", term)
	r.want(code, cli.ExitOK, text, "took the PIN", "Nothing else was done")
	for _, part := range []string{"root-a", "2 tries are left", "Look at your note first", "A wrong PIN leaves 1", "stops with this card"} {
		if !strings.Contains(term.written.String(), part) {
			t.Errorf("the question has no %q: %s", part, term.written.String())
		}
	}
	if r.tries() != 3 {
		t.Errorf("%d tries", r.tries())
	}

	for range 2 {
		code, text = r.check("root-a", &cpTerminal{lines: []string{cpWrong}})
	}
	r.want(code, cli.ExitBackend, text, "One try left. Stop and look up the PIN", "sends no PIN")
	term = &cpTerminal{lines: []string{cpPIN}}
	code, text = r.check("root-a", term)
	r.want(code, cli.ExitBackend, text, "one try left. Stop and look up the PIN", "no PIN was sent")
	if r.tries() != 1 || term.written.Len() != 0 {
		t.Errorf("a card with one try: %d tries, asked %q", r.tries(), term.written.String())
	}

	r.card.SpendPIN(0)
	code, text = r.check("root-a", term)
	r.want(code, cli.ExitBackend, text, "root-a is locked", "keys are still on it", "ritueel cards unlock root-a", "Do not reset", "no PIN was sent")
}

func TestCheckPINSendsNothingToAnotherCardOrNone(t *testing.T) {
	r := cpNew(t)
	term := &cpTerminal{lines: []string{cpPIN}}
	// root-b is asked for, and another card stands in the port
	code, text := r.check("root-b", term)
	r.want(code, cli.ExitRefused, text, "root-b", "was not found", "no PIN was sent")
	if r.tries() != 3 || term.written.Len() != 0 {
		t.Error("another card was asked for its PIN")
	}
	r.card = nil
	code, text = r.check("root-a", term)
	r.want(code, cli.ExitRefused, text, "was not found")
}

func TestCheckPINOfACardPulledOutAtTheQuestion(t *testing.T) {
	r := cpNew(t)
	term := &cpTerminal{lines: []string{cpWrong}}
	term.before = func() { r.card.PullBefore(rootcardtest.Point{Command: rootcardtest.AnyCommand}) }
	code, text := r.check("root-a", term)
	r.want(code, cli.ExitFailure, text, "root-a")
	r.card.Insert()
	if r.tries() != 3 {
		t.Errorf("%d tries", r.tries())
	}
}

func TestCheckPINUsage(t *testing.T) {
	r := cpNew(t)
	for _, card := range []string{"day-a", "nobody"} {
		term := &cpTerminal{lines: []string{cpPIN}}
		code, text := r.check(card, term)
		r.want(code, cli.ExitUsage, text, "no root card has the name")
		if term.written.Len() != 0 {
			t.Error("a PIN was asked")
		}
	}
	var out bytes.Buffer
	harden := func(func(error)) error { return nil }
	for _, args := range [][]string{{"cards", "check-pin"}, {"cards", "check-pin", "root-a", "root-b"}} {
		if code := cli.Run(context.Background(), args, cli.Env{Stdout: &out, Stderr: &out, Harden: harden}); code != cli.ExitUsage {
			t.Errorf("%q: %d", args, int(code))
		}
	}
	out.Reset()
	code := cli.Run(context.Background(), []string{"--dir", r.dir, "cards", "check-pin", "root-a"},
		cli.Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &out, Harden: harden, PINCheckOpener: r.open})
	r.want(code, cli.ExitUsage, out.String(), "terminal")
}
