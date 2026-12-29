package question

import (
	"context"
	"errors"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/prompt"
)

// asTerminal is the desk as the terminal of package prompt. It shows that the prompts of the engine, with their words and
// their rules, need nothing of the window that it does not have.
type asTerminal struct {
	desk *Desk
	ctx  context.Context
	said string
	gone bool
}

func (a *asTerminal) IsTerminal() bool { return true }
func (a *asTerminal) Write(text string) error {
	a.said += text
	return nil
}

func (a *asTerminal) Hide(ctx context.Context) (prompt.Hidden, error) {
	a.ctx, a.said = ctx, ""
	return a, nil
}

func (a *asTerminal) ReadLine() ([]byte, error) {
	lines := strings.Split(strings.TrimSpace(a.said), "\n")
	a.said = ""
	secret, err := a.desk.Secret(a.ctx, Secret{Title: lines[len(lines)-1], Lines: lines[:len(lines)-1], Label: "Passphrase"})
	if errors.Is(err, ErrNo) {
		a.gone = true
		return nil, prompt.ErrInterrupted
	}
	return secret, err
}

func (a *asTerminal) Restore() error    { return nil }
func (a *asTerminal) Interrupted() bool { return a.gone }

func TestThePromptsOfTheEngineRunOnTheDesk(t *testing.T) {
	d, s := newScreen(t)
	source, err := prompt.NewSource(&asTerminal{desk: d})
	if err != nil {
		t.Fatal(err)
	}
	const passphrase = "example words that nobody uses"
	ask := func(role software.Role) <-chan ended {
		out := make(chan ended, 1)
		go func() {
			secret, err := source.Passphrase(t.Context(), software.Purpose{Role: role, Label: "A"})
			out <- ended{string(secret), err}
		}()
		return out
	}
	end := ask(software.Choose)
	for range 2 {
		number := take(t, s.shown)
		d.say(number, add(passphrase))
		d.say(number, "done 30")
	}
	if got := take(t, end); got.err != nil || got.text != passphrase {
		t.Errorf("the new passphrase is %q, %v", got.text, got.err)
	}
	end = ask(software.KeyFile)
	d.say(take(t, s.shown), "no")
	if got := take(t, end); !errors.Is(got.err, prompt.ErrInterrupted) {
		t.Errorf("the no gave %v", got.err)
	}
}
