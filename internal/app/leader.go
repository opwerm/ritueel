package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"

	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/window/question"
)

// Leader is what a goal does its steps with. One Leader is one try: it is made when the goal starts or goes on, and holds what lives
// only until the goal ends or stops, the passphrase of the owner among it.
type Leader struct {
	s *Sitting
	// rest is what the page shows of the step when the goal stopped in the middle of it.
	rest Now
	// noKey is true when the run that just stopped made no signing key in AWS KMS, and settings when its settings can be why.
	noKey, settings bool
	// left is what stays to do after the goal.
	left []Left
	// placed are the cards whose place the person was asked about: what an earlier goal said of it holds no more.
	placed []string
	// pass is the one passphrase of the owner, nil until it was typed.
	pass []byte
	old  *oldKey
	// places are the two folders for files, once the person said yes to them.
	places []Spot
	// chosen are the places that the person chose themselves, by their number, in place of those of the computer.
	chosen [2]*choice
	// choosing is the page that chooses, while it stands in front of the step.
	choosing *ChooseView
	// known are the cards whose PIN the person set or typed in this try.
	known map[string]bool
}

// errOtherSteps says that the answer of the person gave the goal other steps.
var errOtherSteps = errors.New("app: the goal has other steps now")

// wipe clears every secret.
func (l *Leader) wipe() {
	clear(l.pass)
	l.pass = nil
	l.forgetOldKey()
}

// lead does the steps that are not done, one after the other.
func (l *Leader) lead(ctx context.Context) error {
	if err := l.s.look(ctx); err != nil {
		return err
	}
	f := l.Facts()
	if j, ok := l.s.job.(seer); ok {
		l.s.mu.Lock()
		j.see(l.s.sight())
		l.s.mu.Unlock()
	}
	out := l.s.job.Outline(f)
	if len(out.Steps) == 0 { // without this the goal would be done with nothing done
		if err := l.Say(ctx, stuckTitle, stuckWords); err != nil {
			return err
		}
		return errHalt
	}
	first := min(out.first(f), len(out.Steps)-1)
	l.s.update(func() { l.s.goal = out.view(l.s.kind.ID(), first) })
	if !out.Later && len(f.Sealed) > 0 {
		if err := l.open(ctx, f); err != nil {
			return err
		}
	}
	for i := first; i < len(out.Steps); i++ {
		l.s.update(func() {
			l.s.goal.At, l.s.goal.Now = i, Now{Phase: PhaseWork} // until the step says what it wants
		})
		if err := out.Steps[i].Do(ctx, l); errors.Is(err, errNoEarlierKey) || errors.Is(err, errOtherSteps) {
			return l.lead(ctx) // the job has other steps now
		} else if err != nil {
			return err
		}
		if err := l.s.look(ctx); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// Facts are what stands on the disk since the last step.
func (l *Leader) Facts() *Facts {
	l.s.mu.Lock()
	defer l.s.mu.Unlock()
	return l.s.facts
}

// Show changes the state of the step of now.
func (l *Leader) Show(now Now) { l.s.update(func() { l.s.goal.Now = now }) }

// Change replaces the step of now for the page, when only the plan of a ceremony knows a number of it.
func (l *Leader) Change(step Step) {
	l.s.update(func() {
		l.s.goal.Steps = slices.Clone(l.s.goal.Steps)
		l.s.goal.Steps[l.s.goal.At] = step
	})
}

// Until waits for the person or for the cards. look gives the state to show and the acts that the person can do in it; it is asked
// again after every change of the cards. Until returns no act when look says that nothing is waited for any more.
func (l *Leader) Until(ctx context.Context, look func() (now Now, takes []string, done bool)) (*act, error) {
	s := l.s
	for {
		s.mu.Lock()
		moved := s.moved
		s.mu.Unlock()
		now, takes, done := look()
		if done {
			return nil, ctx.Err()
		}
		w := &waiter{takes: takes, got: make(chan act, 1)}
		s.update(func() { s.goal.Now, s.wait, s.choose = now, w, l.choosing })
		var err error
		select {
		case <-moved:
		case a := <-w.got:
			return &a, nil
		case <-ctx.Done():
			err = ctx.Err()
		}
		s.mu.Lock()
		if s.wait == w {
			s.wait = nil
		}
		s.mu.Unlock()
		if err != nil {
			return nil, err
		}
		select {
		case a := <-w.got: // it came together with the card
			return &a, nil
		default:
		}
	}
}

// Form shows a state that no card changes, until one of the acts comes.
func (l *Leader) Form(ctx context.Context, now Now, takes ...string) (*act, error) {
	return l.Until(ctx, func() (Now, []string, bool) { return now, takes, false })
}

const readButton = "I have read this"

// Say tells the person something that has no place on the app page, and waits until it was read.
func (l *Leader) Say(ctx context.Context, title string, lines ...string) error {
	err := l.s.cfg.Window.Begin(ctx, question.Step{Title: title, Lines: lines, Button: readButton})
	_, err = said(ctx, err)
	return err
}

// said is the answer of a question: a no is no error of the step, but the question is asked again when the person wants it.
func said(ctx context.Context, err error) (yes bool, _ error) {
	switch {
	case ctx.Err() != nil:
		return false, ctx.Err()
	case errors.Is(err, question.ErrNo) && !errors.Is(err, question.ErrClosed):
		return false, nil
	}
	return err == nil, err
}

const passphraseSentence = "Write it on paper. Without it nobody can open these files, and ritueel cannot help. " +
	"Keep the passphrase and the root cards in different places: both together can set a new PIN."

// ChoosePassphrase asks for the one passphrase of the owner. It is the step "passphrase".
func (l *Leader) ChoosePassphrase(ctx context.Context) error {
	for {
		if _, err := l.Form(ctx, Now{Phase: PhaseForm, Ask: &Ask{Kind: AskNewPassphrase, Shortest: software.MinPassphraseChars}}, asks(AskNewPassphrase)); err != nil {
			return err
		}
		pass, err := l.s.cfg.Window.Choose(ctx, question.Choice{What: question.Passphrase, Title: "Choose one passphrase for ritueel",
			Lines: []string{"It locks the secrets of your cards and the backup of the key for your mail.", passphraseSentence}})
		if yes, err := said(ctx, err); err != nil {
			return err
		} else if yes {
			l.pass = pass
			return nil
		}
	}
}

// lockedBundle are the facts of the bundle whose locked files the passphrase of the owner opens, for work in the bundle of f. That is
// f itself, with one exception: a certificate root on the cards of the person's GPG key. Those cards were adopted by the bundle of the
// key, and the root got their secrets in an answer that no passphrase opens. So the bundle of the key is found by these cards. An older
// copy of it, or a folder of somebody else, can hold the same cards: the one whose published and standby cards are those of the root
// comes first, and of two such the one with more records.
func lockedBundle(ctx context.Context, f *Facts) *Facts {
	if len(f.Sealed) > 0 || f.Root == nil || f.Root.Cloud {
		return f
	}
	best, most, records := f, -1, 0
	for _, o := range f.Book.Owners {
		for _, dir := range o.Bundles {
			if dir == f.Dir {
				continue
			}
			other, err := readFacts(ctx, f.Book, dir)
			if err != nil || other.Root != nil || len(other.Sealed) == 0 {
				continue
			}
			shared, main := false, 0
			for name, c := range f.Cards {
				there := other.nameOf(c.Serial)
				if c.Serial == 0 || there == "" {
					continue
				}
				shared = true
				if f.endedKey(name) == "" && (there == other.Published || there == other.Standby) {
					main++
				}
			}
			past, _ := os.ReadDir(filepath.Join(dir, "history"))
			if shared && (main > most || main == most && len(past) > records) {
				best, most, records = other, main, len(past)
			}
		}
	}
	return best
}

// open asks for the passphrase of the owner when a file is locked with it already, and tries it on that file. Which bundle holds
// that file, [lockedBundle] says.
func (l *Leader) open(ctx context.Context, f *Facts) error {
	if l.pass != nil {
		return nil
	}
	lines := []string{"It opens the secrets of your cards. ritueel keeps it until this plan ends or stops."}
	dir := f.Dir
	if f = lockedBundle(ctx, f); len(f.Sealed) == 0 {
		return nil
	}
	if f.Dir != dir {
		lines = append(lines, "It is the passphrase of this folder: "+f.Dir)
	}
	sealed := f.Sealed[0]
	data, err := os.ReadFile(filepath.Join(f.Dir, filepath.FromSlash(sealed.Path)))
	if err != nil {
		return errors.New("app: a locked file of the bundle cannot be read")
	}
	open := software.OpenCardSecrets
	if sealed.PIV {
		open = software.OpenPIVCardSecrets
	}
	note := ""
	for {
		pass, err := l.s.cfg.Window.Secret(ctx, question.Secret{Title: "Type your passphrase for ritueel", Label: "Passphrase", Note: note, Lines: lines})
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		secrets, err := open(pass, data, func(*software.CardSecrets) error { return nil })
		if err == nil {
			secrets.Wipe()
			l.pass = pass
			return nil
		}
		clear(pass)
		note = "This passphrase does not open the file."
	}
}

// passphrase is a copy of the passphrase of the owner, for a run that wipes what it gets.
func (l *Leader) passphrase() ([]byte, error) {
	if l.pass == nil {
		return nil, errors.New("app: a step needs the passphrase before it was typed")
	}
	return slices.Clone(l.pass), nil
}
