// Package goalterm is the front of a goal at a terminal (records 0018 and 0022): `ritueel keys make gpg`. It shows the
// result, the plan and the steps, and asks one thing at a time.
//
// It has no rule about keys and builds no request, plan or signature. The goal is that of package app, which the app page
// drives too: this package reads the same states, sends the same acts and answers the same questions, in plain text. The
// yes to each plan is that of the command line, the first eight characters of its digest.
//
// Only the goal "your own GPG key on cards, with an old key" is built, as in package app. It takes test cards only, and
// there is no way to change that here.
package goalterm

import (
	"context"
	"errors"
	"io"
	"slices"
	"strconv"
	"sync"
	"time"

	"ritueel.id/ritueel/internal/app"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/owners"
	"ritueel.id/ritueel/internal/prompt"
	"ritueel.id/ritueel/internal/window"
)

// Computer is what a goal needs of the computer. Every member is required unless it says otherwise. Only the program
// itself sets the real ones, and a test sets made-up ones.
type Computer struct {
	Readers app.Readers
	// Places are the folders and files of the computer, as the app has them.
	Places app.Places
	// Keeper gives the list of owners, the names of the cards and the unfinished plan of the home folder, and holds them
	// for this run until release is called. fault hears what could not be read and does not stop the goal.
	Keeper func(home string, now func() time.Time, fault func(error)) (keeper app.Keeper, release func(), err error)
	// Fault says in one line that something went wrong, without a path or a serial number. nil says nothing.
	Fault func(error) string
}

// Setup is what the command line hands over.
type Setup struct {
	Computer *Computer
	Home     string
	// Env is the program for the records of the ceremonies, and Change judges the keys that day-to-day cards make.
	Env    ceremony.Env
	Change ceremony.ChangeInputs
	Now    func() time.Time
	// Terminal asks the secrets, and In gives every other line that the person types. Both are the same terminal.
	Terminal prompt.Terminal
	In       io.Reader
	// Person gets the questions and the plans, and Out the last lines of each ceremony.
	Person, Out io.Writer
	// Place is where the main key shall live, "" to ask.
	Place guide.Place
}

// Done is a goal that was reached.
type Done struct {
	// Same are the present commands that do the same, one a line, and Notes what a person has to know to use them.
	Same, Notes []string
}

// ErrStopped is a goal that the person stopped. What was done stays, and the same command goes on.
var ErrStopped = errors.New("you stopped before the end; what was done stays, and ritueel keys make gpg goes on from there")

// ErrNoStart is a goal that the person did not start, or that ended before anything was kept.
var ErrNoStart = errors.New("nothing was started")

var errRead = errors.New("ritueel cannot read your keys. Run \"ritueel status\", which says what is wrong")

// NotBuilt is an answer for which the goal is not built.
type NotBuilt struct{ Msg string }

func (e *NotBuilt) Error() string { return e.Msg }

const testOnly = "This version makes test keys on test cards only. The name of your old key must end with (TEST ONLY)."

// MakeGPG leads a person to their own GPG key.
func MakeGPG(ctx context.Context, s Setup) (Done, error) {
	src, err := prompt.NewSource(s.Terminal)
	if err != nil {
		return Done{}, err
	}
	c := &console{src: src, in: s.In, out: s.Person}
	w := &walker{c: c}
	fault := func(err error) {
		if s.Computer.Fault != nil && ctx.Err() == nil {
			c.say("ritueel: %s", s.Computer.Fault(err))
		}
	}
	keeper, release, err := s.Computer.Keeper(s.Home, s.Now, fault)
	if err != nil {
		return Done{}, err
	}
	defer release()
	sitting, err := app.New(ctx, app.Config{
		Window: c, Keeper: keeper, Places: s.Computer.Places, Readers: s.Computer.Readers, Change: s.Change, Now: s.Now, Env: s.Env,
		Typed: func() (io.Reader, *ceremony.Console) { return typed{c}, ceremony.NewConsole(s.Person, s.Out) },
		Ran:   w.ran, Fault: fault,
	})
	if errors.Is(err, owners.ErrNewer) {
		return Done{}, owners.ErrNewer
	}
	if err != nil {
		return Done{}, errRead
	}
	w.s = sitting

	ctx, cancel := context.WithCancel(ctx)
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		_ = sitting.Watch(ctx)
	}()
	defer func() {
		cancel()
		sitting.Settle() // the goal writes the bundle until it has ended
		<-watched
	}()

	c.say("%s", testOnly)
	_, first, err := sitting.View(ctx, 0)
	if err != nil {
		return Done{}, err
	}
	if v := first.(app.View); v.Goal != nil {
		c.say("\nYou have a goal that is not finished: %s.", v.Goal.Title)
		w.resumed = true
	} else if err := w.start(ctx, s.Place); err != nil {
		return Done{}, err
	}
	return w.walk(ctx)
}

// number asks for one of the numbers from 1 to n.
func (w *walker) number(n int) (int, error) {
	for range tries {
		w.c.say("Type a number from 1 to %d and press Enter.", n)
		line, err := w.c.line()
		if err != nil {
			return 0, ErrNoStart
		}
		if i, err := strconv.Atoi(line); err == nil && i >= 1 && i <= n {
			return i, nil
		}
	}
	return 0, ErrNoStart
}

// questions are the words of the questions of the goal, from the one list.
func questions() map[guide.QuestionID]guide.Question {
	out := map[guide.QuestionID]guide.Question{}
	goal, _ := guide.GoalOf(guide.GoalMakeGPG)
	for _, q := range goal.Questions(guide.KeyGPG) {
		out[q.ID] = q
	}
	return out
}

// start asks what the command line did not say, shows the result and the plan, and starts the goal on the word of the
// person.
func (w *walker) start(ctx context.Context, place guide.Place) error {
	ask := questions()
	if place == "" {
		q := ask[guide.AskPlace]
		w.c.say("\n%s", q.Text)
		for i, choice := range q.Choices {
			w.c.say("  %d. %s. %s", i+1, choice.Title, choice.Summary)
		}
		i, err := w.number(len(q.Choices))
		if err != nil {
			return err
		}
		place = guide.Place(q.Choices[i-1].ID)
	}
	if place != guide.PlaceCards {
		return &NotBuilt{Msg: "ritueel keys make gpg is built with the main key on two cards only: --place cards"}
	}
	w.c.say("\n%s Type yes or no.", ask[guide.AskOldKey].Text)
	switch line, err := w.c.line(); {
	case err != nil || (line != "yes" && line != "no"):
		return ErrNoStart
	case line == "no":
		return &NotBuilt{Msg: "ritueel keys make gpg is not built for a first key without an old one; nothing was written"}
	}
	w.c.say("\n%s", ask[guide.AskDailyCards].Text)
	days, err := w.number(ask[guide.AskDailyCards].Max)
	if err != nil {
		return err
	}
	wish, err := window.NewMessage(`{"way":"gpg","place":"cards","days":` + strconv.Itoa(days) + `,"old":true,"cloudSign":false}`)
	if err != nil {
		return err
	}
	out, err := w.s.Preview(ctx, wish)
	if err != nil {
		return err
	}
	p, ok := out.(app.Preview)
	if !ok || !p.Plan.CanStart {
		return ErrNoStart
	}
	w.plan(p)
	w.c.say("\nPress Enter to start, or type stop.")
	if line, err := w.c.line(); err != nil || line != "" {
		return ErrNoStart
	}
	return w.act(ctx, `{"do":"start","want":{"way":"gpg","place":"cards","days":`+strconv.Itoa(days)+`,"old":true,"cloudSign":false}}`)
}

// plan shows the result and the plan.
func (w *walker) plan(p app.Preview) {
	w.c.say("\nYou will have:")
	for _, h := range p.Have {
		w.c.say("  %s: %s", h.Thing.Name, h.Text)
	}
	w.c.say("%s", p.Also)
	w.c.say("\nThe plan, about %d minutes:", p.Plan.Minutes)
	for _, r := range p.Plan.Rows {
		w.c.say("  %s. %s %s", r.Title, r.Does, r.Needs)
	}
	w.c.say("\nHave ready: %s", p.Plan.Ready)
	w.c.say("%s", p.Plan.Who)
	w.c.say("Each plan that signs is shown before it runs, and you type the first eight characters of its digest.")
	w.c.say("ritueel does not publish your keys here. You do that yourself at the end: ritueel keys publish")
}

func (w *walker) act(ctx context.Context, text string) error {
	m, err := window.NewMessage(text)
	if err != nil {
		return err
	}
	// the number of the state at the act: the answer to it is a later one
	before, _, err := w.s.View(ctx, 0)
	if err != nil {
		return err
	}
	switch err := w.s.Act(ctx, m); {
	case err == nil:
		w.acted = before
	case !errors.Is(err, window.ErrNotNow):
		return err
	}
	// an act that comes too late is nothing: the next state says what is wanted now
	return nil
}

// ran keeps what ran, for the line "Same as". It is called on the goroutine of the goal.
func (w *walker) ran(r app.Ran) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.done = append(w.done, r)
}

func (w *walker) runs() []app.Ran {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.done)
}

// walker follows the states of the goal and does with the person what each one asks for.
type walker struct {
	s       *app.Sitting
	c       *console
	resumed bool
	// acted is the number of the state at the last act that was taken.
	acted int64

	mu   sync.Mutex
	done []app.Ran

	// shown is the last line about cards, and step the last step that was named.
	shown string
	step  int
}
