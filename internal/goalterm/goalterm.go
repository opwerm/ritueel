// Package goalterm is the front of a goal at a terminal (records 0018 and 0022): `ritueel keys make gpg` and `ritueel
// keys make root`. It shows the result, the plan and the steps, and asks one thing at a time.
//
// It has no rule about keys and builds no request, plan or signature. The goals are those of package app, which the app
// page drives too: this package reads the same states, sends the same acts and answers the same questions, in plain text.
// The yes to each plan is that of the command line, the first eight characters of its digest.
//
// Built are the goals "your own GPG key on cards", "a certificate root on two new cards", "a GPG key for your software" and
// "sign an intermediate" (`ritueel keys sign intermediate`), as in package app. They take test cards only, and there is no way to change that here.
package goalterm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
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
	Keeper func(home, settings string, now func() time.Time, fault func(error)) (keeper app.Keeper, release func(), err error)
	// Practice gives the list of practising, which is kept apart from that of Keeper and is used while that one is held.
	// nil cannot practise.
	Practice func(home, settings string, now func() time.Time, fault func(error)) (app.Keeper, error)
	// Fault says in one line that something went wrong, without a path or a serial number. nil says nothing.
	Fault func(error) string
}

// Setup is what the command line hands over.
type Setup struct {
	Computer *Computer
	// Home is the home folder of the person, and Settings the folder of the list of owners.
	Home, Settings string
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
	// Cloud takes the sessions in AWS KMS. The zero value is the real service.
	Cloud app.CloudConnect
}

// Done is a goal that was reached.
type Done struct {
	// Same are the present commands that do the same, one a line, and Notes what a person has to know to use them.
	Same, Notes []string
}

// ErrStopped is a goal that the person stopped. What was done stays, and the same command goes on: the error that is
// returned names it.
var ErrStopped = errors.New("you stopped before the end; what was done stays")

// ErrNoStart is a goal that the person did not start, or that ended before anything was kept.
var ErrNoStart = errors.New("nothing was started")

var errRead = errors.New("ritueel cannot read your keys. Run \"ritueel status\", which says what is wrong")

// NotBuilt is an answer for which the goal is not built.
type NotBuilt struct{ Msg string }

func (e *NotBuilt) Error() string { return e.Msg }

// The goals: making keys, by the way of the keys, which is also the last word of the command, signing with the root, and the
// goals that change keys that are there.
const (
	wayGPG      = "gpg"
	wayRoot     = "root"
	waySoftware = "software"
	waySign     = "sign"
	wayChange   = "change"
	// wayPractise is the way of the command "ritueel practise", until it is known which goal is practised.
	wayPractise = "practise"
)

const (
	testOnlyKeys = "This version makes test keys on test cards only."
	testOnlyGPG  = testOnlyKeys + " The name on your key must end with (TEST ONLY)."
	freshPIN     = "Each new card must still have the PIN it came with. You choose your own during the goal."
	practiceOnly = "This is practice, with test keys on spare cards only. The name on your key must end with (TEST ONLY)."
)

// MakeGPG leads a person to their own GPG key.
func MakeGPG(ctx context.Context, s Setup) (Done, error) {
	return lead(ctx, s, wayGPG, func(ctx context.Context, w *walker, _ app.View) error { return w.start(ctx, s.Place) })
}

// MakeRoot leads a person to their own certificate root.
func MakeRoot(ctx context.Context, s Setup) (Done, error) {
	return lead(ctx, s, wayRoot, func(ctx context.Context, w *walker, _ app.View) error { return w.start(ctx, s.Place) })
}

// MakeSoftware leads a person to a GPG key for their software.
func MakeSoftware(ctx context.Context, s Setup) (Done, error) {
	return lead(ctx, s, waySoftware, func(ctx context.Context, w *walker, v app.View) error { return w.softwareStart(ctx, s.Place, v) })
}

const practiceTitle = "Practice: "

// Practise leads a person through a whole goal with test keys on spare cards. Where they are kept is apart from the real keys.
func Practise(ctx context.Context, s Setup) (Done, error) {
	return lead(ctx, s, wayPractise, func(ctx context.Context, w *walker, _ app.View) error {
		ways := []string{wayGPG, wayRoot}
		i, err := w.pick("What do you want to practise?", []string{"making your own GPG key", "making your own certificate root"})
		if err != nil {
			return err
		}
		w.way = ways[i]
		return w.change(ctx, app.ChangesWant{Goal: wayPractise, Way: w.way})
	})
}

// lead opens what a goal needs, starts one of the way with start, and walks it to its end. A goal that was stopped before is
// gone on with first, whichever it is: the computer keeps one at a time.
func lead(ctx context.Context, s Setup, way string, start func(context.Context, *walker, app.View) error) (Done, error) {
	src, err := prompt.NewSource(s.Terminal)
	if err != nil {
		return Done{}, err
	}
	c := &console{src: src, in: s.In, out: s.Person}
	w := &walker{c: c, way: way}
	fault := func(err error) {
		if s.Computer.Fault != nil && ctx.Err() == nil {
			c.say("ritueel: %s", s.Computer.Fault(err))
		}
	}
	keeper, release, err := s.Computer.Keeper(s.Home, s.Settings, s.Now, fault)
	if err != nil {
		return Done{}, err
	}
	defer release()
	// only the command that practises is given the list of practising: an unfinished practice then stops no other command
	var practice app.Keeper
	if way == wayPractise {
		if s.Computer.Practice == nil {
			return Done{}, &NotBuilt{Msg: "this program cannot practise"}
		}
		if practice, err = s.Computer.Practice(s.Home, s.Settings, s.Now, fault); err != nil {
			return Done{}, err
		}
	}
	sitting, err := app.New(ctx, app.Config{
		Window: c, Keeper: keeper, Practice: practice, Places: s.Computer.Places, Readers: s.Computer.Readers, Change: s.Change, Now: s.Now, Env: s.Env, Cloud: s.Cloud,
		Typed: func() (io.Reader, *ceremony.Console) { return &typed{c: c}, ceremony.NewConsole(s.Person, s.Out) },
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

	_, state, err := sitting.View(ctx, 0)
	if err != nil {
		return Done{}, err
	}
	v := state.(app.View)
	if way == wayPractise {
		if v.Goal != nil && !strings.HasPrefix(v.Goal.Title, practiceTitle) {
			return Done{}, &NotBuilt{Msg: "You have a goal that is not finished: " + v.Goal.Title + ". Finish it first, then practise."}
		}
		w.practising = true
	}
	if v.Goal != nil {
		w.way = wayOf(v.Goal)
	}
	switch w.way {
	case wayPractise:
		c.say("%s", practiceOnly)
		c.say("%s", freshPIN)
	case waySign:
		c.say("%s", testOnlySign)
	case wayChange:
		c.say("%s", testCardsOnly)
	case wayGPG:
		c.say("%s", testOnlyGPG)
		c.say("%s", freshPIN)
	default:
		if placeIsCloud(s.Place, v.Goal) {
			c.say("%s", testOnlyCloud)
			break
		}
		c.say("%s", testOnlyKeys)
		c.say("%s", freshPIN)
	}
	if v.Goal != nil {
		c.say("\nYou have a goal that is not finished: %s.", v.Goal.Title)
		w.resumed = true
	} else if err := start(ctx, w, v); err != nil {
		return Done{}, err
	}
	done, err := w.walk(ctx)
	if errors.Is(err, ErrStopped) {
		// a change has no command of its own here: the one that was typed goes on with it, and says so itself
		again := w.way
		if again == wayChange {
			again = way
		}
		if w.practising {
			again = wayPractise
		}
		err = fmt.Errorf("%w, and %s goes on from there, or ends the plan", ErrStopped, command(again))
	}
	return done, err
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

// questions are the words of the questions of a goal, from the one list.
func questions(id guide.GoalID, key guide.KeyType) map[guide.QuestionID]guide.Question {
	out := map[guide.QuestionID]guide.Question{}
	goal, _ := guide.GoalOf(id)
	for _, q := range goal.Questions(key) {
		out[q.ID] = q
	}
	return out
}

// start asks what the command line did not say, shows the result and the plan, and starts the goal on the word of the
// person.
func (w *walker) start(ctx context.Context, place guide.Place) error {
	id, key, what := guide.GoalMakeGPG, guide.KeyGPG, "the main key"
	switch w.way {
	case wayRoot:
		id, key, what = guide.GoalMakeRoot, guide.KeyRoot, "the root keys"
	case waySoftware:
		id, key = guide.GoalMakeSoftware, guide.KeySoftware
	}
	ask := questions(id, key)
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
	cloud := w.way == wayRoot && place == guide.PlaceCloud
	switch {
	case cloud || place == guide.PlaceCards:
	case w.way == wayRoot:
		return &NotBuilt{Msg: "ritueel keys make root is built with the root keys on two cards or with a root key in AWS KMS: --place cards or --place cloud"}
	default:
		return &NotBuilt{Msg: "ritueel keys make " + w.way + " is built with " + what + " on two cards only: --place cards"}
	}
	var want string
	var p app.Preview
	var err error
	w.cloud = cloud
	switch {
	case cloud:
		want, p, err = w.wishCloud(ctx)
	case w.way == wayRoot:
		want, p, err = w.wishRoot(ctx)
	case w.way == waySoftware:
		want, p, err = w.wishSoftware(ctx, ask)
	default:
		want, p, err = w.wishGPG(ctx, ask)
	}
	if err != nil {
		return err
	}
	if !p.Plan.CanStart {
		if p.Plan.Why != "" {
			return &NotBuilt{Msg: p.Plan.Why}
		}
		return ErrNoStart
	}
	w.plan(p)
	w.c.say("\nPress Enter to start, or type stop.")
	if line, err := w.c.line(); err != nil || line != "" {
		return ErrNoStart
	}
	return w.act(ctx, `{"do":"start","want":`+want+`}`)
}

// previewOf is what a wish would make, as the goal of the wish shows it.
func (w *walker) previewOf(ctx context.Context, want string) (any, error) {
	wish, err := window.NewMessage(want)
	if err != nil {
		return nil, err
	}
	return w.s.Preview(ctx, wish)
}

// preview is what a wish to make keys would make.
func (w *walker) preview(ctx context.Context, want string) (app.Preview, error) {
	out, err := w.previewOf(ctx, want)
	if err != nil {
		return app.Preview{}, err
	}
	p, ok := out.(app.Preview)
	if !ok {
		return app.Preview{}, ErrNoStart
	}
	return p, nil
}

// wishGPG asks what a GPG key needs to be known before its plan.
func (w *walker) wishGPG(ctx context.Context, ask map[guide.QuestionID]guide.Question) (string, app.Preview, error) {
	w.c.say("\n%s Type yes or no.", ask[guide.AskOldKey].Text)
	old, err := w.c.line()
	if err != nil || (old != "yes" && old != "no") {
		return "", app.Preview{}, ErrNoStart
	}
	w.c.say("\n%s", ask[guide.AskDailyCards].Text)
	days, err := w.number(ask[guide.AskDailyCards].Max)
	if err != nil {
		return "", app.Preview{}, err
	}
	want := `{"way":"gpg","place":"cards","days":` + strconv.Itoa(days) + `,"old":` + strconv.FormatBool(old == "yes") + `,"cloudSign":false}`
	p, err := w.preview(ctx, want)
	return want, p, err
}

// wishSoftware asks where the signing key of a software key shall live.
func (w *walker) wishSoftware(ctx context.Context, ask map[guide.QuestionID]guide.Question) (string, app.Preview, error) {
	q := ask[guide.AskBelow]
	w.c.say("\n%s", q.Text)
	for i, choice := range q.Choices {
		w.c.say("  %d. %s. %s", i+1, choice.Title, choice.Summary)
	}
	i, err := w.number(len(q.Choices))
	if err != nil {
		return "", app.Preview{}, err
	}
	want := `{"way":"software","place":"cards","days":1,"old":false,"cloudSign":false,"signPlace":"` + q.Choices[i-1].ID + `"}`
	p, err := w.preview(ctx, want)
	return want, p, err
}

// wishRoot asks which cards a certificate root takes, when the person has two root cards already.
func (w *walker) wishRoot(ctx context.Context) (string, app.Preview, error) {
	const same, fresh = `{"way":"root","place":"cards","days":1,"old":false,"cloudSign":false}`,
		`{"way":"root","place":"cards","days":1,"old":false,"cloudSign":false,"newCards":true}`
	p, err := w.preview(ctx, same)
	if err != nil {
		return "", app.Preview{}, err
	}
	if len(p.Pair) == 2 {
		w.c.say("\nWhich cards?\n  1. Use %s and %s\n  2. Use new cards", p.Pair[0], p.Pair[1])
		w.c.say("For your own things the same two cards are enough. Take new cards when other people also use the cards of this owner.")
		w.c.say("One PIN is for all root keys on a card: three wrong tries lock it for every owner.")
		i, err := w.number(2)
		if err != nil || i == 1 {
			return same, p, err
		}
	}
	p, err = w.preview(ctx, fresh)
	return fresh, p, err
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
	if w.cloud {
		for _, line := range p.NotBuilt {
			w.c.say("%s", line)
		}
	}
	w.c.say("Each plan that signs is shown before it runs, and you type the first eight characters of its digest.")
	switch w.way {
	case wayRoot:
		w.c.say("ritueel does not give your root certificate to your machines. You do that yourself at the end.")
		return
	case waySoftware:
		for _, line := range p.NotBuilt {
			w.c.say("%s", line)
		}
		return
	}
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
	s *app.Sitting
	c *console
	// way is that of the goal: wayGPG, wayRoot, waySoftware, waySign or wayChange.
	way     string
	resumed bool
	// cloud is true for a root that is made with its key in AWS KMS.
	cloud bool
	// practising is true for "ritueel practise".
	practising bool
	// rootOnly is true for the loss of a root card that holds no main key: there is no public key to publish.
	rootOnly bool
	// yesOnly is true for the finish of an end that stopped half-way: it signs nothing, and asks only for the typed yes.
	yesOnly bool
	// service is the name of the service whose request is signed.
	service string
	// root is true while the goal is about a certificate root, which is published in another way than a GPG key, and software
	// while it is about a software key, of which ritueel publishes nothing. goal is its ID.
	root, software bool
	goal           string
	// noNewCard is true after the person put a new card off, so no run set one up.
	noNewCard bool
	// acted is the number of the state at the last act that was taken.
	acted int64

	mu   sync.Mutex
	done []app.Ran

	// shown is the last line about cards, and step and title the last step that was named.
	shown, title string
	step         int
}
