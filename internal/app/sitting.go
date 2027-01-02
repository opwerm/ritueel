package app

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"ritueel.id/ritueel/internal/cardreset"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/folderoff"
	"ritueel.id/ritueel/internal/publish"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/usbreader"
	"ritueel.id/ritueel/internal/window"
	"ritueel.id/ritueel/internal/window/question"
)

// Places are the folders and files that a person can choose, by the names that the page shows. No error of it is shown.
type Places interface {
	// Folders are the places where files can be saved: sticks first.
	Folders() ([]Spot, error)
	// OldKeys are the files that can be an exported GPG key.
	OldKeys() ([]Spot, error)
	// Documents is the folder for the files that a person reads later, such as the calendar file and the commands for GnuPG.
	Documents() (Spot, error)
	// Chooser is for the page that chooses another folder or file than these.
	Chooser
}

// Spot is a folder or a file.
type Spot struct{ Name, Path string }

// Config is what a [Sitting] works with. Every member is required unless it says otherwise.
type Config struct {
	Window  window.Asker
	Keeper  Keeper
	Places  Places
	Readers Readers
	// Change judges the keys that day-to-day cards make: see [ceremony.ChangeInputs].
	Change ceremony.ChangeInputs
	Now    func() time.Time
	// Env is the program for the records of the ceremonies. Its Now, In and Out are not read.
	Env ceremony.Env
	// Cloud takes the sessions in AWS KMS. The zero value is the real service.
	Cloud CloudConnect
	// RealRootCards lets the app use root cards that are no test cards. Until it is true, the app makes test keys only.
	RealRootCards bool
	// Link opens a page outside the app in the normal browser. The page asks for it by name, and whoever opens it holds the
	// addresses. nil opens none.
	Link func(Link) error
	// Typed is set by a front at a terminal. It gives the input and a new console for one run, and the yes is then typed as
	// on the command line. nil is the window.
	Typed func() (io.Reader, *ceremony.Console)
	// Publish runs the publish process, which asks the key servers and sends to them (record 0021, rule 1). nil is a program
	// without the network: its goals have no step "Publish".
	Publish publish.Run
	// Lists is the folder of the person's own list of key servers. It is needed only with Publish.
	Lists string
	// Ran hears each ceremony that was recorded. nil is nobody.
	Ran func(Ran)
	// Fault hears a fault of the program, which has no place in the state for the page. It may hold a path, and holds no secret. nil
	// is nobody.
	Fault func(error)
	// Practice keeps the keys of "Practise with test cards", apart from those of Keeper. nil is a front that does not offer it.
	Practice Keeper
	// Home and Settings are the folders of the program that the page of a card reads, for the stopped plans: see
	// [cardreset.Options]. CardOptions, when it is not nil, changes what the page of a card is read with, for a test.
	Home, Settings string
	CardOptions    func(cardreset.Options) cardreset.Options
}

// errStopped is the end of a goal because the person stopped it.
var errStopped = errors.New("app: the person stopped")

// Sitting is one run of the app: a window.Program. The program that calls it protects its memory first (record 0017), because
// the Sitting holds a passphrase.
type Sitting struct {
	cfg   Config
	cards *table

	mu      sync.Mutex
	number  int64
	changed chan struct{} // closed and replaced at each change of the state
	facts   *Facts        // the bundle of the goal
	bundles []*Facts      // that one and every other
	unread  bool          // a folder of the list could not be read, so nobody knows what its cards hold
	owners  List[Owner]
	goal    *GoalView
	left    List[Left]
	just    *Just
	choose  *ChooseView
	// While practising, cfg.Keeper is the practice keeper and cfg.RealRootCards is false; own, realCards, kept and real are what
	// stood there before. practice is what practising left, for the page at all other times. See practise.go.
	practising bool
	own        Keeper
	realCards  bool
	kept       List[Left]
	real       realKeys
	practice   *PracticeView
	// stopping is true from "Stop practising" in a led goal until that goal has stopped and is being ended.
	stopping bool
	// opened is the folder with keys that lies elsewhere and was chosen, and refusedFolder why one was not taken. See openkeys.go.
	opened        *openedFolder
	refusedFolder string
	// off is the page of a folder that can be taken off the list, offFacts what was read for it, and offered is true while a
	// folder of the list is not there or was not read. See folderoff.go.
	off      *FolderOff
	offFacts *folderoff.Facts
	offered  bool
	// cardPage is the page of one card, cardSeen what was read for it, and cardAsk an emptying that waits for its yes.
	// The two memories keep no PIN: a digest only, so that the same wrong PIN is not sent twice. See cardpage.go.
	cardPage *CardPage
	cardSeen *cardSeen
	cardAsk  *cardAsk
	// emptying is true while a card is emptied, and lateWords is how one ended after the window was closed.
	emptying      bool
	lateWords     string
	dayPINMemory  *daycard.PINMemory
	rootPINMemory *rootcard.PINMemory
	// job is the goal that is started, and lead ends it while it is led.
	kind   Goal
	job    Job
	dir    string
	lead   context.CancelCauseFunc
	wait   *waiter
	moved  chan struct{}        // closed and replaced when a card came or left
	awaits bool                 // a step waits for a new card
	saved  map[string]*UseSaved // the files of each card that were written in this run
	life   context.Context
	// seen hears each state, for a test: a page can miss one that is short. The lock is held.
	seen func(View)
	// blinking is the blink that runs, blinkView what the page says of it, and blinkFor how long it waits for a touch.
	blinking  *blinkRun
	blinkView *BlinkView
	blinkFor  time.Duration
	// pages are the Publish pages by their ids, order those of "Your keys", stepPage that of the step of now, and work what
	// asks a server.
	pages    map[string]*pubPage
	order    []string
	stepPage string
	work     sync.WaitGroup
	// goals are the goroutines that lead or end a goal. They read the disk once more after the goal is gone.
	goals sync.WaitGroup
	// refused are the ceremonies of this run of the program in which AWS made no signing key.
	refused map[string]bool
}

var _ window.Program = (*Sitting)(nil)

// waiter is a leader that waits for an act.
type waiter struct {
	takes []string
	got   chan act
}

// New makes a Sitting from what is kept. It asks nobody and opens no card.
func New(ctx context.Context, cfg Config) (*Sitting, error) {
	if cfg.Readers.RootPIN == nil {
		cfg.Readers.RootPIN = openRootPIN
	}
	if cfg.Fault == nil {
		cfg.Fault = func(error) {}
	}
	s := &Sitting{cfg: cfg, number: 1, changed: make(chan struct{}), moved: make(chan struct{}), life: ctx, pages: map[string]*pubPage{},
		dayPINMemory: new(daycard.PINMemory), rootPINMemory: new(rootcard.PINMemory), blinkFor: 30 * time.Second}
	s.cards = newTable(cfg.Readers.Identify, s.cardMoved)
	book, err := cfg.Keeper.Read()
	if err != nil {
		return nil, err
	}
	if book.Plan == nil && cfg.Practice != nil {
		// a practice that was stopped is gone on with, like every goal
		switch practice, err := cfg.Practice.Read(); {
		case err != nil:
			s.cfg.Fault(err)
		case practice.Plan != nil:
			s.enterPractice()
			book = practice
		}
	}
	if book.Plan != nil {
		if s.kind, s.job, err = resume(*book.Plan); err != nil {
			return nil, err
		}
		s.dir = book.Plan.Dir
	}
	if err := s.look(ctx); err != nil {
		if s.job != nil && s.dir != "" {
			if _, unread := readFacts(ctx, book, s.dir); unread != nil {
				return nil, &FolderError{Dir: s.dir, Err: err}
			}
		}
		return nil, err
	}
	if s.job != nil {
		s.rest(Now{})
	}
	return s, nil
}

// setDir says which bundle the goal works in.
func (s *Sitting) setDir(dir string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dir = dir
}

// Watch follows the cards until ctx ends. The program runs it beside the window.
func (s *Sitting) Watch(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	var read sync.WaitGroup
	read.Go(func() { s.cards.read(ctx) })
	err := s.cfg.Readers.Watch(ctx, func(c usbreader.Change) {
		s.cancelBlink() // a card that came is read, and one that left blinks no more
		s.cards.told(c)
	})
	cancel()
	s.cancelBlink()
	read.Wait()
	return err
}

// look reads what stands on the disk. A look that began before the goal turned to another bundle reads again: the end of
// one goal looks while the next one can begin, and what it read would otherwise stand for the facts of that one.
func (s *Sitting) look(ctx context.Context) error {
	for {
		stale, err := s.lookOnce(ctx)
		if err != nil || !stale {
			return err
		}
	}
}

// lookOnce reads once. stale says that the bundle of the sitting changed while it read, and nothing was taken over.
func (s *Sitting) lookOnce(ctx context.Context) (stale bool, _ error) {
	// the list that is read and the folder are those of one moment: practising changes both
	s.mu.Lock()
	keeper, own, practising, dir, idle := s.cfg.Keeper, s.ownKeeper(), s.practising, s.dir, s.job == nil
	s.mu.Unlock()
	book, err := keeper.Read()
	if err != nil {
		return false, err
	}
	if practising { // the marks are in the person's own list. Without them here, unmarked still refuses the card.
		real, err := own.Read()
		if err != nil {
			s.cfg.Fault(err)
		}
		book.NeverEmpty = real.NeverEmpty
	}
	f, err := s.read(ctx, book, dir)
	if err != nil {
		return false, err
	}
	owners := List[Owner]{}
	bundles := []*Facts{f}
	dirs := []string{dir}
	unread := false
	for _, o := range book.Owners {
		groups := List[KeyGroup]{}
		for _, bundle := range o.Bundles {
			of := f
			if bundle != dir {
				if of, err = s.read(ctx, book, bundle); err != nil {
					s.cfg.Fault(err) // one bundle that cannot be read does not hide the others
					unread = true
					continue
				}
				bundles, dirs = append(bundles, of), append(dirs, bundle)
			}
			if g, ok := groupOf(of); ok {
				groups = append(groups, g)
			}
		}
		owners = append(owners, Owner{ID: o.ID, Name: o.Name, Groups: groups})
	}
	// the pages are read before the state is shown, so that a key and its page come together
	var pages []string
	if idle && f.Publishes {
		if pages, err = s.lookPages(ctx, book, bundles, dirs); err != nil {
			return false, err
		}
	}
	var practice *PracticeView
	if !practising {
		practice = s.practiceSummary(ctx)
	}
	_, forgets := keeper.(forgetter)
	offered := forgets && !practising && idle && folderNotRead(book, dirs)
	nameOwners(owners)
	tellApart(bundles)
	s.update(func() {
		if stale = s.dir != dir || s.practising != practising; !stale {
			s.facts, s.owners, s.bundles, s.practice, s.unread, s.offered = f, owners, bundles, practice, unread, offered
			if idle {
				s.order = pages
			}
		}
	})
	return stale, nil
}

// read reads the facts of a bundle, with what the goals judge them with.
func (s *Sitting) read(ctx context.Context, book Book, dir string) (*Facts, error) {
	f, err := readFacts(ctx, book, dir)
	if err != nil {
		return nil, err
	}
	f.now, f.env, f.realRootCards = s.cfg.Now, s.env(), s.cfg.RealRootCards
	f.Window = s.cfg.Typed == nil
	f.Publishes = s.cfg.Publish != nil && f.Window
	s.withoutRefused(f)
	return f, nil
}

// env is the program for a plan and for a run: nothing of it is printed.
func (s *Sitting) env() ceremony.Env {
	e := s.cfg.Env
	e.Now, e.In, e.InIsTerminal, e.Out = s.cfg.Now, nil, false, ceremony.NewConsole(io.Discard, io.Discard)
	return e
}

// nameOwners puts the owner into the title of a tile when there are several: "Main key" would stand there twice. A key with
// a name of its own keeps it.
func nameOwners(owners List[Owner]) {
	if len(owners) < 2 {
		return
	}
	for _, o := range owners {
		for _, g := range o.Groups {
			for i := range g.Tiles {
				if !g.Tiles[i].Named {
					g.Tiles[i].Title += ", " + o.Name
				}
			}
		}
	}
}

// update changes the state for the page and wakes who waits for it.
func (s *Sitting) update(edit func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	edit()
	s.told()
}

// told makes the state of now a new one. The caller holds the lock.
func (s *Sitting) told() {
	s.number++
	close(s.changed)
	s.changed = make(chan struct{})
	if s.seen != nil {
		s.seen(s.view())
	}
}

func (s *Sitting) cardMoved() {
	s.update(func() {
		close(s.moved)
		s.moved = make(chan struct{})
	})
}

// View implements [window.Program].
func (s *Sitting) View(ctx context.Context, after int64) (int64, any, error) {
	for {
		s.mu.Lock()
		number, changed := s.number, s.changed
		if number > after {
			v := s.view()
			s.mu.Unlock()
			return number, v, nil
		}
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return 0, nil, ctx.Err()
		case <-changed:
		}
	}
}

// view is the state of now. The caller holds the lock.
func (s *Sitting) view() View {
	v := View{Owners: s.owners, Cards: s.cardList(), Left: slices.Concat(s.stoppedEnds(), s.leftNow(), s.publishLeft(), s.signingLeft()), Just: s.just, Choose: s.choose, Changes: s.changesView(),
		Publish: s.publishFacts(), Practice: s.practice, CardPage: s.cardPage, Blink: s.blinkView,
		NoBlink: s.cfg.Readers.Touch != nil && s.blinkOff()}
	if s.goal != nil {
		g := *s.goal
		if p := s.pages[s.stepPage]; p != nil && p.published() {
			g.Now.Phase = PhaseDone
		}
		if s.practising {
			g.Title = "Practice: " + g.Title
			g.Practising = true
		}
		v.Goal = &g
	}
	if s.job == nil { // another goal can be chosen only when none waits
		v.Goals = menu(s.cfg.Publish != nil && s.cfg.Typed == nil)
	}
	return v
}

// Preview implements [window.Program].
func (s *Sitting) Preview(_ context.Context, want window.Message) (any, error) {
	_, job, err := readWish(want)
	if errors.Is(err, window.ErrNotNow) {
		if p, ok := unbuilt(want); ok {
			return p, nil
		}
	}
	if err != nil {
		return nil, err
	}
	if _, practise := job.(*practiseJob); practise && s.cfg.Practice == nil {
		p, _ := unbuilt(want)
		return p, nil
	}
	s.mu.Lock()
	f, err := s.factsOf(job)
	real := s.cfg.RealRootCards
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	p, err := job.Preview(f)
	if err != nil {
		return nil, err
	}
	if plan, ok := p.(SignPlan); ok && !real {
		plan.NotBuilt = signTestOnly
		return plan, nil
	}
	if first, ok := p.(Preview); ok && !real {
		words := testOnly
		if own, ok := job.(interface{ testWords() string }); ok {
			words = own.testWords()
		}
		first.NotBuilt = append(first.NotBuilt, words)
		return first, nil
	}
	return p, nil
}

// testOnly says what this version takes.
const testOnly = "This version makes test keys on test cards only. The name of your old key must end with (TEST ONLY)."

// testOnlyName is testOnly for a person who has no old key.
const testOnlyName = "This version makes test keys on test cards only. Your name must end with (TEST ONLY)."

// Act implements [window.Program].
func (s *Sitting) Act(ctx context.Context, m window.Message) error {
	a, err := readAct(m)
	if err != nil {
		return err
	}
	switch a.word {
	case actBlinkPick:
		s.startBlink(blinkPick, "")
		return nil
	case actBlinkCard:
		s.startBlink(blinkCard, a.card)
		return nil
	case actBlinkAll:
		s.startBlink(blinkAll, "")
		return nil
	case actBlinkStop:
		s.stopBlink()
		return nil
	}
	s.stopBlink() // it has ended before any act begins
	switch a.word {
	case actLink:
		return s.link(a.to)
	case actSaveCalendar:
		return s.saveCalendar(ctx)
	}
	if handled, err := s.folderOffAct(ctx, a); handled {
		return err
	}
	if handled, err := s.openAct(ctx, a); handled {
		return err
	}
	if handled, err := s.cardAct(a); handled {
		return err
	}
	s.mu.Lock()
	if w := s.wait; w != nil && slices.Contains(w.takes, a.word) {
		if s.goal != nil && !a.ofCard(s.goal.Now) { // the page shows another card than the step is about now
			s.mu.Unlock()
			return window.ErrNotNow
		}
		s.wait = nil
		if s.goal != nil {
			s.goal.Now.Answered = true
		}
		w.got <- a
		s.mu.Unlock()
		return nil
	}
	if a.pub != nil || strings.HasPrefix(a.word, asks(askSend)+":") {
		s.mu.Unlock()
		return s.publishAct(a)
	}
	defer s.mu.Unlock()
	switch {
	case a.word == actStop && s.lead != nil:
		s.lead(errStopped)
		return nil
	case (a.word == actStart || a.word == actChange) && s.job == nil && s.lead == nil:
		kind, job, err := readWish(a.want)
		if err != nil {
			return err
		}
		f, err := s.factsOf(job)
		if err != nil {
			return err
		}
		p, err := job.Preview(f)
		if err != nil {
			return err
		}
		if first, ok := p.(interface{ canStart() bool }); ok && !first.canStart() {
			return window.ErrNotNow
		}
		if _, there := job.(keyJob); there {
			s.dir, s.facts = f.Dir, f
		}
		if practise, ok := job.(*practiseJob); ok {
			if s.cfg.Practice == nil {
				return window.ErrNotNow
			}
			// the cards of an earlier practice were emptied since, so their names are free again
			if forget, ok := s.cfg.Practice.(interface{ ForgetCards() error }); ok {
				if err := forget.ForgetCards(); err != nil {
					s.cfg.Fault(err)
					return window.ErrNotNow
				}
			}
			s.enterPractice()
			kind, job, s.facts, s.owners, s.bundles, s.dir = practise.kind, practise.job, f, nil, []*Facts{f}, ""
		}
		s.kind, s.job, s.just = kind, job, nil
		// a goal of a bundle that is there works in it from the start
		if in, ok := job.(interface{ bundleDir() string }); ok {
			s.dir = in.bundleDir()
		}
		s.begin()
		return nil
	case s.stopping && s.lead == nil && (a.word == actContinue || a.word == actEndPlan || a.word == actStopPractising):
		return window.ErrNotNow // the goal has stopped, and its end is on the way: nothing may come between
	case a.word == actContinue && s.job != nil && s.lead == nil:
		s.begin()
		return nil
	case a.word == actEndPlan && s.job != nil && s.lead == nil:
		s.endPlan()
		return nil
	case a.word == actStopPractising && s.practising && s.job != nil:
		// A led goal stops first, and then ends as a stopped one does.
		if s.lead != nil {
			s.stopping = true
			s.lead(errStopped)
			return nil
		}
		s.endPlan()
		return nil
	case a.word == actUnlock && s.lead == nil:
		if _, root := s.facts.Book.rootCard(a.card); !root {
			return window.ErrNotNow
		}
		s.beginUnlock(a.card)
		return nil
	case a.word == actCardPlaced, a.word == actCardUsed, a.word == actRootInstalled:
		// the line that the tick is for
		done := Left{Kind: leftCardPlace, Card: a.card}
		switch a.word {
		case actCardUsed:
			done.Kind = leftUseCard
		case actRootInstalled:
			done = installLeft(a.root)
		}
		n := len(s.left)
		s.left = slices.DeleteFunc(slices.Clone(s.left), func(l Left) bool { return l.Kind == done.Kind && l.Card == done.Card && l.Root == done.Root })
		if len(s.left) != n {
			s.told()
			return nil
		}
	case a.word == actUseSave:
		if err := s.saveUse(a.card); err != nil {
			s.cfg.Fault(err)
			return window.ErrNotNow
		}
		s.told()
		return nil
	}
	return window.ErrNotNow
}

// factsOf are the facts that the job is judged with: those of its bundle when its keys are there. The caller holds the lock.
func (s *Sitting) factsOf(job Job) (*Facts, error) {
	if k, there := job.(keyJob); there {
		return k.find(s.sight())
	}
	if _, practise := job.(*practiseJob); practise {
		// a practice begins with nothing, and the switch for real root cards is off for it
		return &Facts{Cards: map[string]CardFacts{}, Labels: map[string]string{}, Prints: map[string]string{}, now: s.cfg.Now, env: s.env()}, nil
	}
	if all, looks := job.(interface{ beside(bundles []*Facts) }); looks {
		all.beside(s.bundles)
	}
	return s.facts, nil
}

// link opens a page outside the app in the normal browser. This package makes no address itself. A link that did not open is "not now".
func (s *Sitting) link(to Link) error {
	if s.cfg.Link == nil || s.cfg.Link(to) != nil {
		return window.ErrNotNow
	}
	return nil
}

// The lines of "Left to do" that the goals leave.
const (
	leftCardPlace = "card-place"
	leftNoDayCard = "no-day-card"
	// leftPublishEnded says that the files after the end of a key are not published yet. Key is the way of the key, and Publish the
	// page of a GPG key, when there is one.
	leftPublishEnded = "publish-ended"
	// leftEndReplaced is the end of the main keys that a new pair replaced: Card is the card of the old published key, Key and
	// Name the labels of that key and of its standby, and Day the last day of the overlap.
	leftEndReplaced = "end-replaced"
)

// begin leads the goal on a goroutine of its own. The caller holds the lock.
func (s *Sitting) begin() {
	ctx, cancel := context.WithCancelCause(s.life)
	s.lead = cancel
	l := &Leader{s: s}
	s.goals.Go(func() {
		err := l.lead(ctx)
		if err != nil && ctx.Err() == nil && !errors.Is(err, errHalt) && !errors.Is(err, errEnded) {
			_ = l.halt(ctx, err) // the goal ends at the next line, also when the window does
		}
		why := context.Cause(ctx)
		l.wipe()
		cancel(nil)
		s.end(l, err, why)
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.stopping && s.practising && s.job != nil && s.lead == nil {
			s.endPlan() // "Stop practising" goes the way of "End this plan"
		}
		s.stopping = false
	})
}

// endPlan ends the goal that is stopped, on a goroutine of its own: a ceremony that was begun is closed first, and the person says
// yes to that. Then the plan is forgotten (record 0028). No card is opened. The only files that go are wanted files of this
// plan that nothing was done for: see [abandoner] and takeback.go. The caller holds the lock.
func (s *Sitting) endPlan() {
	ctx, cancel := context.WithCancelCause(s.life)
	s.lead = cancel
	l := &Leader{s: s}
	s.goals.Go(func() {
		err := l.drop(ctx)
		l.wipe()
		cancel(nil)
		if err == nil {
			return
		}
		if !errors.Is(err, ceremony.ErrNotConfirmed) && !errors.Is(err, question.ErrNo) && ctx.Err() == nil {
			s.cfg.Fault(err)
		}
		s.rest(Now{Stop: &StopView{Why: StopStopped}})
	})
}

// drop closes what is open, forgets the plan and says what stays.
func (l *Leader) drop(ctx context.Context) error {
	s := l.s
	if err := s.look(ctx); err != nil {
		return err
	}
	// a bundle that is beyond close has nothing to settle: ending the plan leaves it as it is
	beyond, err := l.beyondClose(ctx)
	if err != nil {
		return err
	}
	if open := l.Facts().Open; open != "" && !beyond {
		if err := l.close(ctx, s.dir, open); err != nil {
			if !errors.Is(err, ceremony.ErrNotConfirmed) && !errors.Is(err, question.ErrNo) {
				_ = l.halt(ctx, err)
			}
			return err
		}
		if err := s.look(ctx); err != nil {
			return err
		}
	}
	f := l.Facts()
	out := s.job.Outline(f)
	finished := List[Step]{}
	made := false // a step that leaves no trace has made nothing
	for _, w := range out.Steps[:out.first(f)] {
		finished = append(finished, w.View)
		made = made || w.Done != nil && w.Done(f)
	}
	// the words are asked before a file is taken back, because they say what was there
	s.mu.Lock()
	words, free, gone := s.endingOf(s.job, f, out)
	s.mu.Unlock()
	if beyond {
		words.stays = append(words.stays, newFolderStays)
	}
	if a, ok := s.job.(abandoner); ok {
		if err := a.abandon(f); err != nil {
			return err
		}
	}
	// before the plan is forgotten: an end that fails here is asked for again, and goes on
	for _, g := range gone {
		if err := g.take(ctx); err != nil {
			_ = l.halt(ctx, err)
			if look := s.look(ctx); look != nil { // the page then says what is there now
				return look
			}
			return err
		}
	}
	if r, ok := s.job.(restorer); ok && ctx.Err() == nil {
		if err := s.look(ctx); err != nil {
			return err
		}
		if err := r.restore(l.Facts()); err != nil {
			_ = l.halt(ctx, err)
			return err
		}
	}
	if ctx.Err() != nil { // the program is closed: its next start finds the plan
		return ctx.Err()
	}
	if err := s.cfg.Keeper.DropPlan(); err != nil {
		return err
	}
	// a card without a finished key can be used again once it is empty, so its name is free again
	if k, can := s.cfg.Keeper.(interface {
		ForgetCard(openpgpapp.Serial) error
	}); can {
		for _, card := range free {
			// the plan is forgotten: what fails from here on is told, and the goal is ended all the same
			if err := k.ForgetCard(card.Serial); err != nil {
				s.cfg.Fault(err)
			}
		}
	}
	s.mu.Lock()
	practised := s.practising
	left := slices.Clone(s.left)
	if lost, is := s.job.(*lostRootJob); is && (lost.rootEnded() || lost.gpg != nil && lost.gpg.Ended[lost.card] != "") {
		// a lost card whose key ended has no place any more, also when the plan stops half way
		left = slices.DeleteFunc(left, func(old Left) bool { return old.Kind == leftCardPlace && old.Card == lost.card })
	}
	left = withLines(left, words.left)
	dated := made && s.goal.ID != signID && !practised
	s.mu.Unlock()
	if dated {
		left = s.withCalendar(context.WithoutCancel(s.life), left) // what was made has dates, also when the plan is ended
	}
	var practice *PracticeView
	if practised {
		practice = s.practiceSummary(context.WithoutCancel(s.life))
	}
	s.update(func() {
		s.just, s.left = &Just{Ended: &Ended{Title: out.Title, Steps: finished, Notes: append(List[string]{}, words.stays...)}}, left
		if practised {
			s.leavePractice() // gives back what was left of the real keys
			s.practice = practice
		}
		s.goal, s.job, s.kind, s.lead, s.wait, s.dir = nil, nil, nil, nil, nil, ""
	})
	// the plan is forgotten: a look that fails does not mean that the goal did not end
	if err := s.look(context.WithoutCancel(s.life)); err != nil {
		s.cfg.Fault(err)
	}
	return nil
}

// withLines adds the lines of a goal to "Left to do". A line that is there already is not said twice.
func withLines(left List[Left], lines []Left) List[Left] {
	for _, l := range lines {
		if !slices.Contains(left, l) {
			left = append(left, l)
		}
	}
	return left
}

// end takes the state after a goal was led: it is finished, or it can be continued.
func (s *Sitting) end(l *Leader, err, why error) {
	// a goal that ends with nothing made is gone too, and says nothing that it made
	ended := errors.Is(err, errEnded)
	if err == nil || ended {
		if err = s.cfg.Keeper.DropPlan(); err == nil {
			s.mu.Lock()
			practised := s.practising
			if lost, is := s.job.(*lostRootJob); is {
				l.placed = append(l.placed, lost.card) // a lost card has no place any more
			}
			left := withLines(slices.DeleteFunc(slices.Clone(s.left), func(old Left) bool {
				// a line that is said again stands once, as the newest
				return slices.Contains(l.left, old) ||
					old.Kind == leftInstallRoot && slices.ContainsFunc(l.left, func(now Left) bool { return now.Kind == old.Kind && now.Root == old.Root }) ||
					old.Kind == leftCardPlace && slices.Contains(l.placed, old.Card)
			}), l.left)
			dated := !ended && s.goal.ID != signID && !practised // a signature of an intermediate makes and renews no key of the person
			s.mu.Unlock()
			if dated {
				left = s.withCalendar(context.WithoutCancel(s.life), left) // new and renewed keys have new dates
			}
			var practice *PracticeView // said in the same state in which the goal is gone
			if practised {
				practice = s.practiceSummary(context.WithoutCancel(s.life))
			}
			s.update(func() {
				s.just, s.left = &Just{Made: s.goal.Way}, left
				if _, there := s.job.(keyJob); there {
					s.just = &Just{} // done, and no key was made
				}
				if ended {
					s.just = nil
				}
				if practised {
					s.just = nil // what practising left has a box of its own, and leaves no line to do
					s.leavePractice()
					s.practice = practice
				}
				s.goal, s.job, s.kind, s.lead, s.wait, s.dir = nil, nil, nil, nil, nil, ""
			})
			if err := s.look(context.WithoutCancel(s.life)); err != nil {
				s.cfg.Fault(err)
			}
			return
		}
	}
	if !errors.Is(why, errStopped) {
		s.cfg.Fault(err)
	}
	// what the bundle holds is read again, also when the sitting itself was ended
	if err := s.look(context.WithoutCancel(s.life)); err != nil {
		s.cfg.Fault(err)
	}
	// a goal with no plan file is forgotten when the person stops it: the entry that it wrote and that has no key goes with it
	if j, ok := s.job.(*addKeyJob); ok && (errors.Is(why, errStopped) || errors.Is(err, errHalt)) {
		if err := j.abandon(l.Facts()); err != nil {
			s.cfg.Fault(err)
		}
		if err := s.look(context.WithoutCancel(s.life)); err != nil {
			s.cfg.Fault(err)
		}
	}
	s.rest(Now{Touched: l.rest.Touched, Stop: l.rest.Stop})
	s.mu.Lock()
	forgotten := s.practising && s.job == nil // a practice of which nothing was kept is over
	if forgotten {
		s.leavePractice()
	}
	s.mu.Unlock()
	if forgotten {
		if err := s.look(context.WithoutCancel(s.life)); err != nil {
			s.cfg.Fault(err)
		}
	}
}

// rest shows a goal that is not led now, at the step that is next. now says how far that step was when it stopped. A goal of which nothing
// was kept is forgotten.
func (s *Sitting) rest(now Now) {
	s.update(func() {
		s.lead, s.wait, s.awaits = nil, nil, false
		// facts that could not be read again still hold the plan of a goal that is gone
		if s.facts.Book.Plan == nil || s.job == nil {
			s.goal, s.job, s.kind, s.dir = nil, nil, nil, ""
			return
		}
		if j, ok := s.job.(seer); ok {
			j.see(s.sight())
		}
		out := s.job.Outline(s.facts)
		if len(out.Steps) == 0 { // what the plan is about is not found
			s.goal = stuck(s.kind.ID(), out)
			s.goal.Stopped = dayText(s.cfg.Now())
			return
		}
		s.goal = out.view(s.kind.ID(), min(out.first(s.facts), len(out.Steps)-1))
		s.goal.Open, s.goal.Stopped = false, dayText(s.cfg.Now())
		words, _, _ := s.endingOf(s.job, s.facts, out)
		s.goal.End = &EndWords{Stays: append(List[string]{}, words.stays...), Later: words.later}
		now.Phase = PhaseForm
		if s.facts.Open != "" && now.Stop == nil { // the program ended in the middle of a ceremony
			now.Stop = &StopView{Why: StopStopped}
		}
		if _, plain := s.goal.Steps[s.goal.At].(*PlainStep); plain { // something is asked again first, and that did not stop
			now = Now{Phase: PhaseForm}
		}
		s.goal.Now = now
		if len(s.facts.Sealed) > 0 && !out.Later {
			s.goal.Now.Ask = &Ask{Kind: AskOpen, Then: actContinue}
		}
	})
}

const (
	stuckTitle = "ritueel cannot go on with this plan"
	stuckWords = "It does not find the card or the keys that the plan is about. Nothing was changed. " +
		"Look that the folder of your keys is there, and start ritueel again. Or end this plan."
)

// stuck is the stopped goal whose plan is about something that is not found: a goal with no steps. The page can be left and
// the plan can be ended.
func stuck(id string, out Outline) *GoalView {
	return &GoalView{ID: id, Title: out.Title, Way: out.Way, Place: out.Place, Parts: List[string]{"Stopped"},
		Steps: List[Step]{plain(StepWho, 0, stuckTitle, "the folder of your keys")},
		Now:   Now{Phase: PhaseForm}, End: &EndWords{Stays: List[string]{}}}
}

// dayText is a day as the page shows it.
func dayText(t time.Time) string { return t.Format("2 Jan 2006") }

// describe says what tells a plugged card from the others.
func (c *Card) describe(p seat, seats []seat) {
	c.Number, c.Firmware, c.Form, c.Shape = lastDigits(p.serial, seats), firmwareText(p.who.Firmware), formWord(p.who.FormFactor), shapeOf(p.who)
}

// cardList are the cards for the page: the known ones, those that nobody knows yet, and one that a step waits for. The caller holds
// the lock.
func (s *Sitting) cardList() List[Card] {
	out := List[Card]{}
	seats := s.cards.plugged()
	for _, k := range s.facts.Book.Cards {
		c := Card{Thing: Thing{Name: k.Name, Kind: KindCard, Role: k.Role, Colour: k.Colour}, ID: s.cards.idOf(k.Serial)}
		if i := slices.IndexFunc(seats, func(p seat) bool { return p.serial == k.Serial }); i >= 0 {
			c.Plugged = true
			c.describe(seats[i], seats)
		}
		c.Look, c.Note = s.facts.Book.Looks[k.Serial].Name, s.facts.Book.Looks[k.Serial].Note
		c.Holds, c.State, c.Good = holds(s.bundles, k)
		if s.unread && c.State == holdsNothing {
			c.State = folderUnread
		}
		if of := useOf(s.bundles, k); of != nil {
			c.Use = &CardUse{Address: of.Address, File: s.keyFile(of.Dir), Saved: s.saved[k.Name]}
		}
		out = append(out, c)
	}
	strange := 0
	for _, p := range seats {
		if _, known := s.facts.Book.card(p.serial); known {
			continue
		}
		strange++
		c := Card{Thing: Thing{Kind: KindCard, Role: RoleNew}, ID: p.id, Plugged: true, Holds: List[string]{}, State: "ritueel does not know this card."}
		c.describe(p, seats)
		c.Look, c.Note = s.facts.Book.Looks[p.serial].Name, s.facts.Book.Looks[p.serial].Note
		out = append(out, c)
	}
	if s.awaits && strange == 0 {
		out = append(out, Card{Thing: Thing{Kind: KindCard, Role: RoleNew}, ID: "card-new", Holds: List[string]{}, State: "Not plugged in."})
	}
	order := []string{RoleRoot, RoleDay, RoleNew}
	slices.SortStableFunc(out, func(a, b Card) int { return slices.Index(order, a.Role) - slices.Index(order, b.Role) })
	return out
}
