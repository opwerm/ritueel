// Package appcmd is the command `ritueel app` behind its flags: it opens the window with package app as its program, and gives that
// package what it needs from this computer. The list of owners (package owners) is its [app.Keeper], the folders of package places are
// its [app.Places], and the USB readers are its [app.Readers].
//
// A [Computer] holds every way out of the program: the window, the readers, the disks and the normal browser. Only the program
// itself makes the real one ([ThisComputer]), so a test cannot open a window or a card by leaving something out.
//
// One app works for a person at a time. The command ends when the window closes, and it waits for a ceremony that runs.
//
// It makes test keys only. Nothing here sets [app.Config].RealRootCards, and there is no flag for it.
package appcmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"ritueel.id/ritueel/internal/app"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/owners"
	"ritueel.id/ritueel/internal/places"
	"ritueel.id/ritueel/internal/publish"
	"ritueel.id/ritueel/internal/weblink"
	"ritueel.id/ritueel/internal/window"
	"ritueel.id/ritueel/internal/window/question"
)

// TestOnly is the first line of the command.
const TestOnly = "This version makes test keys on test cards only."

// Window is the window of the app: a [window.Window].
type Window interface {
	window.Asker
	Done() <-chan struct{}
	Close() error
}

// Disks are the places of the computer where files are: a [places.Finder].
type Disks interface {
	Places() ([]places.Place, error)
	List(place string, way []string) (places.Listing, error)
	Path(place string, way []string) (path string, isFolder bool, err error)
}

// Computer is what the app needs of the computer. Every member is required unless it says otherwise.
type Computer struct {
	// Page are the files of the app page.
	Page func() (fs.FS, error)
	// Open opens the window.
	Open    func(context.Context, window.Options) (Window, error)
	Readers app.Readers
	Disks   Disks
	// Links opens a page in the normal browser and returns its address. nil opens none.
	Links func(weblink.Link) (string, error)
	// Getenv reads the environment of the person, for the window. nil is an empty one.
	Getenv func(string) string
	// Change judges the keys of day-to-day cards. nil is that of the command line.
	Change *ceremony.ChangeInputs
	// Publish runs the publish process, the one part that reaches the network. nil is none, and the app then publishes nothing.
	Publish publish.Run
}

// Setup is what the command line hands over.
type Setup struct {
	Computer *Computer
	// Home is the home folder of the person, and Settings the folder of the list of owners, as [owners.SettingsDir]
	// gives it.
	Home, Settings string
	// Env is the program for the records of the ceremonies, and Change judges the keys that day-to-day cards make.
	Env    ceremony.Env
	Change ceremony.ChangeInputs
	Now    func() time.Time
	// Terminal gets what a person at the terminal should read. No path, serial number or secret is written to it, but for the
	// end of an emptying that went on after the window was closed, which can name a card file.
	Terminal io.Writer
	// Online is true in a program that was built with the network.
	Online bool
}

var (
	errNoHome = errors.New("the home folder is not known, so ritueel app cannot keep your list of keys")
	errRead   = errors.New("ritueel app cannot read your keys. Run \"ritueel status\", which says what is wrong")
	errLock   = errors.New("ritueel app cannot make its folder in your home folder")
)

// ErrOpen says that the person has an app open.
var ErrOpen = errors.New("ritueel app is open already. Use that window, or close it first")

// Run opens the window and returns when it is closed. A goal that runs then stops at its next safe step, and Run waits for it.
func Run(ctx context.Context, s Setup) error {
	c := s.Computer
	page, err := c.Page()
	if err != nil {
		return err
	}
	if s.Home == "" {
		return errNoHome
	}
	store, err := owners.Open(s.Home, s.Settings)
	if err != nil {
		return errNoHome
	}
	unlock, err := lockOne(store.DataPath())
	if errors.Is(err, ErrOpen) {
		return err
	}
	if err != nil {
		return errLock
	}
	defer unlock()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// closed is set when the window has gone: what ends then ends because of that, and is no news
	var closed atomic.Bool
	var said sync.Map
	tell := func(line string) {
		if _, again := said.LoadOrStore(line, true); !again {
			_, _ = fmt.Fprintln(s.Terminal, "ritueel: "+line)
		}
	}
	fault := func(err error) {
		if !closed.Load() {
			tell(faultLine(err))
		}
	}
	change := s.Change
	if c.Change != nil {
		change = *c.Change
	}
	ask := &later{ready: make(chan struct{})}
	var send publish.Run
	if s.Online {
		send = c.Publish
	}
	practice, err := practiceKeeper(s.Home, s.Settings, s.Now, fault)
	if err != nil {
		return err
	}
	sitting, err := app.New(ctx, app.Config{
		Publish: send, Lists: s.Settings, Home: s.Home, Settings: s.Settings,
		Window: ask, Keeper: &keeper{store: store, now: s.Now, fault: fault}, Practice: practice, Places: finder{Disks: c.Disks}, Readers: c.Readers,
		Change: change, Now: s.Now, Env: s.Env, Fault: fault,
		Link: func(l app.Link) error {
			if c.Links == nil {
				return weblink.ErrNotOpened
			}
			address, err := c.Links(weblink.Link(l))
			if errors.Is(err, weblink.ErrNotOpened) {
				tell("your browser did not open. Type this address into it: " + address)
			}
			return err
		},
	})
	if errors.Is(err, owners.ErrNewer) {
		return owners.ErrNewer
	}
	var unread *app.FolderError
	if errors.As(err, &unread) {
		if hint := forgetHint(ctx, store, practice.store, unread.Dir); hint != nil {
			return hint
		}
	}
	if err != nil {
		return errRead
	}
	getenv := c.Getenv
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	win, err := c.Open(ctx, window.Options{App: page, Program: sitting, Getenv: getenv})
	if err != nil {
		return err
	}
	ask.set(win)
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		if err := sitting.Watch(ctx); ctx.Err() == nil {
			fault(err)
		}
	}()
	select {
	case <-win.Done():
	case <-ctx.Done():
	}
	closed.Store(true)
	cancel()
	settle(sitting, s.Terminal)
	<-watched
	return win.Close()
}

// settle lets what runs end after the window was closed. An emptying cannot be stopped: the terminal says so while it goes
// on, and then how it ended. Those words are the person's own and can name a card file.
func settle(sitting interface {
	Emptying() bool
	Settle()
	LateWords() string
}, terminal io.Writer) {
	if sitting.Emptying() {
		_, _ = fmt.Fprintln(terminal, "ritueel: a card is still being emptied. Do not take it out and do not stop ritueel. It says here how that ends.")
	}
	sitting.Settle()
	if words := sitting.LateWords(); words != "" {
		_, _ = fmt.Fprintln(terminal, "ritueel: the emptying of the card has ended. "+words)
	}
}

// faultLine says that something went wrong, without the text of the error: that can hold a path or a serial number. An error that
// the window has no words for is the exception: without its text nobody learns the cause, and this terminal is the person's own.
// Every line of it is masked ([maskAWS]): others may read a terminal.
func faultLine(err error) string { return maskAWS(faultWords(err)) }

var (
	awsKey     = regexp.MustCompile(`key/[A-Za-z0-9-]+|mrk-[0-9a-f]{32}`)
	awsRole    = regexp.MustCompile(`(?:assumed-)?role/[^\s,;"']+`)
	awsProfile = regexp.MustCompile(`(the AWS profile(?: that was asked for is)?|shared config profile,) .*?( sends |;|$)`)
	digits     = regexp.MustCompile(`[0-9]+`)
)

// maskAWS takes out of a line what names something of a person in AWS: the account, the id of a key, the name of a role and that
// of a profile. The window keeps the full names, because the person needs them to find a key.
func maskAWS(line string) string {
	line = awsKey.ReplaceAllString(line, "key …")
	line = awsRole.ReplaceAllString(line, "role …")
	line = awsProfile.ReplaceAllString(line, "$1 …$2")
	return digits.ReplaceAllStringFunc(line, func(n string) string {
		if len(n) == 12 {
			return "account …"
		}
		return n
	})
}

func faultWords(err error) string {
	var refused *ceremony.RefusedError
	var backend *ceremony.BackendError
	var unworded *app.Unworded
	switch {
	case errors.Is(err, errBuiltAgain):
		return errBuiltAgain.Error()
	case errors.As(err, &unworded):
		return "a step did not finish: " + jsonset.Escape(unworded.Error())
	case errors.As(err, &refused) && len(refused.Reasons) > 0:
		return "a step did not finish: " + refused.Reasons[0]
	case errors.As(err, &backend) && len(backend.Reasons) > 0:
		return "a step did not finish: " + backend.Reasons[0]
	}
	return "something did not work. The window says what to do"
}

// later is the window for the program behind it, which must be there before the window can open.
type later struct {
	ready chan struct{}
	to    window.Asker
}

func (l *later) set(to window.Asker) {
	l.to = to
	close(l.ready)
}

func (l *later) get(ctx context.Context) (window.Asker, error) {
	select {
	case <-l.ready:
		return l.to, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (l *later) Secret(ctx context.Context, q question.Secret) ([]byte, error) {
	to, err := l.get(ctx)
	if err != nil {
		return nil, err
	}
	return to.Secret(ctx, q)
}

func (l *later) Choose(ctx context.Context, c question.Choice) ([]byte, error) {
	to, err := l.get(ctx)
	if err != nil {
		return nil, err
	}
	return to.Choose(ctx, c)
}

func (l *later) PINs(ctx context.Context, p question.PINs) ([][]byte, error) {
	to, err := l.get(ctx)
	if err != nil {
		return nil, err
	}
	return to.PINs(ctx, p)
}

func (l *later) Confirm(ctx context.Context, p question.Plan) error {
	to, err := l.get(ctx)
	if err != nil {
		return err
	}
	return to.Confirm(ctx, p)
}

func (l *later) Begin(ctx context.Context, s question.Step) error {
	to, err := l.get(ctx)
	if err != nil {
		return err
	}
	return to.Begin(ctx, s)
}

func (l *later) Hold(ctx context.Context) (func(), error) {
	to, err := l.get(ctx)
	if err != nil {
		return nil, err
	}
	return to.Hold(ctx)
}
