package window

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"ritueel.id/ritueel/internal/window/browser"
	"ritueel.id/ritueel/internal/window/devtools"
	"ritueel.id/ritueel/internal/window/question"
)

const (
	// startWait is the longest time that the browser gets to show its window and to pass the checks.
	startWait = 30 * time.Second
	// callWait is the longest time that the browser gets for one command.
	callWait = 10 * time.Second
	// watchEvery is the time between two looks at the memory of the browser.
	watchEvery = time.Second
)

// Window is one window. It is an [Asker].
type Window struct {
	browser *browser.Browser
	client  *devtools.Client
	desk    *question.Desk
	server  server
	steps   chan string
	protect func(context.Context) error // browser.Protect, which a test replaces
	page    string                      // the target of the window, which is also the number of its frame
	session string

	going sync.Mutex // one change of the page at a time

	mu      sync.Mutex
	origins map[int64]string // the script contexts of the window, with the origin that the browser names
	at      string           // the address where the window is
	place   string           // the address of the app page, to come back to

	ending  sync.Once
	done    chan struct{}
	doneErr error
	stop    context.CancelFunc
}

var _ Asker = (*Window)(nil)

// trial is what only a test of this package can change. Its zero value is what the program does.
type trial struct {
	newer   bool   // takes a browser that is newer than the newest one that was tested
	pattern string // the file that says where the kernel sends core dumps, or empty for the one of the kernel
}

// Open starts the browser, checks it, and shows the app page. When the error is nil, the caller calls Close. The window
// also ends with ctx. A computer that cannot have a window gives a [*browser.Refusal], whose text names the command line.
//
// The caller has protected the memory of ritueel itself before (record 0017, rules 1 and 2; atoom.id/common/harden,
// Process). Open cannot check that: the package harden does not tell whether Process has run.
func Open(ctx context.Context, o Options) (*Window, error) {
	home := ""
	if o.Getenv != nil {
		home = o.Getenv("HOME")
	}
	binary, err := browser.Find(home)
	if err != nil {
		return nil, err
	}
	return open(ctx, o, binary, trial{})
}

func open(ctx context.Context, o Options, binary string, t trial) (*Window, error) {
	if o.App == nil {
		return nil, errors.New("window: there is no app page")
	}
	run, stop := context.WithCancel(ctx)
	w := &Window{
		steps:   make(chan string, 1),
		origins: map[int64]string{},
		place:   AppOrigin + "/",
		done:    make(chan struct{}),
		stop:    stop,
	}
	desk, err := question.NewDesk((*shower)(w))
	if err != nil {
		stop()
		return nil, err
	}
	w.desk = desk
	w.server = server{app: o.App, desk: desk, step: w.step, place: w.appPlace}

	// The events start before Start returns. They wait here until the window knows its browser.
	known := make(chan struct{})
	b, err := browser.Start(browser.Options{
		Binary: binary, Address: AppOrigin + "/", Headless: o.Headless, Getenv: o.Getenv, CorePattern: t.pattern,
		Handler: func(e devtools.Event) {
			<-known
			w.event(e)
		},
	})
	if err != nil {
		stop()
		desk.Close()
		return nil, err
	}
	w.browser, w.client, w.protect = b, b.Client(), b.Protect
	close(known)
	go w.watch(run)

	start, cancel := context.WithTimeout(run, startWait)
	defer cancel()
	if err := w.prepare(start, binary, t.newer); err != nil {
		if gone := w.client.Err(); gone != nil && ctx.Err() == nil {
			err = &browser.Refusal{Why: "the browser ended while it started"}
		}
		return nil, errors.Join(err, w.Close())
	}
	return w, nil
}

// prepare finds the window, checks the browser and shows the app page.
func (w *Window) prepare(ctx context.Context, binary string, newer bool) error {
	if err := w.find(ctx); err != nil {
		return err
	}
	if err := w.check(ctx, binary, newer); err != nil {
		return err
	}
	for _, c := range []struct {
		session, method string
		params          any
	}{
		{"", "Target.setDiscoverTargets", map[string]any{"discover": true}},
		{w.session, "Inspector.enable", nil},
		{w.session, "Page.enable", nil},
		{w.session, "Runtime.enable", nil},
		{w.session, "Runtime.addBinding", map[string]any{"name": question.Binding}},
		{w.session, "Fetch.enable", map[string]any{"patterns": []any{map[string]any{"urlPattern": "*"}}}},
	} {
		if err := w.client.Call(ctx, c.session, c.method, c.params, nil); err != nil {
			return err
		}
	}
	return w.navigate(ctx, AppOrigin+"/")
}

type target struct {
	ID   string `json:"targetId"`
	Type string `json:"type"`
	URL  string `json:"url"`
}

// find waits for the page of the window and attaches to it.
func (w *Window) find(ctx context.Context) error {
	for {
		var all struct {
			Targets []target `json:"targetInfos"`
		}
		if err := w.client.Call(ctx, "", "Target.getTargets", nil, &all); err != nil {
			return err
		}
		for _, t := range all.Targets {
			if t.Type == "page" {
				session, err := w.attach(ctx, t.ID)
				w.mu.Lock()
				w.page, w.session = t.ID, session
				w.mu.Unlock()
				return err
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("window: the browser shows no window: %w", ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func (w *Window) attach(ctx context.Context, id string) (string, error) {
	var to struct {
		Session string `json:"sessionId"`
	}
	err := w.client.Call(ctx, "", "Target.attachToTarget", map[string]any{"targetId": id, "flatten": true}, &to)
	return to.Session, err
}

// The two scripts of the check. Each waits until the browser's own page has its answer, and gives it as text.
const (
	extensionsScript = `new Promise(done => {
  const look = () => {
    const text = document.body?.innerText ?? '';
    try { JSON.parse(text); done(text); } catch { setTimeout(look, 20); }
  };
  look();
})`
	policiesScript = `import('chrome://resources/js/cr.js').then(cr => new Promise(done => {
  cr.addWebUiListener('policies-updated', (names, values) => done(JSON.stringify(values)));
  chrome.send('listenPoliciesUpdates');
}))`
)

// check asks the browser itself for its version, its extensions and its policies.
func (w *Window) check(ctx context.Context, binary string, newer bool) error {
	var version struct {
		Product string `json:"product"`
	}
	if err := w.client.Call(ctx, "", "Browser.getVersion", nil, &version); err != nil {
		return err
	}
	if err := judgeVersion(version.Product, newer); err != nil {
		return err
	}
	text, err := w.ownPage(ctx, "chrome://extensions-internals/", extensionsScript)
	if err != nil {
		return err
	}
	if err := judgeExtensions(text, binary); err != nil {
		return err
	}
	if text, err = w.ownPage(ctx, "chrome://policy/", policiesScript); err != nil {
		return err
	}
	return judgePolicies(text)
}

// ownPage opens a page of the browser itself, which nobody sees, and returns what a script finds there.
func (w *Window) ownPage(ctx context.Context, address, script string) (string, error) {
	fail := func(err error) (string, error) {
		return "", fmt.Errorf("window: the browser does not answer the check of %s: %w", address, err)
	}
	var made target
	if err := w.client.Call(ctx, "", "Target.createTarget", map[string]any{"url": address, "hidden": true, "background": true}, &made); err != nil {
		return fail(err)
	}
	defer func() { _ = w.client.Call(ctx, "", "Target.closeTarget", map[string]any{"targetId": made.ID}, nil) }()
	session, err := w.attach(ctx, made.ID)
	if err != nil {
		return fail(err)
	}
	for {
		var out struct {
			Result struct {
				Value string `json:"value"`
			} `json:"result"`
			Exception json.RawMessage `json:"exceptionDetails"`
		}
		err := w.client.Call(ctx, session, "Runtime.evaluate", map[string]any{
			// The first document of a new page is an empty one, where the script finds nothing.
			"expression":    "location.href === " + quote(address) + " ? " + script + " : ''",
			"awaitPromise":  true,
			"returnByValue": true,
		}, &out)
		if err == nil && out.Exception == nil && out.Result.Value != "" {
			return out.Result.Value, nil
		}
		var refused *devtools.CallError
		if err != nil && !errors.As(err, &refused) {
			return fail(err)
		}
		select {
		case <-ctx.Done():
			return fail(ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func quote(text string) string {
	out, _ := json.Marshal(text)
	return string(out)
}

// watch ends the window with its context or with the browser, and looks at the memory of the browser while a question
// is open.
func (w *Window) watch(ctx context.Context) {
	tick := time.NewTicker(watchEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			w.end()
			return
		case <-w.client.Done():
			w.end()
			return
		case <-tick.C:
		}
		if !w.desk.Open() {
			continue
		}
		if err := w.protect(ctx); err != nil && w.client.Err() == nil && ctx.Err() == nil && w.desk.Unsafe(err) {
			_ = (*shower)(w).Show(ctx)
		}
	}
}

// end answers the open question with no, ends the browser and deletes its folder.
func (w *Window) end() {
	w.ending.Do(func() {
		w.desk.Close()
		w.stop()
		w.doneErr = w.browser.Stop()
		close(w.done)
	})
}

// Close ends the window and returns when nothing of it is left. A second call returns the same. It does nothing for a nil
// window, which is what [Open] returns with an error.
func (w *Window) Close() error {
	if w == nil {
		return nil
	}
	w.end()
	<-w.done
	return w.doneErr
}

// Done is closed when the window has ended and nothing of it is left.
func (w *Window) Done() <-chan struct{} { return w.done }

// Steps gives the names of the steps that the app page asks for: one at a time, and none while a question is open. It is
// only a wish. The program decides what the step is and asks for the yes itself.
func (w *Window) Steps() <-chan string { return w.steps }

func (w *Window) step(name string) bool {
	select {
	case w.steps <- name:
		return true
	default:
		return false
	}
}

// Secret asks for a PIN or a passphrase on the question page ([question.Desk.Secret]).
func (w *Window) Secret(ctx context.Context, q question.Secret) ([]byte, error) {
	return w.desk.Secret(ctx, q)
}

// Confirm asks for the yes to a plan on the question page ([question.Desk.Confirm]).
func (w *Window) Confirm(ctx context.Context, p question.Plan) error { return w.desk.Confirm(ctx, p) }

// Hold keeps the app page away for a whole piece of work ([question.Desk.Hold]). While the window is held the app page can
// ask for no step.
func (w *Window) Hold(ctx context.Context) (release func(), err error) { return w.desk.Hold(ctx) }

// shower is the window as the desk uses it.
type shower Window

// Safe looks at the memory of every process of the browser.
func (s *shower) Safe(ctx context.Context) error {
	err := s.protect(ctx)
	if err != nil && s.client.Err() != nil {
		return question.ErrClosed
	}
	return err
}

// Show sends the window to the question page.
func (s *shower) Show(ctx context.Context) error {
	return (*Window)(s).navigate(ctx, question.Origin+"/")
}

// Leave sends the window back to the app page, to the place where it was, or to the quiet page while the window is held.
func (s *shower) Leave() {
	w := (*Window)(s)
	w.going.Lock()
	defer w.going.Unlock()
	if w.desk.Open() {
		return
	}
	to := w.appPlace()
	if w.desk.Held() {
		to = question.Origin + "/"
	}
	ctx, cancel := context.WithTimeout(context.Background(), callWait)
	defer cancel()
	_ = w.goTo(ctx, to)
}

// appPlace is the address of the app page where the window was last.
func (w *Window) appPlace() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.place
}

// asking reports whether the window belongs on the question page.
func (w *Window) asking() bool { return w.desk.Open() || w.desk.Held() }

func (w *Window) navigate(ctx context.Context, address string) error {
	w.going.Lock()
	defer w.going.Unlock()
	return w.goTo(ctx, address)
}

// goTo changes the page of the window. The lock going is held. It must not run on the goroutine of the events, which has
// to answer the request for the new page.
func (w *Window) goTo(ctx context.Context, address string) error {
	ctx, cancel := context.WithTimeout(ctx, callWait)
	defer cancel()
	var out struct {
		Failed string `json:"errorText"`
	}
	if err := w.client.Call(ctx, w.session, "Page.navigate", map[string]any{"url": address}, &out); err != nil {
		return err
	}
	if out.Failed != "" {
		return fmt.Errorf("window: the page did not load: %s", out.Failed)
	}
	return nil
}

// event takes one event of the browser. It runs on one goroutine, in the order of the events.
func (w *Window) event(e devtools.Event) {
	w.mu.Lock()
	page, session := w.page, w.session
	w.mu.Unlock()
	if e.Session == "" {
		w.browserEvent(e, page)
		return
	}
	if e.Session != session {
		return
	}
	switch e.Method {
	case "Fetch.requestPaused":
		w.requested(e, page)
	case "Runtime.bindingCalled":
		w.said(e)
	case "Runtime.executionContextCreated":
		var p struct {
			Context struct {
				ID     int64  `json:"id"`
				Origin string `json:"origin"`
				Aux    struct {
					Frame   string `json:"frameId"`
					Default bool   `json:"isDefault"`
				} `json:"auxData"`
			} `json:"context"`
		}
		// Only the page itself counts, not a frame in it and not a script world beside it.
		if json.Unmarshal(e.Params, &p) == nil && p.Context.Aux.Frame == page && p.Context.Aux.Default {
			w.setOrigin(p.Context.ID, p.Context.Origin)
		}
	case "Runtime.executionContextDestroyed":
		var p struct {
			ID int64 `json:"executionContextId"`
		}
		if json.Unmarshal(e.Params, &p) == nil {
			w.setOrigin(p.ID, "")
		}
	case "Runtime.executionContextsCleared":
		w.mu.Lock()
		clear(w.origins)
		w.mu.Unlock()
	case "Page.frameNavigated":
		w.arrived(e, page)
	case "Page.navigatedWithinDocument":
		var p struct {
			Frame string `json:"frameId"`
			URL   string `json:"url"`
		}
		if json.Unmarshal(e.Params, &p) == nil && p.Frame == page {
			w.remember(p.URL)
		}
	case "Inspector.targetCrashed":
		go w.end()
	}
}

func (w *Window) setOrigin(id int64, origin string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.origins, id)
	if origin != "" {
		w.origins[id] = origin
	}
}

// browserEvent takes an event about the browser as a whole. The window has one page: another one is closed at once.
func (w *Window) browserEvent(e devtools.Event, page string) {
	switch e.Method {
	case "Target.targetCreated":
		var p struct {
			Info target `json:"targetInfo"`
		}
		if json.Unmarshal(e.Params, &p) == nil && p.Info.ID != page && p.Info.Type == "page" {
			w.call("Target.closeTarget", "", map[string]any{"targetId": p.Info.ID})
		}
	case "Target.targetDestroyed", "Target.targetCrashed", "Target.detachedFromTarget":
		var p struct {
			ID string `json:"targetId"`
		}
		if json.Unmarshal(e.Params, &p) == nil && p.ID == page && page != "" {
			go w.end()
		}
	}
}

// call sends a command from the goroutine of the events. A command that fails leaves the window as it is.
func (w *Window) call(method, session string, params any) {
	ctx, cancel := context.WithTimeout(context.Background(), callWait)
	defer cancel()
	_ = w.client.Call(ctx, session, method, params, nil)
}

// arrived takes the end of a change of the page. While a question is open or the window is held, the window belongs on the
// question page: a person who went back, with a key for example, is sent there again.
func (w *Window) arrived(e devtools.Event, page string) {
	var p struct {
		Frame struct {
			ID       string `json:"id"`
			Parent   string `json:"parentId"`
			URL      string `json:"url"`
			Fragment string `json:"urlFragment"`
		} `json:"frame"`
	}
	if json.Unmarshal(e.Params, &p) != nil || p.Frame.ID != page || p.Frame.Parent != "" {
		return
	}
	w.mu.Lock()
	w.at = p.Frame.URL
	w.mu.Unlock()
	w.remember(p.Frame.URL + p.Frame.Fragment)
	if !w.asking() || strings.HasPrefix(p.Frame.URL, question.Origin+"/") {
		return
	}
	go func() {
		// A change that is under way may bring the window there already.
		w.going.Lock()
		defer w.going.Unlock()
		w.mu.Lock()
		at := w.at
		w.mu.Unlock()
		if !w.asking() || strings.HasPrefix(at, question.Origin+"/") {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), callWait)
		defer cancel()
		_ = w.goTo(ctx, question.Origin+"/")
	}()
}

// remember keeps the place of the app page.
func (w *Window) remember(address string) {
	if !strings.HasPrefix(address, AppOrigin+"/") {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.place = address
}

// said gives a message of a page to the desk, with the origin that the browser named for its script. The payload is cut
// out of the JSON text as it stands: a message that a question page sends has no character that JSON escapes.
func (w *Window) said(e devtools.Event) {
	var p struct {
		Name    string          `json:"name"`
		Payload json.RawMessage `json:"payload"`
		Context int64           `json:"executionContextId"`
	}
	if json.Unmarshal(e.Params, &p) != nil || p.Name != question.Binding {
		return
	}
	defer clear(p.Payload)
	w.mu.Lock()
	origin := w.origins[p.Context]
	w.mu.Unlock()
	text := p.Payload
	if len(text) < 2 || text[0] != '"' || bytes.IndexByte(text, '\\') >= 0 {
		text = nil
	} else {
		text = text[1 : len(text)-1]
	}
	w.desk.Message(origin, text)
}

// requested answers a request of the window. For an address that is not ritueel's the request fails in the browser and goes
// nowhere.
func (w *Window) requested(e devtools.Event, page string) {
	var p struct {
		ID      string `json:"requestId"`
		Frame   string `json:"frameId"`
		Kind    string `json:"resourceType"`
		Request struct {
			URL    string `json:"url"`
			Method string `json:"method"`
			Body   string `json:"postData"`
		} `json:"request"`
	}
	if json.Unmarshal(e.Params, &p) != nil {
		return
	}
	a, known := w.server.serve(request{
		address: p.Request.URL, method: p.Request.Method, body: p.Request.Body,
		page: p.Kind == "Document" && p.Frame == page,
	})
	if !known {
		w.call("Fetch.failRequest", w.session, map[string]any{"requestId": p.ID, "errorReason": "BlockedByClient"})
		return
	}
	headers := make([]map[string]string, len(a.headers))
	for i, h := range a.headers {
		headers[i] = map[string]string{"name": h[0], "value": h[1]}
	}
	w.call("Fetch.fulfillRequest", w.session, map[string]any{
		"requestId": p.ID, "responseCode": a.code, "responseHeaders": headers, "body": base64.StdEncoding.EncodeToString(a.body),
	})
}
