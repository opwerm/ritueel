package window

import (
	"bytes"
	"context"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/window/browser"
	"ritueel.id/ritueel/internal/window/question"
)

// checkWait is the longest time for one check of the start.
const checkWait = 10 * time.Second

// The pages of the checks, beside the question page itself.
const (
	leftPage  = AppOrigin + "/left"
	afterPage = AppOrigin + "/after"
	innerPage = question.Origin + "/inner"
)

//go:embed checkpage
var checkFiles embed.FS

// probe is what the window has instead of its app page and its questions while the checks run. The checks use the window
// itself, because the browser does not give every setting to a page without a window: WebRTC in a hidden page sends
// packets, whatever the flags say.
type probe struct {
	server server
	desk   *question.Desk // of its own, for a made-up question
	show   func(context.Context) error
	change func(request, answer) answer // see trial

	reasons chan []string // why the browser did not keep a page that was left
	words   chan [2]string

	mu    sync.Mutex
	typed []byte // the made-up text, as it came
	other int    // the messages of the question page that are not one key press
}

func newProbe(change func(request, answer) answer) (*probe, error) {
	files, err := fs.Sub(checkFiles, "checkpage")
	if err != nil {
		return nil, err
	}
	p := &probe{change: change, reasons: make(chan []string, 8), words: make(chan [2]string, 8)}
	if p.desk, err = question.NewDesk((*probeShower)(p)); err != nil {
		return nil, err
	}
	p.server = server{
		app: files, desk: p.desk,
		step:  func(string) bool { return false },
		place: func() string { return AppOrigin + "/" },
	}
	return p, nil
}

// probeShower is the window as the desk of the probe uses it.
type probeShower probe

func (s *probeShower) Safe(context.Context) error     { return nil } // The text is no secret.
func (s *probeShower) Show(ctx context.Context) error { return s.show(ctx) }
func (s *probeShower) Leave()                         {}

// serve answers as the window does later, with the same rules for the app page and for the question page. Three pages have
// fewer rules, because the browser would keep no page with the rules of the others and would show no frame in it.
func (p *probe) serve(r request) (answer, bool) {
	a, ok := p.server.serve(r)
	switch r.address {
	case leftPage:
		a = plainPage(`<iframe hidden src="` + innerPage + `"></iframe>`)
	case afterPage, innerPage:
		a = plainPage("")
	}
	if p.change != nil {
		a = p.change(r, a)
	}
	return a, ok
}

func plainPage(more string) answer {
	return answer{
		code: 200,
		headers: [][2]string{
			{"Content-Type", types[".html"]},
			{"Content-Security-Policy", "default-src 'none'; frame-src " + question.Origin},
		},
		body: []byte(`<!doctype html><html lang="en"><meta name="color-scheme" content="light dark"><title>ritueel checks the browser</title>` +
			`<h1>ritueel checks the browser</h1>` + more + `</html>`),
	}
}

// hear takes a message of a page. One word is a page that says who it is. Everything else goes to the desk, as later.
func (p *probe) hear(origin string, text []byte) {
	if len(text) > 0 && bytes.IndexByte(text, ' ') < 0 {
		select {
		case p.words <- [2]string{string(text), origin}:
		default:
		}
		return
	}
	counted := p.desk.Message(origin, text)
	p.mu.Lock()
	defer p.mu.Unlock()
	part := bytes.Split(text, []byte(" "))
	if counted && len(part) == 3 && string(part[1]) == "add" {
		if one, err := hex.DecodeString(string(part[2])); err == nil && utf8.RuneCount(one) == 1 {
			p.typed = append(p.typed, one...)
			return
		}
	}
	p.other++
}

// notKept takes the event in which the browser says why it did not keep a page that was left.
func (p *probe) notKept(params json.RawMessage) {
	var e struct {
		All []struct {
			Reason string `json:"reason"`
		} `json:"notRestoredExplanations"`
	}
	if json.Unmarshal(params, &e) != nil {
		return
	}
	reasons := make([]string, len(e.All))
	for i, r := range e.All {
		reasons[i] = r.Reason
	}
	select {
	case p.reasons <- reasons:
	default:
	}
}

// probing returns the probe while the checks run, and nil after them.
func (w *Window) probing() *probe {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.probe
}

func (w *Window) setProbe(p *probe) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.probe = p
}

// check asks the browser itself for its version, its extensions and its policies, and then tries what the settings do. A
// version that ritueel never saw starts when it passes.
func (w *Window) check(ctx context.Context, binary string, t trial) error {
	var says struct {
		Product string `json:"product"`
	}
	if err := w.client.Call(ctx, "", "Browser.getVersion", nil, &says); err != nil {
		return err
	}
	version, err := judgeVersion(says.Product)
	if err != nil {
		return err
	}
	run := func(what string, f func(context.Context) error) error {
		begin := time.Now()
		limited, cancel := context.WithTimeout(ctx, checkWait)
		defer cancel()
		err := f(limited)
		if t.lap != nil {
			t.lap(what, time.Since(begin))
		}
		var refusal *browser.Refusal
		switch {
		case err == nil:
			return nil
		case ctx.Err() != nil:
			return ctx.Err()
		case errors.As(err, &refusal):
			return refusal
		case errors.Is(err, context.DeadlineExceeded):
			err = errors.New("it did not answer in time")
		}
		return &browser.Refusal{Why: fmt.Sprintf("version %s of the browser does not pass the check of %s: %s", version, what, jsonset.Escape(err.Error()))}
	}

	// These two use pages of their own, so they run beside the others.
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	parts := make(chan error, 2)
	go func() {
		parts <- run("the extensions", func(ctx context.Context) error {
			text, err := w.ownPage(ctx, "chrome://extensions-internals/", extensionsScript)
			if err != nil {
				return err
			}
			return judgeExtensions(text, binary)
		})
	}()
	go func() {
		parts <- run("the policies of this computer", func(ctx context.Context) error {
			text, err := w.ownPage(ctx, "chrome://policy/", policiesScript)
			if err != nil {
				return err
			}
			return judgePolicies(text)
		})
	}()
	err = w.tryWindow(ctx, run, t)
	if err != nil {
		stop()
	}
	for range cap(parts) {
		if other := <-parts; err == nil && other != nil {
			err = other
			stop()
		}
	}
	return err
}

// tryWindow tries the settings in the window itself, one after the other. The window belongs to the app page after it.
func (w *Window) tryWindow(ctx context.Context, run func(string, func(context.Context) error) error, t trial) error {
	p, err := newProbe(t.change)
	if err != nil {
		return err
	}
	defer p.desk.Close()
	w.setProbe(p)
	defer w.setProbe(nil)
	for _, c := range []struct {
		what string
		f    func(context.Context) error
	}{
		{"the way to the network", w.checkAddresses}, // The first one: ritueel does not answer the window yet.
		{"the app page", func(ctx context.Context) error { return w.checkAppPage(ctx, p) }},
		{"WebRTC", w.checkWebRTC},
		{"the separate processes", w.checkProcesses},
		{"the page cache", func(ctx context.Context) error { return w.checkPageCache(ctx, p) }},
		{"the question page", func(ctx context.Context) error { return w.checkQuestionPage(ctx, p) }},
	} {
		if err := run(c.what, c.f); err != nil {
			return err
		}
	}
	return nil
}

// checkAddresses goes to addresses for which ritueel does not answer. The browser must fail to find each of them. An
// address in numbers needs no search, so for it this failure can only come from the rule that sends every name nowhere.
// "localhost" is a name that the browser knows by itself. The last address is one for documents (RFC 5737) and comes after
// the others: a browser that breaks the rule does not get that far.
func (w *Window) checkAddresses(ctx context.Context) error {
	for _, address := range []string{"http://127.0.0.1/", "http://localhost/", "http://192.0.2.1/"} {
		var out struct {
			Failed string `json:"errorText"`
		}
		if err := w.client.Call(ctx, w.session, "Page.navigate", map[string]any{"url": address}, &out); err != nil {
			return err
		}
		if out.Failed != "net::ERR_NAME_NOT_RESOLVED" {
			return fmt.Errorf("it tried to reach %s (%q)", address, out.Failed)
		}
	}
	return w.client.Call(ctx, w.session, "Fetch.enable", map[string]any{"patterns": []any{map[string]any{"urlPattern": "*"}}}, nil)
}

// load goes to a page of the checks and waits until all of it is there.
func (w *Window) load(ctx context.Context, address string) error {
	if err := w.navigate(ctx, address); err != nil {
		return err
	}
	_, err := w.evaluate(ctx, w.session, `new Promise(done => document.readyState === 'complete' ? done('') : addEventListener('load', () => done('')))`)
	return err
}

// evaluate runs a script in a page, as after a click of the person, and returns its text.
func (w *Window) evaluate(ctx context.Context, session, script string) (string, error) {
	var out struct {
		Result struct {
			Value any `json:"value"`
		} `json:"result"`
		Exception *struct {
			Text   string `json:"text"`
			Object struct {
				Description string `json:"description"`
			} `json:"exception"`
		} `json:"exceptionDetails"`
	}
	if err := w.client.Call(ctx, session, "Runtime.evaluate", map[string]any{
		"expression": script, "awaitPromise": true, "returnByValue": true, "userGesture": true,
	}, &out); err != nil {
		return "", err
	}
	if out.Exception != nil {
		why, _, _ := strings.Cut(out.Exception.Object.Description, "\n")
		return "", fmt.Errorf("%w: %s %s", errScript, out.Exception.Text, why)
	}
	text, _ := out.Result.Value.(string)
	return text, nil
}

var errScript = errors.New("a script of the check failed")

// checkAppPage tries what the rules of the app page must refuse. The page and its script came from ritueel, or there
// would be nothing to run.
func (w *Window) checkAppPage(ctx context.Context, p *probe) error {
	if err := w.load(ctx, AppOrigin+"/"); err != nil {
		return err
	}
	text, err := w.evaluate(ctx, w.session, `check.screen()`)
	if err != nil {
		return err
	}
	var saw struct{ Clicked, Opened, Full, Above bool }
	if err := json.Unmarshal([]byte(text), &saw); err != nil {
		return errScript
	}
	switch {
	case !saw.Clicked:
		return errors.New("it does not take a click for a click, so what it refuses says nothing")
	case saw.Opened:
		return errors.New("the page can open another window")
	case saw.Full:
		return errors.New("the page can take the whole screen")
	case saw.Above:
		return errors.New("the page can open a window that stays above the others")
	}
	if err := w.checkPowers(ctx); err != nil {
		return err
	}
	return w.checkOrigin(ctx, p, "app", AppOrigin)
}

// checkPowers asks the browser which powers the page has. It must name the rules of the page as the reason of each no.
func (w *Window) checkPowers(ctx context.Context) error {
	var out struct {
		States []power `json:"states"`
	}
	if err := w.client.Call(ctx, w.session, "Page.getPermissionsPolicyState", map[string]any{"frameId": w.page}, &out); err != nil {
		return err
	}
	return judgePowers(out.States)
}

// checkOrigin lets the page speak and looks at the origin that the browser names for it. Every message that the page sent
// before has been heard when it returns.
func (w *Window) checkOrigin(ctx context.Context, p *probe, word, origin string) error {
	if _, err := w.evaluate(ctx, w.session, question.Binding+`(`+quote(word)+`); ''`); err != nil {
		return err
	}
	for {
		select {
		case heard := <-p.words:
			if heard[0] != word {
				continue
			}
			if heard[1] != origin {
				return fmt.Errorf("it names %q as the origin of a page of %s", heard[1], origin)
			}
			return nil
		case <-ctx.Done():
			return errors.New("a page cannot speak to ritueel")
		}
	}
}

// checkWebRTC lets the app page ask for the addresses of this computer, with a helper at a port of ritueel. The browser
// must try and end with no address, and no packet may come. Without a network WebRTC does not even try, whatever its
// settings are, so there is nothing to see then and the check is left out.
func (w *Window) checkWebRTC(ctx context.Context) error {
	if !hasRoute() {
		return nil
	}
	e, err := listen()
	if err != nil {
		return err
	}
	defer e.close()
	text, err := w.evaluate(ctx, w.session, fmt.Sprintf(`check.webrtc(%d)`, e.port()))
	if err != nil {
		return err
	}
	var saw struct{ Candidate, Tried bool }
	if err := json.Unmarshal([]byte(text), &saw); err != nil {
		return errScript
	}
	switch {
	case e.heard():
		return errors.New("it sent a packet past ritueel")
	case saw.Candidate:
		return errors.New("it opened a way past ritueel")
	case !saw.Tried:
		return errors.New("it did not try to send, so its silence says nothing")
	}
	return nil
}

// hasRoute reports whether this computer has a way to other computers. It asks the kernel only and sends nothing: the
// addresses are those for documents (RFC 5737 and RFC 3849).
func hasRoute() bool {
	for _, to := range [][2]string{{"udp4", "192.0.2.1:9"}, {"udp6", "[2001:db8::1]:9"}} {
		if c, err := net.Dial(to[0], to[1]); err == nil {
			_ = c.Close()
			return true
		}
	}
	return false
}

// ear is a port of the loopback address that is open for one check. It only tells whether a packet came: it reads none of
// it, and the kernel refuses to send anything from it.
type ear struct{ conn *net.UDPConn }

// listen opens an ear and tries it with one packet of its own.
func listen() (*ear, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	e := &ear{conn: conn}
	if err := e.silence(); err != nil {
		e.close()
		return nil, err
	}
	own, err := net.Dial("udp4", conn.LocalAddr().String())
	if err == nil {
		_, err = own.Write([]byte{0})
		_ = own.Close()
	}
	if err != nil || !e.heard() || e.heard() {
		e.close()
		return nil, errors.New("this computer does not deliver a packet to itself, so nothing can be heard")
	}
	return e, nil
}

// silence takes from the port the way to send.
func (e *ear) silence() error {
	raw, err := e.conn.SyscallConn()
	if err != nil {
		return err
	}
	var refused error
	if err := raw.Control(func(fd uintptr) { refused = unix.Shutdown(int(fd), unix.SHUT_WR) }); err != nil {
		return err
	}
	// The kernel says that nobody is connected, and shuts the way all the same.
	if refused != nil && !errors.Is(refused, unix.ENOTCONN) {
		return refused
	}
	return nil
}

func (e *ear) port() int { return e.conn.LocalAddr().(*net.UDPAddr).Port }

// heard takes one packet that is there and reports whether there was one. It does not wait.
func (e *ear) heard() bool {
	raw, err := e.conn.SyscallConn()
	if err != nil {
		return true
	}
	came := true
	if err := raw.Read(func(fd uintptr) bool {
		_, _, err := unix.Recvfrom(int(fd), make([]byte, 1), unix.MSG_DONTWAIT)
		came = !errors.Is(err, unix.EAGAIN)
		return true
	}); err != nil {
		return true
	}
	return came
}

func (e *ear) close() { _ = e.conn.Close() }

// checkProcesses shows a page with a frame of the other origin. The browser must list the frame as a page of its own, with
// a script engine of its own: each process has one.
func (w *Window) checkProcesses(ctx context.Context) error {
	if err := w.load(ctx, leftPage); err != nil {
		return err
	}
	all, err := w.targets(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(all, func(t target) bool { return t.Type == "iframe" && t.URL == innerPage })
	if i < 0 {
		return errors.New("two origins share one process")
	}
	session, err := w.attach(ctx, all[i].ID)
	if err != nil {
		return err
	}
	var outer, inner struct {
		ID string `json:"id"`
	}
	if err := w.client.Call(ctx, w.session, "Runtime.getIsolateId", nil, &outer); err != nil {
		return err
	}
	if err := w.client.Call(ctx, session, "Runtime.getIsolateId", nil, &inner); err != nil {
		return err
	}
	if outer.ID == "" || inner.ID == "" || outer.ID == inner.ID {
		return errors.New("two origins share one script engine")
	}
	return nil
}

// checkPageCache leaves the page of the check before, comes back to it, and looks whether it is still the same one. The
// browser must also say that its page cache is off: a page can be gone for another reason, which a later page may not have.
func (w *Window) checkPageCache(ctx context.Context, p *probe) error {
	if _, err := w.evaluate(ctx, w.session, `window.lives = 'yes'`); err != nil {
		return err
	}
	if err := w.load(ctx, afterPage); err != nil {
		return err
	}
	for len(p.reasons) > 0 {
		<-p.reasons
	}
	// The way back begins after the answer of this script, which would otherwise be lost with the page.
	if _, err := w.evaluate(ctx, w.session, `setTimeout(() => history.back()); ''`); err != nil {
		return err
	}
	for {
		back, err := w.evaluate(ctx, w.session, `location.href === `+quote(leftPage)+` && document.readyState === 'complete' ? window.lives ?? 'no' : ''`)
		if err == nil && back == "yes" {
			return errors.New("a page that was left lives on")
		}
		if err == nil && back == "no" {
			break
		}
		// The script is lost when the page changes under it.
		select {
		case <-ctx.Done():
			return errors.New("the way back to a page does not work")
		case <-time.After(5 * time.Millisecond):
		}
	}
	select {
	case reasons := <-p.reasons:
		if !slices.Contains(reasons, "BackForwardCacheDisabled") {
			return fmt.Errorf("it does not say that its page cache is off, only: %s", strings.Join(reasons, ", "))
		}
		return nil
	case <-ctx.Done():
		return errors.New("it does not say why a page that was left is gone")
	}
}

// madeUp is the text that the check types into the question page. It is no secret.
const madeUp = "Test 7é"

// checkQuestionPage types a made-up text on the question page. A key of a person can come between, because the window is
// there already, so it tries three times.
func (w *Window) checkQuestionPage(ctx context.Context, p *probe) error {
	var err error
	for range 3 {
		if err = w.typeOnce(ctx, p); err == nil || ctx.Err() != nil {
			return err
		}
	}
	return err
}

func (w *Window) typeOnce(ctx context.Context, p *probe) error {
	p.mu.Lock()
	clear(p.typed)
	p.typed, p.other = p.typed[:0], 0
	p.mu.Unlock()
	asking, cancel := context.WithCancel(ctx)
	shown, ended := make(chan error, 1), make(chan struct{})
	p.show = func(ctx context.Context) error {
		err := w.load(ctx, question.Origin+"/")
		shown <- err
		return err
	}
	go func() {
		defer close(ended)
		text, _ := p.desk.Secret(asking, question.Secret{
			Title: "ritueel checks the browser", Lines: []string{"Nothing is asked now. ritueel types a test text itself."}, Label: "Test",
		})
		clear(text)
	}()
	defer func() {
		cancel()
		<-ended
	}()
	select {
	case err := <-shown:
		if err != nil {
			return err
		}
	case <-ended:
		return errors.New("the question page could not be shown")
	}
	for _, c := range madeUp {
		for _, key := range []map[string]any{{"type": "keyDown", "text": string(c), "key": string(c)}, {"type": "keyUp", "key": string(c)}} {
			if err := w.client.Call(ctx, w.session, "Input.dispatchKeyEvent", key, nil); err != nil {
				return err
			}
		}
	}
	if err := w.checkOrigin(ctx, p, "ask", question.Origin); err != nil {
		return err
	}
	field, err := w.evaluate(ctx, w.session, `(f => f.type + ' ' + f.value)(document.getElementById('field'))`)
	if err != nil {
		return err
	}
	p.mu.Lock()
	typed, other := string(p.typed), p.other
	p.mu.Unlock()
	switch {
	case typed != madeUp || other > 0:
		return errors.New("the keys do not come one by one")
	case field != "password "+strings.Repeat("x", utf8.RuneCountInString(madeUp)):
		return errors.New("the field keeps what is typed")
	}
	return w.checkPowers(ctx)
}

// forget takes the pages of the checks out of the history of the window, which is on its first page after them. The browser
// refuses that until the new page has taken the place of the old one, which is so when it runs a script.
func (w *Window) forget(ctx context.Context) error {
	if _, err := w.evaluate(ctx, w.session, `''`); err != nil {
		return err
	}
	return w.client.Call(ctx, w.session, "Page.resetNavigationHistory", nil, nil)
}
