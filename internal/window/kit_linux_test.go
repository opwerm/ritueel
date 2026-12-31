package window

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"ritueel.id/ritueel/internal/window/browser"
	"ritueel.id/ritueel/internal/window/devtools"
	"ritueel.id/ritueel/internal/window/question"
)

// testApp is the app page of the tests.
var testApp = fstest.MapFS{
	"index.html": {Data: []byte(`<!doctype html><html lang="en"><title>app</title><h1>app</h1><input id="in"><script src="/app.js"></script></html>`)},
	"app.js":     {Data: []byte(`window.loaded = true;`)},
}

// cannot skips a test that this computer cannot run. With RITUEEL_REQUIRE_WINDOW=1, which the recipe window-test sets, the
// test fails instead.
func cannot(t *testing.T, why error) {
	t.Helper()
	if os.Getenv("RITUEEL_REQUIRE_WINDOW") == "1" {
		t.Fatalf("RITUEEL_REQUIRE_WINDOW=1, and there is no window on this computer: %v", why)
	}
	t.Skipf("no window on this computer: %v", why)
}

// installed skips the test when this computer has no browser that the window can use.
func installed(t *testing.T) string {
	t.Helper()
	binary, err := browser.Find(os.Getenv("HOME"))
	if err != nil {
		cannot(t, err)
	}
	return binary
}

// kit is a window without a screen, with the hands of a person.
type kit struct {
	t *testing.T
	*Window
	board *board
}

// played opens a window without a screen. Where the kernel of this computer sends core dumps does not matter.
func played(ctx context.Context, t *testing.T, binary string, changed ...trial) (*Window, error) {
	t.Helper()
	return playedWith(ctx, t, binary, newBoard("home"), changed...)
}

func playedWith(ctx context.Context, t *testing.T, binary string, p Program, changed ...trial) (*Window, error) {
	t.Helper()
	pattern := filepath.Join(t.TempDir(), "core_pattern")
	if err := os.WriteFile(pattern, []byte("core\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var how trial
	if len(changed) > 0 {
		how = changed[0]
	}
	how.pattern = pattern
	return open(ctx, Options{App: testApp, Program: p, Getenv: os.Getenv, Headless: true}, binary, how)
}

func newKit(t *testing.T) *kit {
	t.Helper()
	b := newBoard("home")
	w, err := playedWith(t.Context(), t, installed(t), b)
	if err != nil && strings.Contains(err.Error(), "ritueel needs version") {
		cannot(t, err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := w.Close(); err != nil {
			t.Error(err)
		}
	})
	return &kit{t: t, Window: w, board: b}
}

func (k *kit) call(session, method string, params, result any) {
	k.t.Helper()
	if err := k.client.Call(k.t.Context(), session, method, params, result); err != nil {
		k.t.Fatal(err)
	}
}

// eval runs a script in the page and returns its value as text.
func (k *kit) eval(script string) string {
	k.t.Helper()
	text, err := k.try(script)
	if err != nil {
		k.t.Fatalf("%s: %v", script, err)
	}
	return text
}

func (k *kit) try(script string) (string, error) {
	var out struct {
		Result    struct{ Value any }
		Exception json.RawMessage `json:"exceptionDetails"`
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := k.client.Call(ctx, k.session, "Runtime.evaluate", map[string]any{"expression": script, "returnByValue": true, "awaitPromise": true}, &out)
	if err == nil && out.Exception != nil {
		err = fmt.Errorf("%s", out.Exception)
	}
	return fmt.Sprint(out.Result.Value), err
}

// leaveBy runs a script that leaves the page. The new page can be there before the script answered, and the browser says
// so in place of the answer: the way has started then. The caller waits for the page that it wants.
func (k *kit) leaveBy(script string) {
	k.t.Helper()
	_, err := k.try(script)
	var refused *devtools.CallError
	if errors.As(err, &refused) && refused.Code == -32000 && refused.Message == "Inspected target navigated or closed" {
		return
	}
	if err != nil {
		k.t.Fatalf("%s: %v", script, err)
	}
}

// until waits for a condition, which a script or Go code answers.
func (k *kit) until(what string, ok func() bool) {
	k.t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if ok() {
			return
		}
	}
	k.t.Fatalf("this did not happen in time: %s", what)
}

func (k *kit) page(what, script string) {
	k.t.Helper()
	k.until(what, func() bool {
		text, err := k.try(script)
		return err == nil && text == "true"
	})
}

// settled waits for a question whose title holds text, and for the end of the time in which its buttons do nothing.
func (k *kit) settled(title string) {
	k.t.Helper()
	k.page("the question "+title, `location.origin === '`+question.Origin+`' && document.readyState === 'complete' &&
		document.querySelector('h1').textContent.includes(`+quote(title)+`) && performance.now() > 900`)
}

func (k *kit) onApp() {
	k.t.Helper()
	k.page("the app page", `location.origin === '`+AppOrigin+`' && document.readyState === 'complete'`)
}

// quiet waits for the page of a held window on which nothing is asked.
func (k *kit) quiet() {
	k.t.Helper()
	k.page("the quiet page", `location.origin === '`+question.Origin+`' && document.readyState === 'complete' &&
		document.body.innerText.includes('ritueel is working') && document.body.innerText.includes('Nothing is asked now.')`)
}

// write presses one key after the other.
func (k *kit) write(text string) {
	k.t.Helper()
	for _, c := range text {
		k.call(k.session, "Input.dispatchKeyEvent", map[string]any{"type": "keyDown", "text": string(c), "key": string(c)}, nil)
		k.call(k.session, "Input.dispatchKeyEvent", map[string]any{"type": "keyUp", "key": string(c)}, nil)
	}
}

var keys = map[string]int{"Backspace": 8, "Enter": 13, "PageDown": 34, "End": 35, "Home": 36, "ArrowLeft": 37, "Delete": 46}

// press presses a key that is no character. A command is what the key does in an edit field on this system.
func (k *kit) press(key string, commands ...string) {
	k.t.Helper()
	down := map[string]any{"type": "keyDown", "key": key, "code": key, "windowsVirtualKeyCode": keys[key]}
	if len(commands) > 0 {
		down["commands"] = commands
	}
	if key == "Enter" {
		down["text"] = "\r"
	}
	k.call(k.session, "Input.dispatchKeyEvent", down, nil)
	k.call(k.session, "Input.dispatchKeyEvent", map[string]any{"type": "keyUp", "key": key, "code": key, "windowsVirtualKeyCode": keys[key]}, nil)
}

// click brings an element into the view and clicks it with the mouse, the given number of times in a row.
func (k *kit) click(id string, times int) {
	k.t.Helper()
	var at struct{ X, Y float64 }
	text := k.eval(`(() => { const e = document.getElementById('` + id + `'); e.scrollIntoView({block: 'nearest'}); const r = e.getBoundingClientRect(); return JSON.stringify({X: r.x + r.width / 2, Y: r.y + r.height / 2}); })()`)
	if err := json.Unmarshal([]byte(text), &at); err != nil {
		k.t.Fatal(err)
	}
	for i := 1; i <= times; i++ {
		for _, kind := range []string{"mousePressed", "mouseReleased"} {
			_ = k.client.Call(k.t.Context(), k.session, "Input.dispatchMouseEvent", map[string]any{"type": kind, "x": at.X, "y": at.Y, "button": "left", "clickCount": i}, nil)
		}
	}
}

type secretEnd struct {
	text string
	err  error
}

// ask opens a question for a secret and returns where its end comes.
func (k *kit) ask(q question.Secret) <-chan secretEnd {
	end := make(chan secretEnd, 1)
	go func() {
		secret, err := k.Secret(k.t.Context(), q)
		end <- secretEnd{string(secret), err}
	}()
	return end
}

func (k *kit) confirm(p question.Plan) <-chan error {
	end := make(chan error, 1)
	go func() { end <- k.Confirm(k.t.Context(), p) }()
	return end
}

// falsePage lets the app page speak as if it were the page of the open question whose title holds text: it knows the number
// of the question, says each word with it at once, and is refused each time. It returns the last number that it knew.
//
// It speaks before its first line of HTML, because the window does not stay there. On a busy computer the window can be away
// before the page spoke at all, so the page gets more than one chance, each time with the number of the moment.
func (k *kit) falsePage(title string, words ...string) (number string) {
	k.t.Helper()
	refused := k.desk.Refused()
	for left := 10; k.desk.Refused() < refused+len(words); left-- {
		if left == 0 {
			k.t.Fatal("the app page never spoke")
		}
		k.settled(title)
		number = k.eval(`document.body.dataset.number`)
		var added struct{ Identifier string }
		k.call(k.session, "Page.addScriptToEvaluateOnNewDocument", map[string]any{
			"source": `if (location.origin === '` + AppOrigin + `') for (const word of ` + quoteAll(words) + `) ritueel('` + number + ` ' + word);`,
		}, &added)
		k.call(k.session, "Page.navigate", map[string]any{"url": AppOrigin + "/"}, nil)
		k.settled(title)
		k.call(k.session, "Page.removeScriptToEvaluateOnNewDocument", map[string]any{"identifier": added.Identifier}, nil)
	}
	return number
}

func quoteAll(words []string) string {
	out, _ := json.Marshal(words)
	return string(out)
}

// take waits for the end of a question.
func take[T any](t *testing.T, from <-chan T) T {
	t.Helper()
	select {
	case v := <-from:
		return v
	case <-time.After(15 * time.Second):
		t.Fatal("the question did not end")
		panic("unreachable")
	}
}

func still[T any](t *testing.T, from <-chan T) {
	t.Helper()
	select {
	case v := <-from:
		t.Fatalf("the question ended: %v", v)
	case <-time.After(300 * time.Millisecond):
	}
}

var pinQuestion = question.Secret{Title: "The PIN of the root card", Lines: []string{"A wrong PIN spends a try."}, Label: "PIN"}

const testDigest = "1f2e3d4c5b6a79880123456789abcdef0123456789abcdef0123456789abcdef"

func testPlan() question.Plan {
	return question.Plan{
		Name: "example-root", Words: []string{"The root signs the certificate of the intermediate example-ci."}, Signatures: 5,
		Cards:  []question.Card{{Name: "root card A", Serial: "10000001"}},
		Digest: testDigest,
		Again:  func(context.Context) (string, error) { return testDigest, nil },
	}
}
