package window

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// board is a made-up program. Its state is a text with a number.
type board struct {
	mu     sync.Mutex
	number int64
	text   string
	newer  chan struct{} // closed when the state changes
	acts   []string
	onAct  func(context.Context) error

	waiting atomic.Int32 // the calls of View that run
	most    atomic.Int32 // the most of them at one time
	calls   atomic.Int32
	ended   chan error // why a View ended without a state
}

func newBoard(text string) *board {
	return &board{number: 1, text: text, newer: make(chan struct{}), ended: make(chan error, 1000)}
}

func (b *board) set(text string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.number++
	b.text = text
	close(b.newer)
	b.newer = make(chan struct{})
}

func (b *board) View(ctx context.Context, after int64) (int64, any, error) {
	b.calls.Add(1)
	b.most.Store(max(b.most.Load(), b.waiting.Add(1)))
	defer b.waiting.Add(-1)
	for {
		b.mu.Lock()
		number, text, newer := b.number, b.text, b.newer
		b.mu.Unlock()
		if number > after {
			return number, map[string]string{"text": text}, nil
		}
		select {
		case <-newer:
		case <-ctx.Done():
			b.ended <- ctx.Err()
			return 0, nil, ctx.Err()
		}
	}
}

// wish is the only message that the board knows.
type wish struct {
	Do  string   `json:"do"`
	For string   `json:"for,omitempty"`
	All []string `json:"all,omitempty"`
}

func (b *board) Act(ctx context.Context, act Message) error {
	var w wish
	if err := act.Read(&w); err != nil {
		return err
	}
	b.mu.Lock()
	b.acts = append(b.acts, w.Do)
	onAct := b.onAct
	b.mu.Unlock()
	if onAct != nil {
		return onAct(ctx)
	}
	return nil
}

func (b *board) Preview(_ context.Context, want Message) (any, error) {
	var w wish
	if err := want.Read(&w); err != nil {
		return nil, err
	}
	return map[string]string{"will": w.Do + " " + w.For}, nil
}

func (b *board) taken() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.Join(b.acts, " ")
}

// message is a request as the app page sends it.
func message(path, body string) request {
	r := request{address: AppOrigin + path, method: "POST", body: body, script: true, origin: AppOrigin, kind: jsonKind}
	if strings.HasPrefix(path, viewPath) {
		r.method, r.origin = "GET", ""
	}
	return r
}

func ask(t *testing.T, k *talk, r request) answer {
	t.Helper()
	u, err := url.Parse(r.address)
	if err != nil {
		t.Fatal(err)
	}
	return k.answer(r, u)
}

func later(t *testing.T, k *talk, r request) <-chan answer {
	t.Helper()
	out := make(chan answer, 1)
	go func() { out <- ask(t, k, r) }()
	return out
}

// soon waits for an answer.
func soon(t *testing.T, from <-chan answer) answer {
	t.Helper()
	select {
	case a := <-from:
		return a
	case <-time.After(10 * time.Second):
		t.Fatal("no answer came")
		panic("unreachable")
	}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("this did not happen in time: %s", what)
}

func never() bool { return false }

func TestAMessageIsTakenInItsFormOnly(t *testing.T) {
	b := newBoard("home")
	k := newTalk(t.Context(), b, never)
	with := func(r request, change func(*request)) request {
		change(&r)
		return r
	}
	const act = `{"do":"start"}`
	for name, c := range map[string]struct {
		r    request
		code int
	}{
		"the state of now":                    {message("/view?after=0", ""), 200},
		"an act":                              {message("/act", act), 202},
		"a preview":                           {message("/preview", act), 200},
		"an act of the largest size":          {message("/act", act+strings.Repeat(" ", maxMessage-len(act))), 202},
		"an act that is too large":            {message("/act", act+strings.Repeat(" ", maxMessage-len(act)+1)), 413},
		"a preview that is too large":         {message("/preview", `{"do":"`+strings.Repeat("a", maxMessage)+`"}`), 413},
		"an unknown member":                   {message("/act", `{"do":"start","yes":true}`), 400},
		"an unknown member of a preview":      {message("/preview", `{"do":"start","yes":true}`), 400},
		"a member in other letters":           {message("/act", `{"Do":"start"}`), 400},
		"a member twice":                      {message("/act", `{"do":"start","do":"stop"}`), 400},
		"a member of another kind":            {message("/act", `{"do":1}`), 400},
		"a null":                              {message("/act", `{"do":null}`), 400},
		"no object":                           {message("/act", `["do"]`), 400},
		"two objects":                         {message("/act", act+act), 400},
		"nothing":                             {message("/act", ""), 400},
		"no JSON":                             {message("/act", "do=start"), 400},
		"no UTF-8":                            {message("/act", "{\"do\":\"\xff\"}"), 400},
		"an act with a query":                 {message("/act?do=start", act), 400},
		"a view without a number":             {message("/view", ""), 400},
		"a view with an empty number":         {message("/view?after=", ""), 400},
		"a view after a negative number":      {message("/view?after=-1", ""), 400},
		"a view with a sign":                  {message("/view?after=+1", ""), 400},
		"a view with a number that is no one": {message("/view?after=1e3", ""), 400},
		"a view with a very long number":      {message("/view?after="+strings.Repeat("0", 1000), ""), 400},
		"a view with a number above the rest": {message("/view?after=9999999999999999", ""), 400},
		"a view with two numbers":             {message("/view?after=0&after=1", ""), 400},
		"a view with an unknown member":       {message("/view?after=0&all=1", ""), 400},
		"a view with a body":                  {with(message("/view?after=0", ""), func(r *request) { r.body = act }), 400},
		"a view that is sent":                 {with(message("/view?after=0", ""), func(r *request) { r.method, r.origin = "POST", AppOrigin }), 405},
		"an act that is read":                 {with(message("/act", ""), func(r *request) { r.method = "GET" }), 405},
		"a preview that is read":              {with(message("/preview", ""), func(r *request) { r.method = "GET" }), 405},
		"an act of the question page":         {with(message("/act", act), func(r *request) { r.origin = "https://ask-ritueel.invalid" }), 403},
		"an act of a page without an origin":  {with(message("/act", act), func(r *request) { r.origin = "null" }), 403},
		"an act that hides its origin":        {with(message("/act", act), func(r *request) { r.origin = "" }), 403},
		"a view of another origin":            {with(message("/view?after=0", ""), func(r *request) { r.origin = "https://example.com" }), 403},
		"a view that does not say its kind":   {with(message("/view?after=0", ""), func(r *request) { r.kind = "" }), 403},
		"an act of a form":                    {with(message("/act", act), func(r *request) { r.kind = "text/plain" }), 403},
		"an act of a frame or a picture":      {with(message("/act", act), func(r *request) { r.script = false }), 403},
		"the window goes to a view":           {with(message("/view?after=0", ""), func(r *request) { r.script, r.page = false, true }), 403},
	} {
		a := soon(t, later(t, k, c.r))
		if a.code != c.code {
			t.Errorf("%s gave %d, want %d", name, a.code, c.code)
		}
		if a.code != 200 && strings.ContainsAny(string(a.body), "{\"") {
			t.Errorf("%s got %q", name, a.body)
		}
	}
	if got := b.taken(); got != "start start" {
		t.Errorf("the program took %q", got)
	}
}

func TestTheAnswersAreJSON(t *testing.T) {
	k := newTalk(t.Context(), newBoard("<b> é"), never)
	for path, want := range map[string]string{
		"/view?after=0": `{"number":1,"view":{"text":"<b> é"}}`,
		"/preview":      `{"will":"start <x>"}`,
	} {
		a := soon(t, later(t, k, message(path, map[bool]string{true: `{"do":"start","for":"<x>"}`}[path == "/preview"])))
		var got, wanted any
		if err := errors.Join(json.Unmarshal(a.body, &got), json.Unmarshal([]byte(want), &wanted)); err != nil || fmt.Sprint(got) != fmt.Sprint(wanted) {
			t.Errorf("%s gave %s, %v", path, a.body, err)
		}
		if a.headers[0] != [2]string{"Content-Type", "application/json"} {
			t.Errorf("%s has the headers %v", path, a.headers)
		}
	}
}

func TestAViewWaitsForANewerState(t *testing.T) {
	b := newBoard("one")
	k := newTalk(t.Context(), b, never)
	wait := later(t, k, message("/view?after=1", ""))
	eventually(t, "the wait", func() bool { return b.waiting.Load() == 1 })
	// The page goes on with everything else in the meantime.
	if a := ask(t, k, message("/preview", `{"do":"start"}`)); a.code != 200 {
		t.Errorf("a preview beside a wait gave %d", a.code)
	}
	if a := ask(t, k, message("/act", `{"do":"start"}`)); a.code != 202 {
		t.Errorf("an act beside a wait gave %d", a.code)
	}
	select {
	case a := <-wait:
		t.Fatalf("the wait ended with %d, %s", a.code, a.body)
	case <-time.After(50 * time.Millisecond):
	}
	b.set("two")
	if a := soon(t, wait); a.code != 200 || !strings.Contains(string(a.body), `"number":2`) || !strings.Contains(string(a.body), "two") {
		t.Errorf("the wait gave %d, %s", a.code, a.body)
	}
}

func TestManyWaitsLeaveOne(t *testing.T) {
	b := newBoard("one")
	k := newTalk(t.Context(), b, never)
	const many = 200
	answers := make(chan answer, many)
	for range many {
		go func() { answers <- ask(t, k, message("/view?after=1", "")) }()
	}
	for range many - 1 {
		if a := soon(t, answers); a.code != 409 {
			t.Fatalf("an older wait gave %d, %s", a.code, a.body)
		}
	}
	eventually(t, "the last wait", func() bool { return b.waiting.Load() == 1 })
	b.set("two")
	if a := soon(t, answers); a.code != 200 {
		t.Errorf("the last wait gave %d", a.code)
	}
	if most := b.most.Load(); most != 1 {
		t.Errorf("%d calls of the program ran at one time", most)
	}
}

func TestOnlySoManyMessagesAreUnderWay(t *testing.T) {
	k := newTalk(t.Context(), newBoard("one"), never)
	release := make(chan struct{})
	for i := range maxTalks {
		if !k.begin(func() { <-release }) {
			t.Fatalf("message %d is refused", i+1)
		}
	}
	if k.begin(func() {}) {
		t.Error("one more message is under way")
	}
	close(release)
	eventually(t, "a free place", func() bool { return k.begin(func() {}) })
}

// A program that does not look at its context holds one call, and no more than one waits behind it.
func TestAProgramThatDoesNotListenIsAskedOnce(t *testing.T) {
	d := &deaf{release: make(chan struct{})}
	k := newTalk(t.Context(), d, never)
	first := later(t, k, message("/view?after=0", ""))
	eventually(t, "the first call", func() bool { return d.calls.Load() == 1 })
	second := later(t, k, message("/view?after=0", ""))
	select {
	case <-second:
		t.Fatal("two calls at one time")
	case <-time.After(30 * time.Millisecond):
	}
	third := later(t, k, message("/view?after=0", ""))
	if a := soon(t, second); a.code != 409 {
		t.Errorf("the second message gave %d", a.code)
	}
	close(d.release)
	if a, b := soon(t, first), soon(t, third); a.code != 409 || b.code != 200 {
		t.Errorf("the first message gave %d and the last one %d", a.code, b.code)
	}
	if got := d.calls.Load(); got != 2 {
		t.Errorf("the program was asked %d times", got)
	}
}

type deaf struct {
	board
	calls   atomic.Int32
	release chan struct{}
}

func (d *deaf) View(context.Context, int64) (int64, any, error) {
	d.calls.Add(1)
	<-d.release
	return 7, "x", nil
}

func TestAQuestionEndsAWaitAndTellsNothing(t *testing.T) {
	var open atomic.Bool
	b := newBoard("one")
	k := newTalk(t.Context(), b, open.Load)
	wait := later(t, k, message("/view?after=1", ""))
	eventually(t, "the wait", func() bool { return b.waiting.Load() == 1 })
	open.Store(true)
	k.leave()
	if a := soon(t, wait); a.code != 409 || strings.Contains(string(a.body), "one") {
		t.Errorf("the wait gave %d, %s", a.code, a.body)
	}
	if err := <-b.ended; !errors.Is(err, context.Canceled) {
		t.Errorf("the program heard %v", err)
	}
	calls := b.calls.Load()
	for _, r := range []request{message("/view?after=0", ""), message("/act", `{"do":"start"}`), message("/preview", `{"do":"start"}`)} {
		if a := ask(t, k, r); a.code != 409 {
			t.Errorf("%s with an open question gave %d", r.address, a.code)
		}
	}
	if b.calls.Load() != calls || b.taken() != "" {
		t.Error("the program heard of a message while a question was open")
	}
}

// A state that is ready at the moment when the question opens stays with ritueel.
func TestAStateThatComesWithAQuestionIsNotGiven(t *testing.T) {
	var open atomic.Bool
	d := &deaf{release: make(chan struct{})}
	k := newTalk(t.Context(), d, open.Load)
	wait := later(t, k, message("/view?after=0", ""))
	eventually(t, "the call", func() bool { return d.calls.Load() == 1 })
	open.Store(true)
	close(d.release)
	if a := soon(t, wait); a.code != 409 {
		t.Errorf("the state was given: %d, %s", a.code, a.body)
	}
}

func TestTheEndOfTheWindowEndsAWait(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	b := newBoard("one")
	k := newTalk(ctx, b, never)
	wait := later(t, k, message("/view?after=1", ""))
	eventually(t, "the wait", func() bool { return b.waiting.Load() == 1 })
	cancel()
	if a := soon(t, wait); a.code != 409 {
		t.Errorf("the wait gave %d", a.code)
	}
}

func TestOneActAtATime(t *testing.T) {
	b := newBoard("one")
	release := make(chan struct{})
	b.onAct = func(ctx context.Context) error {
		<-release
		return ctx.Err()
	}
	k := newTalk(t.Context(), b, never)
	first := later(t, k, message("/act", `{"do":"start"}`))
	eventually(t, "the first act", func() bool { return b.taken() == "start" })
	if a := ask(t, k, message("/act", `{"do":"stop"}`)); a.code != 409 {
		t.Errorf("an act beside another one gave %d", a.code)
	}
	k.leave() // The page was loaded anew. An act that was taken goes on.
	close(release)
	if a := soon(t, first); a.code != 202 {
		t.Errorf("the first act gave %d", a.code)
	}
	if got := b.taken(); got != "start" {
		t.Errorf("the program took %q", got)
	}
}

func TestAnErrorOfTheProgramSaysNothingToThePage(t *testing.T) {
	b := newBoard("one")
	k := newTalk(t.Context(), b, never)
	for _, c := range []struct {
		err  error
		code int
	}{
		{errors.New("/home/person/keys cannot be read"), 500},
		{fmt.Errorf("%w: /home/person/keys", ErrNotNow), 409},
		{fmt.Errorf("%w: /home/person/keys", ErrMessage), 400},
	} {
		b.onAct = func(context.Context) error { return c.err }
		if a := ask(t, k, message("/act", `{"do":"start"}`)); a.code != c.code || strings.Contains(string(a.body), "person") {
			t.Errorf("%v gave %d, %s", c.err, a.code, a.body)
		}
	}
}

// A program that gives a state which is not newer would make the page ask again at once, for ever.
func TestAStateThatIsNotNewerIsAFault(t *testing.T) {
	d := &deaf{release: make(chan struct{})}
	close(d.release)
	k := newTalk(t.Context(), d, never)
	if a := ask(t, k, message("/view?after=7", "")); a.code != 500 {
		t.Errorf("the old state gave %d, %s", a.code, a.body)
	}
}

func TestAMessageIsReadStrictly(t *testing.T) {
	m, err := NewMessage(`{"do":"start","for":"me","at":3}`)
	if err != nil {
		t.Fatal(err)
	}
	if word, err := m.Word("do"); word != "start" || err != nil {
		t.Errorf("the word is %q, %v", word, err)
	}
	for _, member := range []string{"at", "Do", "yes"} {
		if word, err := m.Word(member); word != "" || !errors.Is(err, ErrMessage) {
			t.Errorf("the member %s gave %q, %v", member, word, err)
		}
	}
	var w wish
	if err := m.Read(&w); !errors.Is(err, ErrMessage) || w.Do != "" {
		t.Errorf("an unknown member gave %v and %+v", err, w)
	}
	for _, text := range []string{"", "[]", `{"a":1} x`, `{"a":1,"a":2}`, `{"a":0.5}`, `{"a":"` + strings.Repeat("x", maxMessage) + `"}`} {
		if _, err := NewMessage(text); !errors.Is(err, ErrMessage) {
			t.Errorf("%.20q gave %v", text, err)
		}
	}
}
