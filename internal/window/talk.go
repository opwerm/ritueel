package window

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"ritueel.id/ritueel/internal/strictjson"
)

// Program is what the app page talks to. The window carries the messages, looks at their form and at where they come from,
// and does not know what they mean.
//
// Each call has a goroutine of its own, so it may wait and it may use the window. The text of an error reaches nobody: what
// a person must know stands in the state of the app.
type Program interface {
	// View returns the state of the app and its number, as soon as that number is above after. The numbers start at 1, so
	// 0 asks for the state of now. ctx ends when nobody waits any more: the window closed, a question opened, the page was
	// loaded anew, or it asked again. There is one call at a time. What View returns is written as JSON and must not change
	// after that.
	View(ctx context.Context, after int64) (number int64, view any, err error)
	// Act takes one wish of the person. It is only a wish: the program decides what it means and asks for a yes itself. It
	// returns when the wish is taken, and not when the work is done. A second wish is refused while it runs. An error that
	// is no [ErrMessage] and no [ErrNotNow] is a fault of the program.
	Act(ctx context.Context, act Message) error
	// Preview returns what would come out of a wish, and changes nothing. There is one call at a time, and ctx ends as that
	// of View.
	Preview(ctx context.Context, want Message) (preview any, err error)
}

var (
	// ErrMessage marks a message that the program does not know, or that has a member that it does not know.
	ErrMessage = errors.New("window: this message is not known")
	// ErrNotNow marks a wish that the program cannot take now.
	ErrNotNow = errors.New("window: this cannot be asked now")
)

// Message is one message of the app page: a JSON object under the rules of package strictjson. A script in the page can
// write anything into it.
type Message struct{ text string }

// NewMessage checks the form of a message.
func NewMessage(text string) (Message, error) {
	if err := strictjson.Check([]byte(text), maxMessage); err != nil {
		return Message{}, fmt.Errorf("%w: %w", ErrMessage, err)
	}
	return Message{text: text}, nil
}

// Read fills a struct with the message. It is the only way to the whole of it, and a member that the struct does not have
// is an [ErrMessage].
func (m Message) Read(into any) error {
	if err := strictjson.Unmarshal([]byte(m.text), into, strictjson.Options{MaxBytes: maxMessage}); err != nil {
		return fmt.Errorf("%w: %w", ErrMessage, err)
	}
	return nil
}

// Word returns one member that is a text. It is for a message whose struct depends on a word in it.
func (m Message) Word(member string) (string, error) {
	var all map[string]any
	if err := m.Read(&all); err != nil {
		return "", err
	}
	word, ok := all[member].(string)
	if !ok {
		return "", fmt.Errorf("%w: it has no text %q", ErrMessage, member)
	}
	return word, nil
}

// The three messages.
const (
	viewPath    = "/view"    // GET with the query after=N, answered with {"number":N,"view":...} once the state is newer than N
	actPath     = "/act"     // POST, answered with 202 when the wish is taken
	previewPath = "/preview" // POST, answered with the preview
)

const (
	// maxMessage is the most bytes of the JSON of a message.
	maxMessage = 64 << 10
	// maxAfter is the most digits of the number in the query. JavaScript holds each such number exactly.
	maxAfter = 15
	// maxTalks is how many messages may be under way. An app page has three at most.
	maxTalks = 8
	// jsonKind is the kind that every message says it has, the one without a body too. A page of another origin cannot say
	// that without a question of the browser first, which gets no yes.
	jsonKind = "application/json"
)

// talk carries the messages between the app page and the program.
type talk struct {
	program Program
	ctx     context.Context // of the window
	asking  func() bool     // whether the window belongs on the question page
	room    chan struct{}   // one place for each message under way

	views, previews lane
	acting          sync.Mutex
}

func newTalk(ctx context.Context, p Program, asking func() bool) *talk {
	return &talk{
		program: p, ctx: ctx, asking: asking, room: make(chan struct{}, maxTalks),
		views: lane{place: make(chan struct{}, 1)}, previews: lane{place: make(chan struct{}, 1)},
	}
}

// isMessage reports whether an address is one for which the program may have to wait.
func isMessage(address string) bool {
	u, err := url.Parse(address)
	return err == nil && u.Scheme+"://"+u.Host == AppOrigin && isMessagePath(u.Path)
}

func isMessagePath(path string) bool {
	return path == viewPath || path == actPath || path == previewPath
}

// begin runs answer on a goroutine of its own. It returns false when too many messages are under way.
func (t *talk) begin(answer func()) bool {
	select {
	case t.room <- struct{}{}:
	default:
		return false
	}
	go func() {
		defer func() { <-t.room }()
		answer()
	}()
	return true
}

// leave ends what the app page waits for: the page goes away.
func (t *talk) leave() {
	t.views.end()
	t.previews.end()
}

func notNow() answer { return plain(409, appPolicy, "this cannot be asked now") }

// answer answers one message. It can take as long as the page stays. It is safe for a nil talk, which the checks of the
// start have.
func (t *talk) answer(r request, u *url.URL) answer {
	method := "POST"
	if u.Path == viewPath {
		method = "GET"
	}
	switch {
	case !r.script || r.kind != jsonKind || r.origin != AppOrigin && (r.origin != "" || method == "POST"):
		return plain(403, appPolicy, "refused")
	case r.method != method:
		return plain(405, appPolicy, "refused")
	case t == nil || t.asking():
		return notNow()
	case u.Path == viewPath:
		return t.view(r, u.RawQuery)
	case u.RawQuery != "":
		return plain(400, appPolicy, "this message is not known")
	case len(r.body) > maxMessage:
		return plain(413, appPolicy, "this message is too large")
	}
	m, err := NewMessage(r.body)
	if err != nil {
		return failed(err)
	}
	if u.Path == actPath {
		return t.act(m)
	}
	return t.preview(m)
}

func (t *talk) view(r request, query string) answer {
	digits, found := strings.CutPrefix(query, "after=")
	after, err := strconv.ParseUint(digits, 10, 63)
	if !found || len(digits) > maxAfter || err != nil || r.body != "" {
		return plain(400, appPolicy, "this message is not known")
	}
	return t.ask(&t.views, func(ctx context.Context) (any, error) {
		number, view, err := t.program.View(ctx, int64(after))
		if err == nil && number <= int64(after) {
			err = errors.New("window: the state is not newer")
		}
		return struct {
			Number int64 `json:"number"`
			View   any   `json:"view"`
		}{number, view}, err
	})
}

func (t *talk) preview(want Message) answer {
	return t.ask(&t.previews, func(ctx context.Context) (any, error) { return t.program.Preview(ctx, want) })
}

// ask lets the program answer with JSON. The page gets nothing of it when a question opened in the meantime.
func (t *talk) ask(l *lane, call func(context.Context) (any, error)) answer {
	ctx, leave, ok := l.enter(t.ctx)
	if !ok {
		return notNow()
	}
	defer leave()
	// The look comes after the place in the lane is taken. A question that opens later ends the lane ([shower.Show]).
	if t.asking() {
		return notNow()
	}
	out, err := call(ctx)
	if ctx.Err() != nil || t.asking() {
		return notNow()
	}
	if err != nil {
		return failed(err)
	}
	body, err := json.Marshal(out)
	if err != nil {
		return failed(err)
	}
	return reply(200, types[".json"], appPolicy, body)
}

// act gives a wish to the program. A wish is never ended half way: only the end of the window ends its context.
func (t *talk) act(m Message) answer {
	if !t.acting.TryLock() {
		return notNow()
	}
	defer t.acting.Unlock()
	if err := t.program.Act(t.ctx, m); err != nil {
		return failed(err)
	}
	return plain(202, appPolicy, "taken")
}

func failed(err error) answer {
	switch {
	case errors.Is(err, ErrMessage):
		return plain(400, appPolicy, "this message is not known")
	case errors.Is(err, ErrNotNow):
		return notNow()
	}
	return plain(500, appPolicy, "ritueel could not answer")
}

// lane lets one call through at a time. The newest one ends those before it, so a page that asks again and again has one
// call that runs and one that waits.
type lane struct {
	place chan struct{} // holds one thing while a call runs

	mu   sync.Mutex
	stop context.CancelFunc // of the newest call
}

func (l *lane) enter(ctx context.Context) (_ context.Context, leave func(), ok bool) {
	ctx, stop := context.WithCancel(ctx)
	l.mu.Lock()
	if l.stop != nil {
		l.stop()
	}
	l.stop = stop
	l.mu.Unlock()
	select {
	case l.place <- struct{}{}:
		return ctx, func() { stop(); <-l.place }, true
	case <-ctx.Done():
		stop()
		return nil, nil, false
	}
}

// end ends the newest call. The older ones have ended before.
func (l *lane) end() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stop != nil {
		l.stop()
	}
}
