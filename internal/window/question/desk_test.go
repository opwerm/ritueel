package question

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"atoom.id/common/harden"
)

// screen is a window that loads the page as a browser does, and keeps what it saw.
type screen struct {
	desk   *Desk
	unsafe error

	mu    sync.Mutex
	pages []string
	left  int
	shown chan string // the number of each page
}

var numberOf = regexp.MustCompile(`data-number="([^"]*)"`)

func (s *screen) Safe(context.Context) error { return s.unsafe }

func (s *screen) Show(context.Context) error {
	f, ok := s.desk.Get("/")
	if !ok {
		return errors.New("no page")
	}
	s.mu.Lock()
	s.pages = append(s.pages, string(f.Body))
	s.mu.Unlock()
	s.shown <- numberOf.FindStringSubmatch(string(f.Body))[1]
	return nil
}

func (s *screen) Leave() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.left++
}

func (s *screen) last() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pages[len(s.pages)-1]
}

func newScreen(t *testing.T) (*Desk, *screen) {
	t.Helper()
	s := &screen{shown: make(chan string, 10)}
	d, err := NewDesk(s)
	if errors.Is(err, harden.ErrUnsupported) {
		t.Skip("this system has no locked memory for a secret")
	}
	if err != nil {
		t.Fatal(err)
	}
	s.desk = d
	t.Cleanup(d.Close)
	return d, s
}

func (d *Desk) say(number string, words ...string) bool {
	return d.Message(Origin, []byte(number+" "+strings.Join(words, " ")))
}

// add and addTo are the message for characters that were typed into the first field, and into any field.
func add(text string) string { return addTo(0, text) }

func addTo(at int, text string) string {
	return fmt.Sprintf("add %d %s", at, hex.EncodeToString([]byte(text)))
}

type ended struct {
	text string
	err  error
}

func secretOf(ctx context.Context, d *Desk, q Secret) <-chan ended {
	out := make(chan ended, 1)
	go func() {
		secret, err := d.Secret(ctx, q)
		out <- ended{string(secret), err}
	}()
	return out
}

func confirmOf(ctx context.Context, d *Desk, p Plan) <-chan error {
	out := make(chan error, 1)
	go func() { out <- d.Confirm(ctx, p) }()
	return out
}

func take[T any](t *testing.T, from <-chan T) T {
	t.Helper()
	select {
	case v := <-from:
		return v
	case <-time.After(5 * time.Second):
		t.Fatal("nothing came")
		panic("unreachable")
	}
}

var pin = Secret{Title: "The PIN of the root card", Label: "PIN"}

const digest = "1f2e3d4c5b6a79880123456789abcdef0123456789abcdef0123456789abcdef"

func plan() Plan {
	return Plan{
		Name: "example-root", Words: []string{"One line."}, Signatures: 2, Cards: []Card{{"root card A", "10000001"}}, Digest: digest,
		Again: func(context.Context) (string, error) { return digest, nil },
	}
}

// isEmpty checks that nothing of what was typed is left in the locked memory.
func (d *Desk) isEmpty(t *testing.T) {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	for i, e := range d.entries {
		if strings.Trim(string(e.typed.Bytes()), "\x00") != "" || e.size != 0 || e.over {
			t.Errorf("what was typed into field %d is still in the memory", i)
		}
	}
}

func TestASecretIsWhatWasTyped(t *testing.T) {
	d, s := newScreen(t)
	for name, c := range map[string]struct {
		words []string
		want  string
		err   error
	}{
		"key by key":              {[]string{add("a"), add("b"), "done 2"}, "ab", nil},
		"the last one taken back": {[]string{add("a"), add("é"), "back 0", add("c"), "done 2"}, "ac", nil},
		"nothing to take back":    {[]string{"back 0", add("a"), "done 1"}, "a", nil},
		"started again":           {[]string{add("wrong"), "clear 0", add("right"), "done 5"}, "right", nil},
		"in one piece":            {[]string{add("a whole né"), "done 10"}, "a whole né", nil},
		"a lost key":              {[]string{add("a"), "done 2"}, "", ErrLost},
		"a tab":                   {[]string{add("a\tb")}, "", ErrCharacter},
		"too long":                {[]string{add(strings.Repeat("a", MaxSecret)), add("b")}, "", ErrTooLong},
		"as long as can be":       {[]string{add(strings.Repeat("a", MaxSecret)), "done 4096"}, strings.Repeat("a", MaxSecret), nil},
		"no":                      {[]string{add("a"), "no"}, "", ErrNo},
	} {
		t.Run(name, func(t *testing.T) {
			end := secretOf(t.Context(), d, pin)
			number := take(t, s.shown)
			for _, w := range c.words {
				if !d.say(number, w) {
					t.Errorf("%q did not count", w)
				}
			}
			if got := take(t, end); got.text != c.want || !errors.Is(got.err, c.err) {
				t.Errorf("the end is %q, %v", got.text, got.err)
			}
			if d.say(number, "no") {
				t.Error("a word after the end counts")
			}
			d.isEmpty(t)
			if f, ok := d.Get("/"); !ok || strings.Contains(string(f.Body), "<input") || strings.Contains(string(f.Body), "<button") {
				t.Error("the question is followed by something else than the quiet page")
			}
		})
	}
}

func TestAnEmptyAnswerCountsOnlyWhereItMay(t *testing.T) {
	d, s := newScreen(t)
	end := secretOf(t.Context(), d, pin)
	if d.say(take(t, s.shown), "done 0") {
		t.Error("an empty answer counts")
	}
	d.Close()
	take(t, end)

	d, s = newScreen(t)
	q := pin
	q.MayBeEmpty = true
	end = secretOf(t.Context(), d, q)
	d.say(take(t, s.shown), "done 0")
	if got := take(t, end); got.err != nil || got.text != "" {
		t.Errorf("the empty answer gave %q, %v", got.text, got.err)
	}
}

func TestWhatDoesNotCount(t *testing.T) {
	d, s := newScreen(t)
	end := confirmOf(t.Context(), d, plan())
	number := take(t, s.shown)
	name := hex.EncodeToString([]byte("example-root"))
	for what, m := range map[string]struct{ origin, text string }{
		"the app page":            {"https://ritueel.invalid", number + " yes " + name},
		"an unknown page":         {"", number + " yes " + name},
		"a page without a number": {Origin, "yes " + name},
		"another number":          {Origin, newNumber() + " yes " + name},
		"no number":               {Origin, " yes " + name},
		"an unknown word":         {Origin, number + " start"},
		"a word for a secret":     {Origin, number + " done 1"},
		"no hexadecimal digits":   {Origin, number + " yes example-root"},
		"nothing":                 {Origin, ""},
	} {
		before := d.Refused()
		if d.Message(m.origin, []byte(m.text)) || d.Refused() != before+1 {
			t.Errorf("%s counts", what)
		}
	}
	select {
	case err := <-end:
		t.Fatalf("the question ended: %v", err)
	default:
	}
	if !d.say(number, "yes", name) {
		t.Error("the right answer does not count after them")
	}
	if err := take(t, end); err != nil {
		t.Error(err)
	}
	// The second click of a double click, and the same yes for the next question.
	if d.say(number, "yes", name) {
		t.Error("the yes counts twice")
	}
	end = confirmOf(t.Context(), d, plan())
	next := take(t, s.shown)
	if next == number || d.say(number, "yes", name) {
		t.Error("the yes counts for the next question")
	}
	d.say(next, "no")
	if err := take(t, end); !errors.Is(err, ErrNo) {
		t.Error(err)
	}
}

func TestAPageThatIsLoadedAgainStartsEmpty(t *testing.T) {
	d, s := newScreen(t)
	end := secretOf(t.Context(), d, pin)
	first := take(t, s.shown)
	d.say(first, add("abc"))
	_ = s.Show(t.Context())
	second := take(t, s.shown)
	if d.say(first, add("d")) {
		t.Error("the old page still counts")
	}
	d.say(second, add("e"))
	d.say(second, "done 1")
	if got := take(t, end); got.text != "e" {
		t.Errorf("the secret is %q", got.text)
	}
}

func TestTheYesToAPlan(t *testing.T) {
	d, s := newScreen(t)
	broken := errors.New("broken")
	answer := func(end <-chan error, names ...string) error {
		for _, n := range names {
			d.say(take(t, s.shown), "yes", hex.EncodeToString([]byte(n)))
		}
		return take(t, end)
	}
	if err := answer(confirmOf(t.Context(), d, plan()), "Example-Root", " example-root "); err != nil {
		t.Errorf("the right name in the second try gave %v", err)
	}
	if !strings.Contains(s.last(), "This is not what the page asks for.") {
		t.Error("the page does not say why it asks again")
	}
	if err := answer(confirmOf(t.Context(), d, plan()), "a", "b", ""); !errors.Is(err, ErrWrongName) || !errors.Is(err, ErrNo) {
		t.Errorf("three wrong names gave %v", err)
	}
	p := plan()
	p.Again = func(context.Context) (string, error) { return strings.Repeat("0", 64), nil }
	if err := answer(confirmOf(t.Context(), d, p), "example-root"); !errors.Is(err, ErrPlanChanged) {
		t.Errorf("a changed plan gave %v", err)
	}
	p.Again = func(context.Context) (string, error) { return digest, broken }
	if err := answer(confirmOf(t.Context(), d, p), "example-root"); !errors.Is(err, broken) {
		t.Errorf("a plan that cannot be read gave %v", err)
	}
	if s.left != 4 {
		t.Errorf("the window went back %d times", s.left)
	}
}

func TestAYesDoesNotOutliveTheWindowOrTheContext(t *testing.T) {
	yes := "yes " + hex.EncodeToString([]byte("example-root"))
	d, s := newScreen(t)
	p := plan()
	p.Again = func(context.Context) (string, error) { d.Close(); return digest, nil }
	end := confirmOf(t.Context(), d, p)
	d.say(take(t, s.shown), yes)
	if err := take(t, end); !errors.Is(err, ErrClosed) {
		t.Errorf("the window ended while the plan was read again: %v", err)
	}
	d, s = newScreen(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p.Again = func(context.Context) (string, error) { cancel(); return digest, nil }
	end = confirmOf(ctx, d, p)
	d.say(take(t, s.shown), yes)
	if err := take(t, end); !errors.Is(err, context.Canceled) {
		t.Errorf("the context ended while the plan was read again: %v", err)
	}
}

// Between the end of the secret and the page that says why, there is no moment in which another question could open. That
// page would then stand before the question, and nobody could answer it.
func TestTheStopPageComesInOneStepWithTheEndOfTheSecret(t *testing.T) {
	d, s := newScreen(t)
	const lookers = 4
	for range 500 {
		end := secretOf(t.Context(), d, pin)
		take(t, s.shown)
		after := make(chan kind, lookers)
		for range lookers {
			go func() {
				for {
					if !d.mu.TryLock() {
						continue
					}
					open := d.open
					d.mu.Unlock()
					if open != aForm {
						after <- open
						return
					}
				}
			}()
		}
		if !d.Unsafe(errors.New("swap appeared")) {
			t.Fatal("nothing was taken away")
		}
		take(t, end)
		for range lookers {
			if take(t, after) != aStop {
				t.Fatal("the desk was free for another question before the stop page came")
			}
		}
	}
}

func TestAPlanThatTheCallerChangesStaysAsItWasShown(t *testing.T) {
	d, s := newScreen(t)
	p := plan()
	end := confirmOf(t.Context(), d, p)
	take(t, s.shown)
	p.Words[0], p.Cards[0].Name = "Something else.", "another card"
	_ = s.Show(t.Context())
	if text := s.last(); strings.Contains(text, "else") || strings.Contains(text, "another") {
		t.Error("the page shows the change")
	}
	d.say(take(t, s.shown), "no")
	if err := take(t, end); !errors.Is(err, ErrNo) {
		t.Errorf("the no gave %v", err)
	}
}

func TestQuestionsThatAreNotComplete(t *testing.T) {
	d, _ := newScreen(t)
	if _, err := d.Secret(t.Context(), Secret{Title: "x"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("a secret without a label gave %v", err)
	}
	for name, change := range map[string]func(*Plan){
		"no name":         func(p *Plan) { p.Name, p.Email = "", "alex@example.org" },
		"a hidden space":  func(p *Plan) { p.Name = "example-root " },
		"two spaces":      func(p *Plan) { p.Name = "example  root" },
		"a backslash":     func(p *Plan) { p.Name = `example\root` },
		"a strange name":  func(p *Plan) { p.Name = "ex\u0430mple" },
		"a strange email": func(p *Plan) { p.Name, p.Email = "ex\u0430mple", "ex\u0430mple@example.org" },
		"a long name":     func(p *Plan) { p.Name = strings.Repeat("a", maxName+1) },
		"no words":        func(p *Plan) { p.Words = nil },
		"no digest":       func(p *Plan) { p.Digest = digest[:8] },
		"another digest":  func(p *Plan) { p.Digest = strings.ToUpper(digest) },
		"no second look":  func(p *Plan) { p.Again = nil },
		"less than none ": func(p *Plan) { p.Signatures = -1 },
	} {
		p := plan()
		change(&p)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second) // A plan that is taken waits for an answer.
		if err := d.Confirm(ctx, p); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s gave %v", name, err)
		}
		cancel()
	}
}

func TestOneQuestionAtATime(t *testing.T) {
	d, s := newScreen(t)
	end := secretOf(t.Context(), d, pin)
	number := take(t, s.shown)
	if _, err := d.Secret(t.Context(), pin); !errors.Is(err, ErrBusy) {
		t.Errorf("a second secret gave %v", err)
	}
	if err := d.Confirm(t.Context(), plan()); !errors.Is(err, ErrBusy) {
		t.Errorf("a plan beside it gave %v", err)
	}
	d.say(number, "no")
	take(t, end)
}

func TestTheEndOfTheWindowAndOfTheContext(t *testing.T) {
	d, s := newScreen(t)
	ctx, cancel := context.WithCancel(t.Context())
	end := secretOf(ctx, d, pin)
	d.say(take(t, s.shown), add("a"))
	cancel()
	if got := take(t, end); !errors.Is(got.err, context.Canceled) || got.text != "" {
		t.Errorf("the end of the context gave %q, %v", got.text, got.err)
	}
	yes := confirmOf(t.Context(), d, plan())
	take(t, s.shown)
	d.Close()
	if err := take(t, yes); !errors.Is(err, ErrClosed) || !errors.Is(err, ErrNo) {
		t.Errorf("the end of the window gave %v", err)
	}
	if _, err := d.Secret(t.Context(), pin); !errors.Is(err, ErrClosed) {
		t.Errorf("a question after it gave %v", err)
	}
}

func TestNoFieldWhenTheWindowIsNotSafe(t *testing.T) {
	d, s := newScreen(t)
	s.unsafe = errors.New("this computer has <swap>")
	_, err := d.Secret(t.Context(), pin)
	if !errors.Is(err, ErrUnsafe) || !errors.Is(err, s.unsafe) {
		t.Fatalf("the question gave %v", err)
	}
	number := take(t, s.shown)
	if text := s.last(); strings.Contains(text, "<input") || !strings.Contains(text, "this computer has &lt;swap&gt;.") {
		t.Errorf("the page is %s", text)
	}
	if d.say(number, add("a")) || d.say(number, "no") || !d.say(number, "leave") {
		t.Error("the page can say more than that it was read")
	}

	// It stops being safe while the field is there. A plan is not taken away.
	s.unsafe = nil
	end := secretOf(t.Context(), d, pin)
	d.say(take(t, s.shown), add("a"))
	if !d.Unsafe(errors.New("swap appeared")) {
		t.Error("nothing was taken away")
	}
	if got := take(t, end); !errors.Is(got.err, ErrUnsafe) || got.text != "" {
		t.Errorf("the end is %q, %v", got.text, got.err)
	}
	_ = s.Show(t.Context())
	take(t, s.shown)
	if strings.Contains(s.last(), "<input") {
		t.Error("the page has a field")
	}
	yes := confirmOf(t.Context(), d, plan())
	number = take(t, s.shown)
	if d.Unsafe(errors.New("swap appeared")) {
		t.Error("the plan was taken away")
	}
	d.say(number, "no")
	if err := take(t, yes); !errors.Is(err, ErrNo) {
		t.Errorf("the no gave %v", err)
	}
}

func TestThePageShowsHostileTextAsText(t *testing.T) {
	d, s := newScreen(t)
	end := secretOf(t.Context(), d, Secret{Title: `<script>x</script>`, Label: "PIN \u202e", Lines: []string{`" onload="x`, "p\u0430ypal"}, Note: "<b>"})
	number := take(t, s.shown)
	text := s.last()
	for _, bad := range []string{"<script>x", "<b>", "\u202e", "\u0430", `" onload="`} {
		if strings.Contains(text, bad) {
			t.Errorf("the page holds %q", bad)
		}
	}
	for _, want := range []string{`PIN \u202e`, `p\u0430ypal`, "&lt;script&gt;"} {
		if !strings.Contains(text, want) {
			t.Errorf("the page does not hold %q", want)
		}
	}
	d.say(number, "no")
	take(t, end)
}

// The page of a new PIN is the yes of the person, so it shows the end of the number that is printed on the card.
func TestThePageOfANewPINShowsTheDigitsOfTheCard(t *testing.T) {
	d, s := newScreen(t)
	q := newRootPIN
	q.Digits = "0101"
	end := chooseOf(t.Context(), d, q)
	number := take(t, s.shown)
	if text := s.last(); !strings.Contains(text, "The number on the card ends with <strong>0101</strong>.") {
		t.Errorf("the page does not show the digits: %s", text)
	}
	d.say(number, "no")
	take(t, end)

	end = chooseOf(t.Context(), d, newRootPIN)
	number = take(t, s.shown)
	if strings.Contains(s.last(), "The number on the card") {
		t.Error("the page speaks of digits that nobody gave")
	}
	d.say(number, "no")
	take(t, end)

	q.Digits = "01<b>"
	if _, err := d.Choose(t.Context(), q); !errors.Is(err, ErrInvalid) {
		t.Errorf("digits that are none: %v", err)
	}
	p := newPassphrase
	p.Digits = "0101"
	if _, err := d.Choose(t.Context(), p); !errors.Is(err, ErrInvalid) {
		t.Errorf("a passphrase with digits of a card: %v", err)
	}
}

func TestNoNameLooksLikeAnother(t *testing.T) {
	seen := map[string]string{}
	for _, name := range []string{
		"root c\u0430rd", `root c\u0430rd`, `root c\\u0430rd`, "root card", "root  card", `root\x20 card`, " root card", "root card ", "root card\n",
		"root card\xff", "root card\ufffd", `root card\xff`, "root card, serial 10000001",
	} {
		shown := shownAs(name)
		if other, ok := seen[shown]; ok {
			t.Errorf("%q and %q are both shown as %q", name, other, shown)
		}
		seen[shown] = name
		if strings.Contains(shown, "  ") || strings.TrimSpace(shown) != shown {
			t.Errorf("%q is shown as %q, and a page drops spaces", name, shown)
		}
	}
	if got := shownAs("The root signs example-ci."); got != "The root signs example-ci." {
		t.Errorf("an ordinary line is shown as %q", got)
	}

	d, s := newScreen(t)
	p := plan()
	p.Cards = []Card{{Name: "root card A, serial 10000001", Serial: "99999999"}}
	end := confirmOf(t.Context(), d, p)
	number := take(t, s.shown)
	if text := s.last(); !strings.Contains(text, `<dt>Serial number of this card</dt><dd class="exact">99999999</dd>`) {
		t.Errorf("the serial number has no place of its own: %s", text)
	}
	d.say(number, "no")
	if err := take(t, end); !errors.Is(err, ErrNo) {
		t.Errorf("the no gave %v", err)
	}
}

func TestThePageLoadsOnlyItsOwnFiles(t *testing.T) {
	d, _ := newScreen(t)
	address := regexp.MustCompile(`(?:src|href)="([^"]*)"`)
	for _, m := range address.FindAllStringSubmatch(pageText, -1) {
		if _, ok := d.Get(m[1]); !ok {
			t.Errorf("the page asks for %s, which is not there", m[1])
		}
	}
	for _, bad := range []string{"http:", "https:", "innerHTML", "eval(", "import ", "fetch("} {
		if strings.Contains(string(script)+string(style)+pageText, bad) {
			t.Errorf("a file of the page holds %q", bad)
		}
	}
	if _, ok := d.Get("/other.js"); ok {
		t.Error("the page has a file that nobody wrote")
	}
}
