package window

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"ritueel.id/ritueel/internal/window/apppage"
	"ritueel.id/ritueel/internal/window/question"
)

// The real app page in the real window. The program behind it is made up: it has three states and one plan. What the page
// draws from each state is tested in ui/src/app, and here that the two parts fit each other.

const (
	nothingYet = `{"owners":[],"cards":[],"left":[]}`
	twoPlaces  = `{"owners":[],"cards":[],"left":[],"goal":{"id":"first-gpg","title":"Your GPG key","way":"gpg","place":"cards",
		"parts":["Your cards"],"at":0,"open":true,
		"steps":[{"kind":"end-places","part":0,"title":"Choose two places for files","needs":"two USB sticks"},
			{"kind":"yes","part":0,"title":"Say yes to this plan","needs":"nothing","covers":["One signature."]}],
		"now":{"phase":"form","places":["Stick one","Stick two"]}}}`
	// A state of a later version: it has a member that the page does not know.
	strangeState = `{"owners":[],"cards":[],"left":[],"colours":[]}`
	onePlan      = `{"have":[{"thing":{"name":"root-a","kind":"card","role":"root"},"text":"Your main key."}],"also":"One more card.",
		"plan":{"minutes":40,"rows":[{"title":"Your cards","does":"Make them ready.","needs":"Three cards"}],"ready":"Three new cards.","canStart":true},
		"ask":{"kind":"open","then":{"do":"continue"}}}`
)

// screens is a program that gives out states and hears wishes.
type screens struct {
	board
	states []string
	window *Window

	mine  sync.Mutex
	heard []string // the wishes, as they came
	plans []string // the plans that were asked for
}

func (s *screens) View(ctx context.Context, after int64) (int64, any, error) {
	number, _, err := s.board.View(ctx, after)
	if err != nil {
		return 0, nil, err
	}
	return number, json.RawMessage(s.states[min(int(number), len(s.states))-1]), nil
}

// Act asks for the passphrase before a start, and goes to the next state after it.
func (s *screens) Act(ctx context.Context, act Message) error {
	s.mine.Lock()
	s.heard = append(s.heard, act.text)
	s.mine.Unlock()
	if word, err := act.Word("do"); err != nil || word == "link" {
		return err
	}
	if len(s.wishes()) > 2 {
		s.set("next")
		return nil
	}
	if _, err := s.window.Secret(ctx, question.Secret{Title: "Your passphrase", Label: "Passphrase"}); err != nil {
		return ErrNotNow
	}
	s.set("next")
	return nil
}

func (s *screens) Preview(_ context.Context, want Message) (any, error) {
	s.mine.Lock()
	defer s.mine.Unlock()
	s.plans = append(s.plans, want.text)
	return json.RawMessage(onePlan), nil
}

func (s *screens) wishes() []string {
	s.mine.Lock()
	defer s.mine.Unlock()
	return slices.Clone(s.heard)
}

// presses clicks a button or a link by its words.
func (k *kit) presses(words string) {
	k.t.Helper()
	k.page("the button "+words, `(() => { const e = [...document.querySelectorAll('main button, main a')].find(e => e.textContent.trim() === `+quote(words)+`);
		if (!e) return false; e.click(); return true; })()`)
}

func (k *kit) heading(words string) {
	k.t.Helper()
	k.page("the heading "+words, `location.origin === '`+AppOrigin+`' && document.querySelector('main h1')?.textContent === `+quote(words))
}

func TestTheScreensInTheWindow(t *testing.T) {
	t.Parallel()
	app, err := apppage.Files()
	if errors.Is(err, apppage.ErrNotBuilt) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	s := &screens{board: *newBoard(""), states: []string{nothingYet, twoPlaces, strangeState}}
	k := newKitOf(t, app, s)
	s.window = k.Window
	// Each page writes down what the browser refuses, and what a script of it does not catch.
	k.call(k.session, "Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": `window.wrong = [];
		addEventListener('securitypolicyviolation', e => wrong.push(e.violatedDirective + ' ' + e.blockedURI));
		addEventListener('error', e => wrong.push(e.message)); addEventListener('unhandledrejection', e => wrong.push(String(e.reason)));`}, nil)
	k.call(k.session, "Page.navigate", map[string]any{"url": AppOrigin + "/"}, nil)
	fine := func() {
		t.Helper()
		if got := k.eval(`JSON.stringify([window.wrong, document.querySelectorAll('input[type=password], .plugbtn').length, localStorage.length])`); got != `[[],0,0]` {
			t.Errorf("the page is not in order: %s", got)
		}
	}

	k.heading("What do you want to make?")
	k.page("the styles", `getComputedStyle(document.querySelector('main h1')).fontFamily !== getComputedStyle(document.createElement('p')).fontFamily && document.styleSheets.length > 0`)
	fine()

	// A choice, the plan, and the button that starts. The question stands on a page of its own.
	k.eval(`location.hash = '#/make/gpg'; 1`)
	k.heading("This is what you will have.")
	k.page("the choice of two cards", `(() => { const e = document.querySelector('main input[name=days][value="2"]'); if (!e) return false; e.click(); return true; })()`)
	k.page("the choice in the address", `location.hash.includes('days=2')`)
	k.presses("This is what I want")
	k.heading("This is what we will do.")
	k.presses("Start")
	k.settled("Your passphrase")

	// The person says no. The page comes back with what was chosen, although it was loaded anew.
	k.click("no", 1)
	k.heading("This is what we will do.")
	if got := k.eval(`location.hash`); !strings.HasPrefix(got, "#/make/gpg/plan?") || !strings.Contains(got, "days=2") {
		t.Errorf("after the question the page is at %s", got)
	}
	fine()
	s.mine.Lock()
	if last := s.plans[len(s.plans)-1]; !strings.Contains(last, `"days":2`) {
		t.Errorf("the plan after the question is the one of %s", last)
	}
	s.mine.Unlock()

	// The person starts again and answers. The page draws the new state.
	k.presses("Start")
	k.settled("Your passphrase")
	k.write("a passphrase")
	k.press("Enter")
	k.heading("Choose two places for files.")
	k.page("the two places", `document.querySelector('main').innerText.includes('Stick one')`)
	fine()

	// A state that the page cannot read: it draws nothing of it, and says what to do.
	k.presses("Use these two places")
	k.heading("This window cannot show what ritueel says.")
	fine()
	want := []string{`{"do":"continue"}`, `{"do":"continue"}`, `{"do":"places-chosen"}`}
	if got := s.wishes(); !slices.Equal(got, want) {
		t.Errorf("the program heard %q, not %q", got, want)
	}
}
