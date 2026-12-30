package window

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/window/question"
)

var newPIN = question.Choice{
	What: question.GPGPIN, Card: "day-a", Title: "Choose the GPG PIN of day-a.", Button: "Make day-a ready",
	Lines: []string{"Write day-a on the card itself, with a pen or a sticker."},
}

func twoPINs() question.PINs {
	return question.PINs{Title: "Make the keys of day-a.", Button: "Begin", PINs: []question.CardPIN{
		{What: question.GPGPIN, Card: "day-a", Tries: 3}, {What: question.RootCardPIN, Card: "root-a", Tries: 3},
	}}
}

func testStep() question.Step {
	return question.Step{Title: "Make root-a ready.", Lines: []string{"ritueel marks the place of the key."}, Button: "Make root-a ready"}
}

func (k *kit) choose(ctx context.Context, c question.Choice) <-chan secretEnd {
	end := make(chan secretEnd, 1)
	go func() {
		secret, err := k.Choose(ctx, c)
		end <- secretEnd{string(secret), err}
	}()
	return end
}

func (k *kit) pins(p question.PINs) <-chan secretEnd {
	end := make(chan secretEnd, 1)
	go func() {
		secrets, err := k.PINs(k.t.Context(), p)
		var texts []string
		for _, s := range secrets {
			texts = append(texts, string(s))
		}
		end <- secretEnd{strings.Join(texts, " and "), err}
	}()
	return end
}

func (k *kit) begin(s question.Step) <-chan error {
	end := make(chan error, 1)
	go func() { end <- k.Begin(k.t.Context(), s) }()
	return end
}

// problem waits for the reason at a field and checks that the field is marked and has the focus.
func (k *kit) problem(id, text string) {
	k.t.Helper()
	k.page("the reason "+text, `document.getElementById('`+id+`-problem')?.innerText.trim() === `+quote(text)+` &&
		document.getElementById('`+id+`').getAttribute('aria-invalid') === 'true' && performance.now() > 900`)
}

// has checks what a field holds and that it has the focus.
func (k *kit) has(id string, dots int) {
	k.t.Helper()
	if got, want := k.eval(`document.activeElement.id + ' ' + document.getElementById('`+id+`').value`), id+" "+strings.Repeat("x", dots); got != want {
		k.t.Errorf("the focus and the dots are %q, want %q", got, want)
	}
}

// What is too short is said while the dots are still there, so the person can go on typing.
func TestANewPINIsTypedTwiceAndRefusedAtItsField(t *testing.T) {
	t.Parallel()
	const short = "Too short: gpg itself accepts no PIN under 6 characters. Four is enough only for the PIN that you use for websites."
	k := newKit(t)
	end := k.choose(t.Context(), newPIN)
	k.settled("Choose the GPG PIN")
	k.click("yes", 1)
	k.problem("field", "Choose a PIN.")
	k.write("Zq7K")
	k.press("Enter")
	k.problem("field", short)
	k.has("field", 4)
	k.write("x9Wm")
	k.press("Enter") // Now it is long enough, so the next field comes.
	k.has("field-2", 0)
	k.press("Enter")
	k.problem("field-2", "Type it here once more.")
	k.write("Zq7Kx9Wn")
	k.click("yes", 1)
	k.problem("field-2", "The two are not the same. Type both again.")
	k.has("field", 0) // The page is a new one, and both are typed again.
	for _, last := range []string{"Enter", "Enter"} {
		k.write("Zq7Kx9Wm")
		k.press(last)
	}
	if got := take(t, end); got.err != nil || got.text != "Zq7Kx9Wm" {
		t.Errorf("the new PIN is %q, %v", got.text, got.err)
	}
	k.onApp()
	all, err := k.browser.Processes()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range all {
		if n, _ := copies(p.PID, "Zq7Kx9Wm"); n > 0 {
			t.Errorf("process %d of the browser holds the whole PIN %d times", p.PID, n)
		}
	}
}

func TestTwoPINsAreTypedOneAfterTheOther(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	end := k.pins(twoPINs())
	k.settled("Make the keys of day-a.")
	k.write("letters-1")
	k.press("Enter")
	k.write("1234")
	k.press("Enter")
	k.problem("field-2", "Too short. 6 to 8 characters: the card accepts no other length. No try is spent.")
	k.has("field-2", 4)
	k.write("56789")
	k.press("Enter")
	k.problem("field-2", "Too long. 6 to 8 characters: the card accepts no other length. No try is spent.")
	k.press("Backspace", "deleteBackward")
	// The first field is corrected without a loss of the second one.
	k.eval(`document.getElementById('field').focus(); 1`)
	k.press("Backspace", "deleteBackward")
	k.write("2")
	k.press("Enter")
	if got := take(t, end); got.err != nil || got.text != "letters-2 and 12345678" {
		t.Errorf("the PINs are %q, %v", got.text, got.err)
	}

	// A sign that no card takes is seen only by the program.
	end = k.pins(twoPINs())
	k.settled("Make the keys of day-a.")
	k.write("pässword")
	k.press("Enter")
	k.write("123456")
	k.press("Enter")
	k.problem("field", "Use only letters without accents, digits and the signs of a plain keyboard. No try is spent.")
	k.has("field", 0)
	k.click("no", 1)
	if got := take(t, end); !errors.Is(got.err, question.ErrNo) || got.text != "" {
		t.Errorf("the no gave %q, %v", got.text, got.err)
	}
}

func TestAPasteAndAVeryLongTextInANewPIN(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	k.onApp()
	copied := func(script string) {
		t.Helper()
		k.eval(`(() => { const i = document.getElementById('in'); i.value = ` + script + `; i.focus(); i.select(); })()`)
		k.press("c", "copy")
	}
	copied(`'1'.repeat(3000000)`)
	end := k.choose(t.Context(), newPIN)
	k.settled("Choose the GPG PIN")
	k.press("v", "paste")
	k.page("the words about a paste", `document.getElementById('said').textContent.includes('whole copy')`)
	k.press("Enter")
	k.problem("field", "Too long: the card accepts no GPG PIN over 127 characters.")
	k.press("a", "selectAll")
	k.write("Gr5-typed")
	k.press("Enter")
	k.write("Gr5-typed")
	k.press("Enter")
	if got := take(t, end); got.err != nil || got.text != "Gr5-typed" {
		t.Errorf("the PIN after a very long text is %.40q, %v", got.text, got.err)
	}

	k.onApp()
	copied(`'Gr5-pasted'`)
	end = k.choose(t.Context(), newPIN)
	k.settled("Choose the GPG PIN")
	k.press("v", "paste")
	k.press("Enter")
	k.press("v", "paste")
	k.press("Enter")
	if got := take(t, end); got.err != nil || got.text != "Gr5-pasted" {
		t.Errorf("the pasted PIN is %q, %v", got.text, got.err)
	}

	// The caller that judges by itself gets the error.
	k.onApp()
	copied(`'1'.repeat(5000)`)
	old := k.ask(pinQuestion)
	k.settled("The PIN")
	k.press("v", "paste")
	if got := take(t, old); !errors.Is(got.err, question.ErrTooLong) {
		t.Errorf("a very long text gave %.40q, %v", got.text, got.err)
	}
}

// A person who types on after the question before presses keys on the page with the button.
func TestAStepStartsOnlyWithItsButton(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	end := k.begin(testStep())
	k.settled("Make root-a ready.")
	k.write("56 7")
	k.press("Enter")
	still(t, end)
	if got := k.eval(`document.querySelectorAll('input').length + ' ' + document.activeElement.tagName`); got != "0 H1" {
		t.Errorf("the fields of the page and the place of the focus are %q", got)
	}
	k.falsePage("Make root-a ready.", "go", "no")
	still(t, end)
	k.settled("Make root-a ready.")
	k.click("yes", 1)
	if err := take(t, end); err != nil {
		t.Errorf("the button gave %v", err)
	}
}

func TestAFalsePageAnswersNoForm(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	k.onApp()
	end := k.pins(twoPINs())
	k.falsePage("Make the keys of day-a.", "add 0 31323334353637", "add 1 31323334353637", "done 7 7", "no")
	still(t, end)
	k.settled("Make the keys of day-a.")
	k.write("letters-1")
	k.press("Enter")
	k.write("123456")
	k.press("Enter")
	if got := take(t, end); got.err != nil || got.text != "letters-1 and 123456" {
		t.Errorf("the PINs are %q, %v", got.text, got.err)
	}
}

// The app page never hears the keys of a person who types on when a question has gone: not after an answer, and not when the
// question was taken away in the middle of a PIN.
func TestKeysAfterAQuestionNeverReachTheAppPage(t *testing.T) {
	t.Parallel()
	k := newKit(t)
	k.onApp()
	k.call(k.session, "Page.addScriptToEvaluateOnNewDocument", map[string]any{
		"source": `if (location.origin === '` + AppOrigin + `') {
			localStorage.loads = 1 + Number(localStorage.loads || 0);
			for (const e of ['keydown', 'keyup', 'paste']) addEventListener(e, (k) => { localStorage.heard = (localStorage.heard || '') + (k.key || e); }, true);
		}`,
	}, nil)
	k.call(k.session, "Page.reload", nil, nil)
	k.page("the app page that listens", `localStorage.loads === '1' && document.readyState === 'complete'`)
	k.write("a")
	if got := k.eval(`localStorage.heard`); got != "aa" {
		t.Fatalf("the app page heard %q, so this test proves nothing", got)
	}
	k.eval(`localStorage.removeItem('heard'); 1`)

	typeOn := func(what string) {
		t.Helper()
		for range 12 {
			k.write("7")
			time.Sleep(200 * time.Millisecond)
		}
		if got := k.eval(`location.origin`); got != question.Origin {
			t.Errorf("%s: the window went to %s while somebody typed", what, got)
		}
		k.onApp()
		if got := k.eval(`String(localStorage.heard)`); got != "undefined" {
			t.Errorf("%s: the app page heard %q", what, got)
		}
	}

	end := k.pins(twoPINs())
	k.settled("Make the keys of day-a.")
	k.write("letters-1")
	k.press("Enter")
	k.write("123456")
	k.press("Enter")
	k.write("789")
	if got := take(t, end); got.err != nil || got.text != "letters-1 and 123456" {
		t.Errorf("the PINs are %q, %v", got.text, got.err)
	}
	typeOn("after an answer")

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	end = k.choose(ctx, newPIN)
	k.settled("Choose the GPG PIN")
	k.write("1234")
	cancel()
	k.write("56")
	if got := take(t, end); !errors.Is(got.err, context.Canceled) || got.text != "" {
		t.Errorf("the question that was taken away gave %q, %v", got.text, got.err)
	}
	time.Sleep(2 * time.Second) // The person looks at the paper.
	typeOn("after a question that was taken away")

	// The end of a piece of work is such a moment too.
	release, err := k.Hold(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	k.quiet()
	k.write("12")
	release()
	typeOn("after the end of the work")
}
