package question

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

type manyEnded struct {
	texts []string
	err   error
}

func chooseOf(ctx context.Context, d *Desk, c Choice) <-chan ended {
	out := make(chan ended, 1)
	go func() {
		secret, err := d.Choose(ctx, c)
		out <- ended{string(secret), err}
	}()
	return out
}

func pinsOf(ctx context.Context, d *Desk, p PINs) <-chan manyEnded {
	out := make(chan manyEnded, 1)
	go func() {
		secrets, err := d.PINs(ctx, p)
		var texts []string
		for _, s := range secrets {
			texts = append(texts, string(s))
		}
		out <- manyEnded{texts, err}
	}()
	return out
}

func beginOf(ctx context.Context, d *Desk, s Step) <-chan error {
	out := make(chan error, 1)
	go func() { out <- d.Begin(ctx, s) }()
	return out
}

// shows checks that the page that is there now holds each text, as a person reads it.
func (s *screen) shows(t *testing.T, texts ...string) {
	t.Helper()
	page := html.UnescapeString(s.last())
	for _, want := range texts {
		if !strings.Contains(page, want) {
			t.Errorf("the page does not say %q", want)
		}
	}
}

var (
	newRootPIN    = Choice{What: RootCardPIN, Card: "root-a", Title: "Choose the PIN of root-a."}
	newGPGPIN     = Choice{What: GPGPIN, Card: "day-a", Title: "Choose the GPG PIN of day-a."}
	newPassphrase = Choice{What: Passphrase, Title: "Choose your passphrase."}
)

func twoPINs() PINs {
	return PINs{Title: "Make the keys of day-a.", Button: "Begin", PINs: []CardPIN{
		{What: GPGPIN, Card: "day-a", Tries: 3}, {What: RootCardPIN, Card: "root-a", Tries: 3},
	}}
}

func step() Step {
	return Step{Title: "Make root-a ready.", Lines: []string{"ritueel marks the place of the key."}, Button: "Make root-a ready"}
}

// done is the message for two entries that are ready.
func done(one, two string) string {
	return fmt.Sprintf("done %d %d", utf8.RuneCountInString(one), utf8.RuneCountInString(two))
}

// A refusal of the page opens the same question again, with the reason, and the person is asked until it is right.
func TestANewSecretIsRefusedUntilItKeepsItsRules(t *testing.T) {
	const (
		short6 = "Too short. 6 to 8 characters: the card accepts no other length."
		long8  = "Too long. 6 to 8 characters: the card accepts no other length."
		gpg6   = "Too short: gpg itself accepts no PIN under 6 characters. Four is enough only for the PIN that you use for websites."
		gpg127 = "Too long: the card accepts no GPG PIN over 127 characters."
		signs  = "Use only letters without accents, digits and the signs of a plain keyboard."
		same   = "The two are not the same. Type both again."
		words  = "Too short: a passphrase has 15 characters or more."
	)
	d, s := newScreen(t)
	for name, c := range map[string]struct {
		ask     Choice
		refused map[string]string // what is typed twice, and the reason
		right   string
	}{
		"root card":      {newRootPIN, map[string]string{"1234": short6, "12345": short6, "123456789": long8, "12345é": signs, "1234\t56": signs}, "12345678"},
		"root card, 6":   {newRootPIN, nil, "a b-c6"},
		"day-to-day":     {newGPGPIN, map[string]string{"1234": gpg6, "12345": gpg6, strings.Repeat("1", 128): gpg127, "pässword": signs}, "letters-too 12"},
		"day-to-day 127": {newGPGPIN, nil, strings.Repeat("1", 127)},
		"passphrase": {newPassphrase, map[string]string{
			"fourteen chars": words, "fourteen chär\u00e9": words, strings.Repeat("é", 600): "Too long: ritueel takes no passphrase of this length.",
			"fifteen\tcharacters":            "Use no character that cannot be seen, such as a tab.",
			"fifteen\u202echaracters":        "Use no character that cannot be seen, such as a tab.",
			strings.Repeat("a", MaxSecret+1): "Too long: ritueel takes no passphrase of this length.",
		}, "fifteen chär\u00e9rs"},
	} {
		t.Run(name, func(t *testing.T) {
			end := chooseOf(t.Context(), d, c.ask)
			number := take(t, s.shown)
			typed := func(first, again string) {
				t.Helper()
				if !d.say(number, addTo(0, first)) || !d.say(number, addTo(1, again)) || !d.say(number, done(first, again)) {
					t.Fatal("an answer did not count")
				}
			}
			for text, why := range c.refused {
				typed(text, text)
				number = take(t, s.shown)
				s.shows(t, why)
				if strings.Contains(s.last(), html.EscapeString(text)) {
					t.Error("the page holds what was typed")
				}
				if strings.Contains(s.last(), "No try is spent") {
					t.Error("a new PIN is asked of no card, so the page says nothing about a try")
				}
				d.isEmpty(t)
			}
			typed(c.right, c.right[:len(c.right)-1]+"x")
			number = take(t, s.shown)
			s.shows(t, same)
			typed(c.right, c.right)
			if got := take(t, end); got.err != nil || got.text != c.right {
				t.Errorf("the new secret is %q, %v", got.text, got.err)
			}
			d.isEmpty(t)
		})
	}
}

func TestTheWordsAboutANewSecret(t *testing.T) {
	d, s := newScreen(t)
	for _, c := range []struct {
		ask  Choice
		says []string
	}{
		{newRootPIN, []string{
			"PIN for root-a", "The same PIN again", "6 to 8 characters: the card accepts no other length.", "One PIN for all root keys on this card.",
			"Not the PIN you use for websites.", `data-least="6" data-most="8"`, "Go on",
		}},
		{newGPGPIN, []string{
			"GPG PIN for day-a", "At least 6 characters: gpg accepts no shorter one. Letters too.", "Not the PIN you use for websites.", `data-least="6" data-most="127"`,
		}},
		{newPassphrase, []string{"Passphrase", "The same passphrase again", "15 characters or more.", `data-least="15" data-most="0"`}},
		{Choice{What: RootCardPIN, Card: "root-a", Title: "x", Note: "The card refused this PIN.", Button: "Make root-a ready"}, []string{
			`<span>The card refused this PIN.</span>`, "Make root-a ready",
		}},
	} {
		end := chooseOf(t.Context(), d, c.ask)
		number := take(t, s.shown)
		s.shows(t, c.says...)
		d.say(number, "no")
		if got := take(t, end); !errors.Is(got.err, ErrNo) {
			t.Errorf("the no gave %v", got.err)
		}
	}
}

func TestTwoPINsOnOnePage(t *testing.T) {
	d, s := newScreen(t)
	end := pinsOf(t.Context(), d, twoPINs())
	number := take(t, s.shown)
	s.shows(t, "GPG PIN of day-a", "PIN of root-a", "3 tries left. Not the PIN you use for websites.", "Begin")
	refusedAt := func(gpg, root string, says ...string) {
		t.Helper()
		d.say(number, addTo(0, gpg))
		d.say(number, addTo(1, root))
		d.say(number, done(gpg, root))
		number = take(t, s.shown)
		s.shows(t, says...)
		if got := strings.Count(s.last(), `aria-invalid="true"`); got != len(says) {
			t.Errorf("%d fields are marked, and %d are wrong", got, len(says))
		}
		d.isEmpty(t)
	}
	refusedAt("1234", "123456", "<span>Too short: gpg itself accepts no PIN under 6 characters. Four is enough only for the PIN that you use for websites. No try is spent.</span>")
	refusedAt("123456", "123456789", "<span>Too long. 6 to 8 characters: the card accepts no other length. No try is spent.</span>")
	refusedAt("пароль", "1234",
		"<span>Use only letters without accents, digits and the signs of a plain keyboard. No try is spent.</span>",
		"<span>Too short. 6 to 8 characters: the card accepts no other length. No try is spent.</span>")
	refusedAt(strings.Repeat("1", MaxSecret+1), "123456", "<span>Too long: the card accepts no GPG PIN over 127 characters. No try is spent.</span>")

	// A key press that the page counted and the program did not get.
	d.say(number, addTo(0, "letters-1"))
	d.say(number, addTo(1, "123456"))
	d.say(number, "done 10 6")
	number = take(t, s.shown)
	s.shows(t, "<span>A key press was lost on the way. Type it again. No try is spent.</span>")

	// The second field can be typed first, and each one is changed by itself.
	for _, word := range []string{addTo(1, "123499"), addTo(0, "letters-1"), "back 1", "back 1", addTo(1, "56"), "done 9 6"} {
		if !d.say(number, word) {
			t.Errorf("%q did not count", word)
		}
	}
	if got := take(t, end); got.err != nil || !slices.Equal(got.texts, []string{"letters-1", "123456"}) {
		t.Errorf("the PINs are %q, %v", got.texts, got.err)
	}
	d.isEmpty(t)
}

func TestAWrongPINSaysHowManyTriesAreLeft(t *testing.T) {
	d, s := newScreen(t)
	for _, c := range []struct {
		pin  CardPIN
		says []string
	}{
		{CardPIN{GPGPIN, "day-a", 2, true}, []string{"<span>Wrong GPG PIN. 2 tries left.</span>", "No try is spent: 2 tries left."}},
		{CardPIN{RootCardPIN, "root-a", 1, true}, []string{
			"<span>Wrong PIN. One try left. Stop and look up the PIN. If the next try is wrong, the card locks.</span>", "No try is spent: 1 try left.",
		}},
		{CardPIN{RootCardPIN, "root-a", 1, false}, []string{"One try left. Stop and look up the PIN. Not the PIN you use for websites."}},
	} {
		end := pinsOf(t.Context(), d, PINs{Title: "x", PINs: []CardPIN{c.pin}})
		number := take(t, s.shown)
		s.shows(t, c.says...)
		d.say(number, "no")
		if got := take(t, end); !errors.Is(got.err, ErrNo) || got.texts != nil {
			t.Errorf("the no gave %q, %v", got.texts, got.err)
		}
	}
}

func TestWhatDoesNotCountOnAFormWithTwoFields(t *testing.T) {
	d, s := newScreen(t)
	end := pinsOf(t.Context(), d, twoPINs())
	number := take(t, s.shown)
	for _, word := range []string{
		"add 2 31", "add -1 31", "add x 31", "add 31", "add 0 3", "add 0 ff", "back", "back 2", "clear", "clear 7", "done", "done 0", "done 0 0", "done 6",
		"done 6 0", "done 6 6 6", "done 6  6", "yes 31", "go", "leave", "rest",
	} {
		before := d.Refused()
		if d.say(number, word) || d.Refused() != before+1 {
			t.Errorf("%q counts", word)
		}
	}
	// A false page knows the number and the words, and the browser names another origin.
	for _, word := range []string{addTo(0, "123456"), "done 6 6", "no"} {
		if d.Message("https://ritueel.invalid", []byte(number+" "+word)) {
			t.Errorf("%q counts from the app page", word)
		}
	}
	d.isEmpty(t)
	d.say(number, "no")
	if got := take(t, end); !errors.Is(got.err, ErrNo) {
		t.Errorf("the no gave %v", got.err)
	}
}

func TestFormsThatAreNotComplete(t *testing.T) {
	d, _ := newScreen(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second) // A form that is taken waits for an answer.
	defer cancel()
	for name, c := range map[string]Choice{
		"no title":                 {What: GPGPIN, Card: "day-a"},
		"no kind":                  {Title: "x", Card: "day-a"},
		"another kind":             {What: 9, Title: "x"},
		"a PIN without a card":     {What: GPGPIN, Title: "x"},
		"a strange card":           {What: GPGPIN, Title: "x", Card: "d\u0430y-a"},
		"a passphrase with a card": {What: Passphrase, Title: "x", Card: "day-a"},
	} {
		if _, err := d.Choose(ctx, c); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s gave %v", name, err)
		}
	}
	one := CardPIN{What: GPGPIN, Card: "day-a", Tries: 3}
	for name, p := range map[string]PINs{
		"no title":              {PINs: []CardPIN{one}},
		"no PIN":                {Title: "x"},
		"three PINs":            {Title: "x", PINs: []CardPIN{one, {RootCardPIN, "root-a", 3, false}, {RootCardPIN, "root-b", 3, false}}},
		"one PIN twice":         {Title: "x", PINs: []CardPIN{one, one}},
		"a card without a name": {Title: "x", PINs: []CardPIN{{What: GPGPIN, Tries: 3}}},
		"a locked card":         {Title: "x", PINs: []CardPIN{{What: GPGPIN, Card: "day-a"}}},
		"a passphrase":          {Title: "x", PINs: []CardPIN{{What: Passphrase, Card: "day-a", Tries: 3}}},
	} {
		if _, err := d.PINs(ctx, p); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s gave %v", name, err)
		}
	}
	for name, change := range map[string]func(*Step){
		"no title":                func(s *Step) { s.Title = "" },
		"no lines":                func(s *Step) { s.Lines = nil },
		"no button":               func(s *Step) { s.Button = "" },
		"a digest alone":          func(s *Step) { s.Digest = digest },
		"a way to read it alone":  func(s *Step) { s.Again = plan().Again },
		"a digest that is no one": func(s *Step) { s.Digest, s.Again = "1f2e", plan().Again },
	} {
		s := step()
		change(&s)
		if err := d.Begin(ctx, s); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s gave %v", name, err)
		}
	}
}

func TestANameThatThePageCannotShowIsTypedAsTheEmail(t *testing.T) {
	d, s := newScreen(t)
	p := plan()
	p.Name, p.Email = "Ren\u00e9 Example", "rene@example.org"
	end := confirmOf(t.Context(), d, p)
	number := take(t, s.shown)
	s.shows(t, "Type <strong>rene@example.org</strong> to say yes.", "so you type the e-mail address of the key", "What happens when you say yes")
	d.say(number, "yes", hex.EncodeToString([]byte("Ren\u00e9 Example")))
	number = take(t, s.shown)
	s.shows(t, "<span>This is not what the page asks for. Type it as it is written here. Nothing has started.</span>")
	d.say(number, "yes", hex.EncodeToString([]byte("rene@example.org")))
	if err := take(t, end); err != nil {
		t.Errorf("the e-mail address gave %v", err)
	}

	// A name that the page can show is the only yes, also when there is an e-mail address.
	p.Name = "Alex Example"
	end = confirmOf(t.Context(), d, p)
	d.say(take(t, s.shown), "yes", hex.EncodeToString([]byte("rene@example.org")))
	number = take(t, s.shown)
	if strings.Contains(s.last(), "e-mail") {
		t.Error("the page speaks of the e-mail address")
	}
	d.say(number, "yes", hex.EncodeToString([]byte("Alex Example")))
	if err := take(t, end); err != nil {
		t.Errorf("the name gave %v", err)
	}
}

func TestAStepThatSignsNothingHasOnlyAButton(t *testing.T) {
	d, s := newScreen(t)
	end := beginOf(t.Context(), d, step())
	number := take(t, s.shown)
	s.shows(t, "ritueel marks the place of the key.", "Make root-a ready", "This step signs nothing, so a button is enough.")
	if strings.Contains(s.last(), "<input") {
		t.Error("the page has a field")
	}
	for _, word := range []string{"yes 31", "done 1", add("a"), "leave", "rest"} {
		if d.say(number, word) {
			t.Errorf("%q counts", word)
		}
	}
	if d.Message("https://ritueel.invalid", []byte(number+" go")) || !d.say(number, "go") || d.say(number, "go") {
		t.Error("the button counts from another page or twice, or not at all")
	}
	if err := take(t, end); err != nil {
		t.Errorf("the button gave %v", err)
	}

	// The button is no yes to a plan that signs.
	yes := confirmOf(t.Context(), d, plan())
	number = take(t, s.shown)
	if d.say(number, "go") {
		t.Error("the word of a button counts for a plan")
	}
	d.say(number, "no")
	if err := take(t, yes); !errors.Is(err, ErrNo) {
		t.Errorf("the no gave %v", err)
	}

	planned := step()
	planned.Digest, planned.Again = digest, func(context.Context) (string, error) { return strings.Repeat("0", 64), nil }
	end = beginOf(t.Context(), d, planned)
	number = take(t, s.shown)
	s.shows(t, digest)
	d.say(number, "go")
	if err := take(t, end); !errors.Is(err, ErrPlanChanged) {
		t.Errorf("a step whose plan changed gave %v", err)
	}
	end = beginOf(t.Context(), d, step())
	d.say(take(t, s.shown), "no")
	if err := take(t, end); !errors.Is(err, ErrNo) {
		t.Errorf("the no gave %v", err)
	}
}

// After a question the window stays on the quiet page until that page says that no key was pressed for a while.
func TestTheWindowGoesBackOnlyWhenNobodyTypes(t *testing.T) {
	d, s := newScreen(t)
	quiet := func() string {
		t.Helper()
		if err := s.Show(t.Context()); err != nil {
			t.Fatal(err)
		}
		return take(t, s.shown)
	}
	left := func() int {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.left
	}
	leaves := func(want int) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); left() != want; time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("the window was sent away %d times, want %d", left(), want)
			}
		}
	}

	end := secretOf(t.Context(), d, pin)
	d.say(take(t, s.shown), "no")
	take(t, end)
	leaves(1)
	number := quiet()
	s.shows(t, "Nothing is asked now.", `data-rest="1000"`)
	if !d.Held() || d.Open() {
		t.Error("the window does not stay on the quiet page")
	}
	if d.say(number, "no") || d.say(number, add("a")) || d.say(number, "leave") || d.Message("https://ritueel.invalid", []byte(number+" rest")) {
		t.Error("the quiet page can say more than that nobody types")
	}
	if !d.say(number, "rest") || d.Held() || d.say(number, "rest") {
		t.Error("the word of the quiet page does not count once")
	}
	leaves(2)
	if _, ok := d.Get("/"); ok {
		t.Error("the page is still there")
	}

	// A question that is taken away: the person may not have seen it yet.
	ctx, cancel := context.WithCancel(t.Context())
	end = secretOf(ctx, d, pin)
	take(t, s.shown)
	cancel()
	take(t, end)
	quiet()
	s.shows(t, `data-rest="4000"`)

	// A piece of work that begins now holds the window, and its page says nothing.
	release, err := d.Hold(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if number = take(t, s.shown); number != "" || strings.Contains(s.last(), "data-rest") {
		t.Error("the quiet page of a held window can say something")
	}
	before := left()
	release()
	leaves(before + 1)
	if !d.Held() {
		t.Error("the window goes back at once at the end of the work")
	}
}

func TestNoFormHasAFieldWhenTheWindowIsNotSafe(t *testing.T) {
	d, s := newScreen(t)
	s.unsafe = errors.New("this computer has swap")
	if _, err := d.Choose(t.Context(), newGPGPIN); !errors.Is(err, ErrUnsafe) {
		t.Errorf("a new PIN gave %v", err)
	}
	take(t, s.shown)
	if _, err := d.PINs(t.Context(), twoPINs()); !errors.Is(err, ErrUnsafe) {
		t.Errorf("two PINs gave %v", err)
	}
	take(t, s.shown)
	if strings.Contains(s.last(), "<input") {
		t.Error("the page has a field")
	}
	// It stops being safe while the fields are there, and what was typed goes.
	s.unsafe = nil
	end := pinsOf(t.Context(), d, twoPINs())
	number := take(t, s.shown)
	d.say(number, addTo(1, "123456"))
	if !d.Unsafe(errors.New("swap appeared")) {
		t.Error("nothing was taken away")
	}
	if got := take(t, end); !errors.Is(got.err, ErrUnsafe) || got.texts != nil {
		t.Errorf("the end is %q, %v", got.texts, got.err)
	}
	d.isEmpty(t)
}

func TestNoFieldInvitesAPasswordManager(t *testing.T) {
	fields := strings.Split(pageText, "<input ")[1:]
	if len(fields) != 2 {
		t.Fatalf("the page has %d kinds of fields", len(fields))
	}
	for _, f := range fields {
		f, _, _ = strings.Cut(f, "\n")
		for _, want := range []string{`autocomplete="off"`, "data-1p-ignore", `data-lpignore="true"`, "data-bwignore"} {
			if !strings.Contains(f, want) {
				t.Errorf("a field has no %s: %s", want, f)
			}
		}
	}
}
