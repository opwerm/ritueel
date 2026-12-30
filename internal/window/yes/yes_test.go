package yes_test

import (
	"context"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"atoom.id/common/harden"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/window/question"
	"ritueel.id/ritueel/internal/window/yes"
)

const digest = "1f2e3d4c5b6a79880123456789abcdef0123456789abcdef0123456789abcdef"

// person loads each page of the desk and answers it with the words of say, one page after the other.
type person struct {
	t     *testing.T
	desk  *question.Desk
	pages []string
	say   []string
}

var numberOf = regexp.MustCompile(`data-number="([^"]*)"`)

func (p *person) Safe(context.Context) error { return nil }
func (p *person) Leave()                     {}

func (p *person) Show(context.Context) error {
	f, ok := p.desk.Get("/")
	if !ok {
		return errors.New("no page")
	}
	p.pages = append(p.pages, string(f.Body))
	if len(p.say) == 0 {
		return errors.New("no answer")
	}
	word := p.say[0]
	p.say = p.say[1:]
	number := numberOf.FindStringSubmatch(string(f.Body))[1]
	go p.desk.Message(question.Origin, []byte(number+" "+word))
	return nil
}

func typed(name string) string { return "yes " + hex.EncodeToString([]byte(name)) }

func at(t *testing.T, say ...string) (*person, ceremony.Window) {
	t.Helper()
	p := &person{t: t, say: say}
	d, err := question.NewDesk(p)
	if errors.Is(err, harden.ErrUnsupported) {
		t.Skip("this system has no locked memory for a secret")
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	p.desk = d
	return p, yes.In(d)
}

func ask() ceremony.WindowQuestion {
	return ceremony.WindowQuestion{
		Name: "Example", Email: "release@example.org", Words: []string{"The root signs example-ci."}, Signatures: 1,
		Cards: []ceremony.WindowCard{{Name: "root-a", Serial: "10000001"}}, Digest: digest,
		Again: func(context.Context) (string, error) { return digest, nil },
	}
}

func within(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestTheTypedNameIsAYesForTheWholeDigest(t *testing.T) {
	p, w := at(t, typed("Example"))
	got, err := w.Sign(within(t), ask())
	if err != nil || got != (ceremony.WindowAnswer{Digest: digest}) {
		t.Fatalf("Sign = %+v, %v", got, err)
	}
	for _, want := range []string{"The root signs example-ci.", digest, "root-a", "10000001"} {
		if !strings.Contains(p.pages[0], want) {
			t.Errorf("the page does not show %q", want)
		}
	}
}

func TestANameWithALetterThatThePageCannotShowIsSaidWithTheAddress(t *testing.T) {
	for _, name := range []string{"Ren\u00e9 Example", "\u0416 Example"} {
		q := ask()
		q.Name = name
		_, w := at(t, typed(name), typed(q.Email))
		got, err := w.Sign(within(t), q)
		if err != nil || got != (ceremony.WindowAnswer{Digest: digest, ByEmail: true}) {
			t.Errorf("%q: Sign = %+v, %v", name, got, err)
		}
		q.Email = ""
		_, w = at(t)
		if _, err := w.Sign(within(t), q); err == nil || errors.Is(err, ceremony.ErrNotConfirmed) {
			t.Errorf("%q with no address: %v", name, err)
		}
	}
}

func TestANoAndAWrongNameAreNotConfirmed(t *testing.T) {
	for what, say := range map[string][]string{
		"no": {"no"}, "a wrong name three times": {typed("example"), typed("Example Ltd"), typed(digest[:8])},
		"the address of a name that the page can show": {typed("release@example.org"), "no"},
	} {
		_, w := at(t, say...)
		if _, err := w.Sign(within(t), ask()); !errors.Is(err, ceremony.ErrNotConfirmed) {
			t.Errorf("%s: %v", what, err)
		}
	}
	p, w := at(t)
	p.desk.Close()
	if _, err := w.Sign(within(t), ask()); !errors.Is(err, ceremony.ErrNotConfirmed) {
		t.Errorf("a window that was closed: %v", err)
	}
}

func TestAPlanThatChangedIsNoAnswerOfThePerson(t *testing.T) {
	for _, step := range []bool{false, true} {
		q := ask()
		q.Again = func(context.Context) (string, error) { return strings.Repeat("0", 64), nil }
		say := typed("Example")
		if step {
			q.Title, q.Button, say = "Set up the card day", "Set up day", "go"
		}
		_, w := at(t, say)
		var err error
		if step {
			_, err = w.Begin(within(t), q)
		} else {
			_, err = w.Sign(within(t), q)
		}
		if !errors.Is(err, question.ErrPlanChanged) || errors.Is(err, ceremony.ErrNotConfirmed) {
			t.Errorf("step %v: %v", step, err)
		}
	}
}

func TestTheButtonStartsAStep(t *testing.T) {
	q := ask()
	q.Title, q.Button = "Set up the card day", "Set up day"
	p, w := at(t, "go")
	got, err := w.Begin(within(t), q)
	if err != nil || got != (ceremony.WindowAnswer{Digest: digest}) {
		t.Fatalf("Begin = %+v, %v", got, err)
	}
	if !strings.Contains(p.pages[0], "Set up day") || strings.Contains(p.pages[0], "<input") {
		t.Error("the page has no button, or a field")
	}
	_, w = at(t, "no")
	if _, err := w.Begin(within(t), q); !errors.Is(err, ceremony.ErrNotConfirmed) {
		t.Errorf("a no: %v", err)
	}
}
