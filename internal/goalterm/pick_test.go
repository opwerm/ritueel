package goalterm

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/app"
	"ritueel.id/ritueel/internal/prompt"
	"ritueel.id/ritueel/internal/window/question"
)

// A terminal keeps what is printed on it, so no text of it holds a digit of a card's number: the digits are for the window.
func TestNoTextHoldsDigitsOfASerialNumber(t *testing.T) {
	cards := []app.Card{
		{ID: "a", Number: "9137", Firmware: "5.7.4", Form: "c", Look: "Polka Red"},
		{ID: "b", Number: "8026", Firmware: "5.7.4", Form: "c", Note: "the desk one"},
	}
	v := app.View{Cards: cards, Goal: &app.GoalView{}}
	v.Goal.Now.Pick = []app.PickCard{{ID: "a", Back: true}, {ID: "b", InUse: "root-a"}}
	list, why := pickList(v, "root-b")
	for _, text := range []string{list, cards[0].Words(), cards[1].Words()} {
		for _, c := range cards {
			if strings.Contains(text, c.Number) {
				t.Errorf("a text holds digits of a serial number: %s", text)
			}
		}
	}
	if slices.Contains(why, lookAlike) || strings.Contains(list, lookAlike) {
		t.Errorf("two cards that differ are called the same: %s", list)
	}
	// Nothing else of this package reads the digits.
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		code, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(code), ".Number") || strings.Contains(string(code), ".Digits") {
			t.Errorf("%s reads the digits of a serial number", name)
		}
	}
}

// noTerminal is a person who types nothing.
type noTerminal struct{}

func (noTerminal) IsTerminal() bool                            { return false }
func (noTerminal) Write(string) error                          { return nil }
func (noTerminal) Hide(context.Context) (prompt.Hidden, error) { return nil, io.EOF }

// The question for a new PIN brings the digits for the window. The terminal prints what the card looks like and not them.
func TestTheQuestionForAPINPrintsNoDigits(t *testing.T) {
	var out strings.Builder
	c := &console{in: strings.NewReader(""), out: &out}
	src, err := prompt.NewSource(noTerminal{})
	if err != nil {
		t.Fatal(err)
	}
	c.src = src
	q := question.Choice{What: question.RootCardPIN, Card: "root-a", Title: "Choose the PIN of root-a", Digits: "9137",
		Lines: []string{"The card that is set up: Polka Red, firmware 5.7.4."}}
	if _, err := c.Choose(t.Context(), q); err == nil {
		t.Error("a PIN came from nowhere")
	}
	if !strings.Contains(out.String(), "Polka Red") || strings.Contains(out.String(), "9137") {
		t.Errorf("the question: %s", out.String())
	}
}

// A card that did not say which it is can be the twin of any other, so nothing is picked beside it.
func TestNothingIsPickedBesideACardThatIsNotRead(t *testing.T) {
	v := app.View{Goal: &app.GoalView{}, Cards: []app.Card{{ID: "a", Firmware: "5.7.4", Form: "c"}, {ID: "b"}}}
	for name, tc := range map[string]struct {
		other app.PickCard
		says  string
	}{
		"reading": {app.PickCard{ID: "b", Reading: true}, notReadYet},
		"busy":    {app.PickCard{ID: "b", Reading: true, Why: "Another program uses this card."}, notReadYet},
		"failed":  {app.PickCard{ID: "b", Failed: true, Why: "ritueel could not read this card."}, notRead},
	} {
		t.Run(name, func(t *testing.T) {
			v := v
			v.Goal = &app.GoalView{}
			v.Goal.Now.Pick = []app.PickCard{{ID: "a"}, tc.other}
			list, why := pickList(v, "root-a")
			if why[0] != tc.says || why[1] == "" || !strings.Contains(list, tc.says) || !strings.Contains(list, tc.other.Why) {
				t.Errorf("why = %q: %s", why, list)
			}
		})
	}
}

// A card that a person marked stands in the list with the reason of the app, and its number picks nothing.
func TestAMarkedCardIsNotPickedAtATerminal(t *testing.T) {
	const marked = "It is marked “Never empty this card”. You can take the mark away on the page of this card."
	v := app.View{Goal: &app.GoalView{}, Cards: []app.Card{{ID: "a", Firmware: "5.7.4", Form: "c"}, {ID: "b", Firmware: "5.7.4", Form: "c"}}}
	v.Goal.Now.Pick = []app.PickCard{{ID: "a", Why: marked}, {ID: "b"}}
	list, why := pickList(v, "root-a")
	if !slices.Equal(why, []string{noPick, ""}) || !strings.Contains(list, "(cannot be picked. "+marked+")") {
		t.Errorf("why = %q: %s", why, list)
	}
}

func TestTwoCardsThatLookTheSameAreNotPicked(t *testing.T) {
	v := app.View{Goal: &app.GoalView{}, Cards: []app.Card{
		{ID: "a", Number: "9137", Firmware: "5.7.4", Form: "c"},
		{ID: "b", Number: "8026", Firmware: "5.7.4", Form: "c"},
		{ID: "c", Number: "5511", Firmware: "5.4.3", Form: "a"},
	}}
	v.Goal.Now.Pick = []app.PickCard{{ID: "a"}, {ID: "b"}, {ID: "c"}}
	list, why := pickList(v, "root-a")
	if !slices.Equal(why, []string{lookAlike, lookAlike, ""}) || !strings.Contains(list, lookAlike) {
		t.Errorf("why = %q: %s", why, list)
	}
}
