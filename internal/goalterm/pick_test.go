package goalterm

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/app"
)

// A terminal keeps what is printed on it, so no text of it holds a digit of a card's number: the digits are for the window.
func TestNoTextHoldsDigitsOfASerialNumber(t *testing.T) {
	cards := []app.Card{
		{ID: "a", Number: "9137", Firmware: "5.7.4", Form: "c", Look: "Polka Red"},
		{ID: "b", Number: "8026", Firmware: "5.7.4", Form: "c", Note: "the desk one"},
	}
	v := app.View{Cards: cards, Goal: &app.GoalView{}}
	v.Goal.Now.Pick = []app.PickCard{{ID: "a", Back: true}, {ID: "b", InUse: "root-a"}}
	list, alike := pickList(v, "root-b")
	for _, text := range []string{list, cardWords(cards[0]), cardWords(cards[1])} {
		for _, c := range cards {
			if strings.Contains(text, c.Number) {
				t.Errorf("a text holds digits of a serial number: %s", text)
			}
		}
	}
	if slices.Contains(alike, true) || strings.Contains(list, lookAlike) {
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
		if strings.Contains(string(code), ".Number") {
			t.Errorf("%s reads the digits of a serial number", name)
		}
	}
}

func TestTwoCardsThatLookTheSameAreNotPicked(t *testing.T) {
	v := app.View{Goal: &app.GoalView{}, Cards: []app.Card{
		{ID: "a", Number: "9137", Firmware: "5.7.4", Form: "c"},
		{ID: "b", Number: "8026", Firmware: "5.7.4", Form: "c"},
		{ID: "c", Number: "5511", Firmware: "5.4.3", Form: "a"},
	}}
	v.Goal.Now.Pick = []app.PickCard{{ID: "a"}, {ID: "b"}, {ID: "c"}}
	list, alike := pickList(v, "root-a")
	if !slices.Equal(alike, []bool{true, true, false}) || !strings.Contains(list, lookAlike) {
		t.Errorf("alike = %v: %s", alike, list)
	}
}
