package goalterm

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"ritueel.id/ritueel/internal/app"
)

// The list of the new cards at a terminal: the same list as the page "Which card becomes ...?" of the window.

const takenOut = "The card of this step was taken out."

// formWords are the size and the plug of a card by the words of [app.Card].Form.
var formWords = map[string]string{
	"a": "full size, USB-A", "a-nano": "small (Nano), USB-A", "c": "full size, USB-C", "c-nano": "small (Nano), USB-C",
	"c-lightning": "USB-C and Lightning", "a-bio": "YubiKey Bio, USB-A", "c-bio": "YubiKey Bio, USB-C",
}

// cardWords tell one plugged card from the others: its look, the person's own words, its size and plug, its firmware.
// No digit of its number is said at a terminal, which keeps what is printed on it. The number is for the window only.
func cardWords(c app.Card) string {
	var parts []string
	for _, said := range []string{c.Look, c.Note} {
		if said != "" {
			parts = append(parts, said)
		}
	}
	if f := formWords[c.Form]; f != "" {
		parts = append(parts, f)
	}
	if c.Firmware != "" {
		parts = append(parts, "firmware "+c.Firmware)
	}
	return strings.Join(parts, ", ")
}

func cardOf(v app.View, id string) (app.Card, bool) {
	i := slices.IndexFunc(v.Cards, func(c app.Card) bool { return c.ID == id })
	if i < 0 {
		return app.Card{}, false
	}
	return v.Cards[i], true
}

// picked says which card the PIN goes to, before the person goes on.
func (w *walker) picked(ctx context.Context, id string) string {
	_, state, err := w.s.View(ctx, 0)
	if err != nil {
		return "The new card is in. "
	}
	c, ok := cardOf(state.(app.View), id)
	if words := cardWords(c); ok && words != "" {
		return "The new card is in: " + words + ". "
	}
	return "The new card is in. "
}

const lookAlike = "Two cards look the same here. Unplug one of them."

// pickList is the list of the new cards in words, and which of them cannot be told from another one that could be picked:
// such a card is not picked at a terminal.
func pickList(v app.View, name string) (string, []bool) {
	now := v.Goal.Now
	words := make([]string, len(now.Pick))
	seen := map[string]int{}
	for i, p := range now.Pick {
		c, _ := cardOf(v, p.ID)
		words[i] = cardWords(c)
		if !p.Reading && p.InUse == "" && p.Why == "" {
			seen[words[i]]++
		}
	}
	alike := make([]bool, len(now.Pick))
	var text strings.Builder
	if now.Stop != nil && now.Stop.Why == app.StopUnplugged {
		text.WriteString(takenOut + "\n")
	}
	fmt.Fprintf(&text, "Which card becomes %s? Nothing is written yet.", name)
	for i, p := range now.Pick {
		line := words[i]
		switch {
		case p.Reading:
			line = "reading..."
		case p.InUse != "":
			line += " (cannot be picked: in use as " + p.InUse + ")"
		case p.Why != "":
			line += " (cannot be picked. " + p.Why + ")"
		default:
			alike[i] = seen[words[i]] > 1
			if p.Back {
				line += " (just put back)"
			}
		}
		fmt.Fprintf(&text, "\n  %d. %s", i+1, line)
	}
	if slices.Contains(alike, true) {
		text.WriteString("\n" + lookAlike)
	}
	fmt.Fprintf(&text, "\nType a number and press Enter, or type stop.")
	return text.String(), alike
}

// pickCard shows the list and waits for a number, and for the cards: the list is said again when they change.
func (w *walker) pickCard(ctx context.Context, v app.View, n int64) error {
	w.about(v.Goal)
	now := v.Goal.Now
	name := ""
	if step, ok := v.Goal.Steps[v.Goal.At].(*app.NewCardStep); ok {
		name = step.Card
	}
	list, alike := pickList(v, name)
	w.once(list)

	wait, cancel := context.WithCancel(ctx)
	defer cancel()
	changed := make(chan error, 1)
	go func() {
		_, _, err := w.s.View(wait, n)
		changed <- err
	}()
	for {
		select {
		case err := <-changed:
			return err
		case t := <-w.c.reading():
			w.c.taken()
			if t.err != nil || t.line == "stop" {
				return w.stop(ctx)
			}
			if i, err := strconv.Atoi(t.line); err == nil && i >= 1 && i <= len(now.Pick) {
				switch p := now.Pick[i-1]; {
				case alike[i-1]:
					w.c.say(lookAlike)
				case !p.Reading && p.InUse == "" && p.Why == "":
					w.shown = "" // the list is said again when it comes back
					return w.act(ctx, `{"do":"pick","card":"`+p.ID+`"}`)
				default:
					w.c.say("That card cannot be picked.")
				}
			}
			w.c.say("%s", list)
		}
	}
}
