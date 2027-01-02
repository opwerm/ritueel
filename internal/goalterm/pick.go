package goalterm

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"ritueel.id/ritueel/internal/app"
)

// The list of the new cards at a terminal: the same list as the page "Which card becomes ...?" of the window.

// A card is told from the others by [app.Card].Words: no digit of its number is said at a terminal, which keeps what is
// printed on it. The number is for the window only.

const takenOut = "The card of this step was taken out."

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
	if words := c.Words(); ok && words != "" {
		return "The new card is in: " + words + ". "
	}
	return "The new card is in. "
}

const lookAlike = "Two cards look the same here. Unplug one of them."

const (
	notReadYet = "A card is not read yet, and it may be the one that you mean. Wait, or unplug it. No card can be picked until then."
	notRead    = "A card could not be read, and it may be the one that you mean. Unplug it. No card can be picked until then."
	noPick     = "That card cannot be picked."
)

// pickList is the list of the new cards in words, and for each of them why it cannot be picked, "" when it can. At a terminal
// a card that looks the same as another one that could be picked is not picked, and no card is while one of them did not say
// which it is: it can be the twin of any other.
func pickList(v app.View, name string) (string, []string) {
	now := v.Goal.Now
	words := make([]string, len(now.Pick))
	seen := map[string]int{}
	hold := ""
	for i, p := range now.Pick {
		c, _ := cardOf(v, p.ID)
		words[i] = c.Words()
		switch {
		case p.Reading:
			hold = notReadYet
		case p.Failed:
			if hold == "" {
				hold = notRead
			}
		case p.InUse == "" && p.Why == "":
			seen[words[i]]++
		}
	}
	why := make([]string, len(now.Pick))
	var text strings.Builder
	if now.Stop != nil && now.Stop.Why == app.StopUnplugged {
		text.WriteString(takenOut + "\n")
	}
	fmt.Fprintf(&text, "Which card becomes %s? Nothing is written yet.", name)
	for i, p := range now.Pick {
		line := words[i]
		why[i] = noPick
		switch {
		case p.Reading:
			line = strings.TrimSpace("reading... " + p.Why)
		case p.Failed:
			line = p.Why
		case p.InUse != "":
			line += " (cannot be picked: in use as " + p.InUse + ")"
		case p.Why != "":
			line += " (cannot be picked. " + p.Why + ")"
		default:
			if why[i] = hold; hold == "" && seen[words[i]] > 1 {
				why[i] = lookAlike
			}
			if p.Back {
				line += " (just put back)"
			}
		}
		fmt.Fprintf(&text, "\n  %d. %s", i+1, line)
	}
	if hold != "" {
		text.WriteString("\n" + hold + "\nOr type stop and press Enter.")
		return text.String(), why
	}
	if slices.Contains(why, lookAlike) {
		text.WriteString("\n" + lookAlike)
	}
	text.WriteString("\nType a number and press Enter, or type stop.")
	return text.String(), why
}

// pickCard shows the list and waits for a number, and for the cards: the list is said again when they change.
func (w *walker) pickCard(ctx context.Context, v app.View, n int64) error {
	w.about(v.Goal)
	now := v.Goal.Now
	name := ""
	if step, ok := v.Goal.Steps[v.Goal.At].(*app.NewCardStep); ok {
		name = step.Card
	}
	list, why := pickList(v, name)
	w.once(list)

	// wait ends with the next state
	wait, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		defer cancel()
		_, _, _ = w.s.View(wait, n)
	}()
	for {
		line, err := w.c.take(wait, false)
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case errors.Is(err, context.Canceled): // the list changed, or the goal went on
			return nil
		case err != nil || line == "stop":
			return w.stop(ctx)
		}
		if i, err := strconv.Atoi(line); err == nil && i >= 1 && i <= len(now.Pick) {
			if why[i-1] == "" {
				w.shown = "" // the list is said again when it comes back
				return w.act(ctx, `{"do":"pick","card":"`+now.Pick[i-1].ID+`"}`)
			}
			w.c.say("%s", why[i-1])
		}
		w.c.say("%s", list)
	}
}
