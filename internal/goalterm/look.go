package goalterm

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"ritueel.id/ritueel/internal/app"
	"ritueel.id/ritueel/internal/owners"
)

// How a card looks, at a terminal: the same question as the page "How does this card look?" of the window.

// labels are the names of the cards with how they look, as every page says them.
func (w *walker) labels(ctx context.Context, names []string) []string {
	_, state, err := w.s.View(ctx, 0)
	if err != nil {
		return names
	}
	out := make([]string, len(names))
	for i, name := range names {
		out[i] = state.(app.View).Label(name)
	}
	return out
}

// look asks how the card of the step looks, and takes a number of the list, the person's own words, or nothing.
func (w *walker) look(ctx context.Context, v app.View) error {
	w.about(v.Goal)
	c, _ := cardOf(v, v.Goal.Now.Fresh)
	names := app.Looks(c.Shape)
	var text strings.Builder
	text.WriteString("How does this card look? So that you can tell it from the others. Only this computer keeps it.")
	for i, name := range names {
		fmt.Fprintf(&text, "\n  %d. %s", i+1, name)
	}
	if len(names) > 0 {
		text.WriteString("\nType a number, your own words, or press Enter to skip.")
	} else {
		text.WriteString("\nType your own words, or press Enter to skip.")
	}
	w.c.say("%s", text.String())
	for {
		line, err := w.c.line()
		if err != nil || line == "stop" {
			return w.stop(ctx)
		}
		line = strings.TrimSpace(line)
		said := app.Look{Note: line}
		if i, err := strconv.Atoi(line); err == nil && i >= 1 && i <= len(names) {
			said = app.Look{Name: names[i-1]}
		} else if err := owners.CheckWords(line); err != nil {
			w.c.say("Those words cannot be kept: %s.", err)
			continue
		}
		act, err := json.Marshal(map[string]string{"do": "look", "card": v.Goal.Now.Fresh, "look": said.Name, "note": said.Note})
		if err != nil {
			return err
		}
		w.shown = ""
		return w.act(ctx, string(act))
	}
}
