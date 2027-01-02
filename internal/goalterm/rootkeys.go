package goalterm

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/app"
)

// This file starts the goals "replace a key" and "end a key" for the root keys of a certificate root.

const (
	noRootToChange = "ritueel keys replace works on a certificate root on two cards. You have none."
	noKeyToEnd     = "ritueel keys end works on a replaced root key and on the old GPG key that you brought along. You have neither."
)

// Replace leads a person to a new root key beside the present ones, or to a new pair of main keys of a GPG key.
func Replace(ctx context.Context, s Setup) (Done, error) {
	return lead(ctx, s, wayChange, func(ctx context.Context, w *walker, v app.View) error {
		keys := gpgKeys(v)
		if len(keys) == 0 {
			return w.rootKey(ctx, v, "replace", "Which root key does the new one replace?")
		}
		var names []string
		for _, k := range keys {
			names = append(names, "the main keys of the GPG key with the cards "+strings.Join(k.Names, " and ")+", both at once")
		}
		roots := rootKeys(v)
		for _, k := range roots {
			names = append(names, k.name)
		}
		i, err := w.pick("What do you want to replace?", names)
		if err != nil {
			return err
		}
		if i < len(keys) {
			return w.change(ctx, app.ChangesWant{Goal: "replace", Key: keys[i].ID, Place: "cards"})
		}
		k := roots[i-len(keys)]
		w.rootOnly = true
		return w.change(ctx, app.ChangesWant{Goal: "replace", Key: k.key, Card: k.card, Place: "cards"})
	})
}

// End leads a person to the end of a root key that was replaced, or of the GPG key that they brought along.
func End(ctx context.Context, s Setup) (Done, error) {
	return lead(ctx, s, wayChange, func(ctx context.Context, w *walker, v app.View) error {
		var keys, cards, names []string
		for _, k := range rootKeys(v) {
			keys, cards, names = append(keys, k.key), append(cards, k.card), append(names, k.name)
		}
		if v.Changes != nil {
			for _, k := range v.Changes.Keys {
				if k.Kind == "brought" {
					keys, cards, names = append(keys, k.ID), append(cards, ""), append(names, "the old GPG key that you brought along")
				}
			}
		}
		if len(keys) == 0 {
			return &NotBuilt{Msg: noKeyToEnd}
		}
		i, err := w.pick("Which key do you want to end?", names)
		if err != nil {
			return err
		}
		if cards[i] != "" {
			w.rootOnly = true
			for _, l := range v.Left {
				if l.Kind == leftEndStopped && l.Key == keys[i] && l.On == cards[i] {
					return w.finishEnd(ctx, l)
				}
			}
			return w.change(ctx, app.ChangesWant{Goal: "end", Key: keys[i], Card: cards[i]})
		}
		why, err := w.pick("Why does it end?", []string{"another key took its place, in good order", "it is lost or stolen"})
		if err != nil {
			return err
		}
		goal := "end"
		if why == 1 {
			goal = "stolen"
		}
		return w.change(ctx, app.ChangesWant{Goal: goal, Key: keys[i]})
	})
}

// leftEndStopped is the line of "Left to do" about an end that stopped half way.
const leftEndStopped = "end-stopped"

// finishEnd finishes the end of a root key that stopped half way. When its files do not say why the key ends, the person says it,
// because the record keeps that for ever.
func (w *walker) finishEnd(ctx context.Context, l app.Left) error {
	why := l.Why
	if l.Either {
		i, err := w.pick("The end of the root key on "+w.labels(ctx, []string{l.Card})[0]+" stopped half way, and its files do not say why it ends. The record keeps what you say for ever. Why does it end?",
			[]string{"it is lost or stolen: somebody else may have it", "it was only replaced: nothing was wrong with it"})
		if err != nil {
			return err
		}
		if i == 1 {
			why = "end"
		}
	}
	if why == "lost" {
		return w.change(ctx, app.ChangesWant{Goal: goalLostRoot, Card: l.On})
	}
	w.yesOnly = true
	return w.change(ctx, app.ChangesWant{Goal: why, Key: l.Key, Card: l.On})
}

// rootKeyChoice is a root key as the person picks it: by its card.
type rootKeyChoice struct{ key, card, name string }

func rootKeys(v app.View) (out []rootKeyChoice) {
	for _, k := range mainKeys(v) {
		if k.Way != wayRoot {
			continue
		}
		for _, c := range k.Cards {
			out = append(out, rootKeyChoice{k.ID, c.ID, "the root key of " + k.Title + " on the card " + v.Label(c.Name)})
		}
	}
	return out
}

// rootKey asks which root key, by its card, and starts the goal.
func (w *walker) rootKey(ctx context.Context, v app.View, goal, question string) error {
	keys := rootKeys(v)
	if len(keys) == 0 {
		return &NotBuilt{Msg: noRootToChange}
	}
	names := make([]string, len(keys))
	for i, k := range keys {
		names[i] = k.name
	}
	i, err := w.pick(question, names)
	if err != nil {
		return err
	}
	w.rootOnly = true
	return w.change(ctx, app.ChangesWant{Goal: goal, Key: keys[i].key, Card: keys[i].card, Place: "cards"})
}

// overlapDay asks the last day on which the old root key signs beside the new one. There is no usual day.
func (w *walker) overlapDay(ctx context.Context, step *app.OverlapDayStep) error {
	if step.Gpg {
		w.c.say("Until which day shall your old key on %s be valid beside the new one? Only you know who has to move to the new one, and how long that takes.", w.labels(ctx, []string{step.Card})[0])
	} else {
		w.c.say("Until which day shall the old root key on %s sign too? Your slowest machine must have the new files by then.", w.labels(ctx, []string{step.Card})[0])
	}
	for range tries {
		w.c.say("Type the day as year-month-day, for example 2028-03-01, or type stop.")
		line, err := w.c.line()
		if err != nil || line == "stop" {
			return w.stop(ctx)
		}
		t, err := time.Parse(time.DateOnly, strings.TrimSpace(line))
		if err != nil {
			continue
		}
		text, err := json.Marshal(map[string]any{"do": "overlap-day", "day": app.CalendarDay{Year: t.Year(), Month: int(t.Month()), Day: t.Day()}})
		if err != nil {
			return err
		}
		return w.act(ctx, string(text))
	}
	return w.stop(ctx)
}
