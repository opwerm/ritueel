package goalterm

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/app"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/window"
)

// This file starts the goals for keys that are there: the plan is shown, and the goal begins on the word of the person.

const testCardsOnly = "This version works with test keys on test cards only."

// noKeys is what a person reads who has no key on cards.
const noKeys = "You have no GPG key on cards yet. ritueel keys make gpg makes one."

// The IDs of these goals, as the app has them.
const (
	goalAddCard  = "add-card"
	goalLostCard = "lost-card"
	goalRenew    = "renew"
	goalLostRoot = "lost-root"
	goalNewPair  = "new-pair"
	// goalSigningKey adds a signing key in AWS KMS to a software key that is there.
	goalSigningKey = "signing-key"
)

// gpgKeys are the main keys of the GPG keys, without those of certificate roots.
func gpgKeys(v app.View) []app.KeyFacts {
	return slices.DeleteFunc(mainKeys(v), func(k app.KeyFacts) bool { return k.Way != wayGPG })
}

// AddCard leads a person to one more day-to-day card.
func AddCard(ctx context.Context, s Setup) (Done, error) {
	return lead(ctx, s, wayChange, func(ctx context.Context, w *walker, v app.View) error {
		keys := gpgKeys(v)
		if len(keys) == 0 {
			return &NotBuilt{Msg: noKeys}
		}
		var names []string
		for _, k := range keys {
			names = append(names, "the key with the cards "+strings.Join(k.Names, " and "))
		}
		i, err := w.pick("Which key gets one more day-to-day card?", names)
		if err != nil {
			return err
		}
		return w.change(ctx, app.ChangesWant{Goal: "add-card", Key: keys[i].ID})
	})
}

// LostCard leads a person through the loss of a card. name is the name of the card, "" to ask.
func LostCard(ctx context.Context, s Setup, name string) (Done, error) {
	return lead(ctx, s, wayChange, func(ctx context.Context, w *walker, v app.View) error {
		if len(gpgKeys(v)) == 0 && (v.Changes == nil || !slices.ContainsFunc(v.Changes.Cards, func(c app.CardSheet) bool {
			return c.Lost != nil && c.Lost.Root
		})) {
			return &NotBuilt{Msg: noKeys}
		}
		// the cards that can be reported: those that hold a key
		var ids, names []string
		var roots []bool
		for _, sheet := range v.Changes.Cards {
			i := slices.IndexFunc(v.Cards, func(c app.Card) bool { return c.ID == sheet.ID })
			if i < 0 || (name == "" && sheet.Lost == nil) {
				continue
			}
			if name == "" || v.Cards[i].Name == name {
				ids, names = append(ids, sheet.ID), append(names, v.Cards[i].Name)
				roots = append(roots, sheet.Lost != nil && sheet.Lost.Root)
			}
		}
		if len(ids) == 0 {
			return &NotBuilt{Msg: "No card of yours that holds a key has this name. ritueel cards shows your cards."}
		}
		i := 0
		if name == "" {
			var err error
			if i, err = w.pick("Which card is lost or stolen?", names); err != nil {
				return err
			}
		}
		goal := goalLostCard
		if roots[i] {
			goal = goalLostRoot
			w.rootOnly = !slices.ContainsFunc(v.Changes.Cards, func(c app.CardSheet) bool {
				return c.ID == ids[i] && slices.ContainsFunc(c.Keys, func(k app.KeyLink) bool { return strings.HasSuffix(k.ID, "/main") })
			})
		}
		return w.change(ctx, app.ChangesWant{Goal: goal, Card: ids[i]})
	})
}

// Renew leads a person through the yearly renewal of a GPG key or of a certificate root.
func Renew(ctx context.Context, s Setup) (Done, error) {
	return lead(ctx, s, wayChange, func(ctx context.Context, w *walker, v app.View) error {
		keys := mainKeys(v)
		if len(keys) == 0 {
			return &NotBuilt{Msg: "You have no key on cards yet. ritueel keys make gpg makes a GPG key."}
		}
		var names []string
		for _, k := range keys {
			name := "your GPG key with the cards " + strings.Join(k.Names, " and ")
			switch {
			case k.Way == waySoftware:
				name = "the software key of " + k.Title
			case k.Title != "":
				name = "the certificate root " + k.Title
			}
			names = append(names, name)
		}
		i, err := w.pick("Which key do you want to renew?", names)
		if err != nil {
			return err
		}
		return w.change(ctx, app.ChangesWant{Goal: "renew", Key: keys[i].ID})
	})
}

// software leads to the keys of a software project, or to the signing key of one that is there.
func (w *walker) softwareStart(ctx context.Context, place guide.Place, v app.View) error {
	keys := slices.DeleteFunc(mainKeys(v), func(k app.KeyFacts) bool { return k.Way != waySoftware })
	if len(keys) == 0 {
		return w.start(ctx, place)
	}
	var names []string
	for _, k := range keys {
		names = append(names, "add a signing key in AWS KMS to "+k.Title+", or save its keyring file again")
	}
	// with one owner who has the keys of a project, those of another one are always refused, so they are not offered
	if len(v.Owners) != 1 {
		names = append(names, "make the keys of another project")
	}
	i, err := w.pick("What do you want to do?", names)
	if err != nil {
		return err
	}
	if i == len(keys) {
		return w.start(ctx, place)
	}
	return w.change(ctx, app.ChangesWant{Goal: goalSigningKey, Key: keys[i].ID})
}

// mainKeys are the main keys on cards that the person has.
func mainKeys(v app.View) (out []app.KeyFacts) {
	if v.Changes == nil {
		return nil
	}
	for _, k := range v.Changes.Keys {
		if k.Kind == "top" {
			out = append(out, k)
		}
	}
	return out
}

// pick asks for one of the names, and takes the only one without a question.
func (w *walker) pick(question string, names []string) (int, error) {
	if len(names) == 1 {
		return 0, nil
	}
	w.c.say("\n%s", question)
	for i, n := range names {
		w.c.say("  %d. %s", i+1, n)
	}
	i, err := w.number(len(names))
	return i - 1, err
}

// change shows the plan of the wish, and starts the goal on the word of the person.
func (w *walker) change(ctx context.Context, want app.ChangesWant) error {
	text, err := json.Marshal(want)
	if err != nil {
		return err
	}
	wish, err := window.NewMessage(string(text))
	if err != nil {
		return err
	}
	out, err := w.s.Preview(ctx, wish)
	if err != nil {
		return err
	}
	p, ok := out.(app.ChangesPreview)
	switch {
	case !ok:
		return ErrNoStart
	case !p.CanStart:
		return &NotBuilt{Msg: p.Why}
	}
	w.c.say("\n%s", p.Lead)
	if p.Warn != "" {
		w.c.say("%s", p.Warn)
	}
	w.c.say("\nThe plan:")
	for _, r := range p.Rows {
		w.c.say("  %s. %s", r.Title, r.Does)
	}
	w.c.say("\nHave ready: %s", p.Ready)
	for _, who := range p.Who {
		w.c.say("%s", who.Text)
	}
	switch {
	case w.yesOnly:
		w.c.say("Before the end is finished, you type the first eight characters that ritueel names. Nothing is signed.")
	case want.Goal == goalLostRoot:
		w.c.say("Before a key is ended, you type the first eight characters that ritueel names. Each plan that signs is shown before it runs.")
	default:
		w.c.say("Each plan that signs is shown before it runs, and you type the first eight characters of its digest.")
	}
	switch {
	case strings.HasSuffix(want.Key, "/"+waySoftware):
		w.c.say("%s", p.NotBuilt)
	case p.NotBuilt != "" && !w.rootOnly:
		w.c.say("ritueel does not publish your keys here. You do that yourself at the end: ritueel keys publish")
	}
	w.c.say("\nPress Enter to start, or type stop.")
	if line, err := w.c.line(); err != nil || line != "" {
		return ErrNoStart
	}
	return w.act(ctx, `{"do":"change","want":`+string(text)+`}`)
}
