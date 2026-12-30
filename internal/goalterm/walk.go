package goalterm

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

	"ritueel.id/ritueel/internal/app"
)

// walk does what each state asks for, until the goal is reached or the person stops.
func (w *walker) walk(ctx context.Context) (Done, error) {
	var n int64
	var answered string
	seen := false
	w.step = -1
	for {
		next, state, err := w.s.View(ctx, n)
		if err != nil {
			return Done{}, err
		}
		n = next
		v := state.(app.View)
		open, asked, halted := w.c.state()
		if v.Goal == nil {
			switch {
			case v.Just != nil:
				return w.end(v), nil
			case (seen || halted) && !open:
				return Done{}, ErrNoStart // nothing of the goal was kept
			}
			continue
		}
		seen = true
		if open {
			continue
		}
		now := v.Goal.Now
		now.Lines, now.Touched, now.Waits = nil, 0, nil
		text, err := json.Marshal(now)
		if err != nil {
			return Done{}, err
		}
		key := fmt.Sprintf("%d %d %t %s", asked, v.Goal.At, v.Goal.Open, text)
		if key == answered {
			continue
		}
		acted, err := w.react(ctx, v.Goal)
		if err != nil {
			return Done{}, err
		}
		answered = ""
		if acted {
			answered = key
		}
	}
}

// base is what every step has.
func base(s app.Step) app.Base {
	v := reflect.ValueOf(s).Elem().FieldByName("Base")
	b, _ := v.Interface().(app.Base)
	return b
}

// enter waits for the person. words are what they can type beside Enter and stop. A stop ends the goal.
func (w *walker) enter(ctx context.Context, ask string, words ...string) (string, error) {
	for {
		w.c.say("%s", ask)
		line, err := w.c.line()
		if err != nil || line == "stop" {
			return "", w.stop(ctx)
		}
		if line == "" {
			return "", nil
		}
		for _, word := range words {
			if line == word {
				return line, nil
			}
		}
	}
}

// stop ends the goal and waits until it holds nothing any more.
func (w *walker) stop(ctx context.Context) error {
	if err := w.act(ctx, `{"do":"stop"}`); err != nil {
		return err
	}
	var n int64
	for {
		next, state, err := w.s.View(ctx, n)
		if err != nil {
			return err
		}
		n = next
		if v := state.(app.View); v.Goal == nil || !v.Goal.Open {
			return ErrStopped
		}
	}
}

// ask presses the button of a question after the person pressed Enter.
func (w *walker) ask(ctx context.Context, words, kind string) (bool, error) {
	if _, err := w.enter(ctx, words+" Press Enter, or type stop."); err != nil {
		return false, err
	}
	return true, w.act(ctx, `{"do":"ask","kind":"`+kind+`"}`)
}

// about names the step once.
func (w *walker) about(g *app.GoalView) {
	if g.At == w.step {
		return
	}
	w.step = g.At
	b := base(g.Steps[g.At])
	w.c.say("\nStep %d of %d: %s. You need %s.", g.At+1, len(g.Steps), b.Title, b.Needs)
	if t, ok := g.Steps[g.At].(*app.TouchStep); ok {
		for _, line := range t.Sure {
			w.c.say("  %s", line)
		}
	}
}

// once says a line about the cards, and says it again only after another one.
func (w *walker) once(line string) {
	if line != "" && line != w.shown {
		w.c.say("%s", line)
	}
	w.shown = line
}

// react does the one thing that a state asks for. It reports whether the person did something, so that the same state is
// not asked for twice.
func (w *walker) react(ctx context.Context, g *app.GoalView) (acted bool, err error) {
	if !g.Open {
		if _, err := w.enter(ctx, "Press Enter to go on, or type stop."); err != nil {
			return false, err
		}
		w.step = -1
		return true, w.act(ctx, `{"do":"continue"}`)
	}
	step, now := g.Steps[g.At], g.Now
	w.about(g)
	switch {
	case now.Phase == app.PhaseMissed:
		why := "The step stopped."
		if s := now.Stop; s != nil && s.Why == app.StopLate {
			why = "A card waited for a touch too long."
		} else if s != nil && s.Why == app.StopUnplugged {
			why = "The card " + s.Card + " was taken out."
		}
		if _, err := w.enter(ctx, why+" Press Enter to try the step again, or type stop."); err != nil {
			return false, err
		}
		return true, w.act(ctx, `{"do":"again"}`)
	case now.Ask != nil && now.Ask.Kind == app.AskOldKey:
		return w.openKey(ctx, now)
	case now.Ask != nil && now.Ask.Kind == app.AskNewPassphrase:
		return w.ask(ctx, "Next you choose the passphrase.", now.Ask.Kind)
	case now.Ask != nil && now.Ask.Kind == app.AskNewPIN:
		return w.ask(ctx, "The new card is in. Next you choose its PIN.", now.Ask.Kind)
	case now.Ask != nil:
		return w.ask(ctx, "Next the plan of this step is shown.", now.Ask.Kind)
	case now.Phase == app.PhasePlug:
		w.once(plug(step, now))
	case now.Phase == app.PhaseCards:
		var parts []string
		if len(now.Missing) > 0 {
			parts = append(parts, "Put in: "+strings.Join(now.Missing, ", ")+".")
		}
		if touch, ok := step.(*app.TouchStep); ok && len(now.Extra) > 0 {
			parts = append(parts, "Take out every card but "+strings.Join(touch.Cards, ", ")+".")
		}
		w.once(strings.Join(parts, " "))
	case now.Phase == app.PhaseTouch && now.Waits != nil:
		w.once("Touch " + now.Waits.Name + " when it blinks.")
	case now.Phase == app.PhaseForm:
		return w.form(ctx, step, now)
	}
	return false, nil
}

// plug says which card to put in.
func plug(step app.Step, now app.Now) string {
	var line string
	switch card, isNew := step.(*app.NewCardStep); {
	case len(now.Missing) > 0:
		line = "Put in the card " + strings.Join(now.Missing, ", ") + "."
	case isNew && now.FreshSeen > 1:
		line = "Put in one new card only. Take the other new cards out."
	case isNew:
		line = "Put in a new card for " + card.Card + "."
	}
	if len(now.Wrong) > 0 {
		line += " Already in: " + strings.Join(now.Wrong, ", ") + ". A card that is not new can stay."
	}
	return line
}

// form is a step that no card changes.
func (w *walker) form(ctx context.Context, step app.Step, now app.Now) (bool, error) {
	switch base(step).Kind {
	case app.StepOldKey:
		return w.openKey(ctx, now)
	case app.StepEndPlaces:
		return w.twoPlaces(ctx, now, `{"do":"places-chosen"}`)
	case "files":
		return w.twoPlaces(ctx, now, `{"do":"save-files"}`)
	case "root-away":
		roots := step.(*app.AwayStep).Cards
		w.c.say("Put the root cards %s in two different places.", strings.Join(roots, " and "))
		w.c.say("Type the names of those that are in their places now, with a space between them, and press Enter.")
		line, err := w.c.line()
		if err != nil || line == "stop" {
			return false, w.stop(ctx)
		}
		there, err := json.Marshal(append([]string{}, strings.Fields(line)...))
		if err != nil {
			return false, err
		}
		return true, w.act(ctx, `{"do":"root-away","there":`+string(there)+`}`)
	}
	return false, nil
}

// openKey is the step "open your old key".
func (w *walker) openKey(ctx context.Context, now app.Now) (bool, error) {
	old := now.OldKey
	switch {
	case old == nil:
		return false, nil
	case old.Opened != nil:
		k := old.Opened
		w.c.say("This is the key:\n  %s <%s>\n  fingerprint %s\n  made %s", k.Name, k.Address, k.Fingerprint, k.Made)
		line, err := w.enter(ctx, "Press Enter when it is your key, or type other, or stop.", "other")
		if err != nil {
			return false, err
		}
		if line == "other" {
			w.places.setKey("")
			return true, w.act(ctx, `{"do":"old-key-other"}`)
		}
		return true, w.act(ctx, `{"do":"next"}`)
	case old.NoFile:
		if err := w.nameKey(ctx); err != nil {
			return false, err
		}
		return true, w.act(ctx, `{"do":"old-key-from","from":"file"}`)
	}
	line, err := w.enter(ctx, "Press Enter to open "+old.File+", or type other to name another file, or stop.", "other")
	if err != nil {
		return false, err
	}
	if line == "other" {
		w.places.setKey("")
		return true, w.act(ctx, `{"do":"old-key-from","from":"file"}`)
	}
	return true, w.act(ctx, `{"do":"ask","kind":"`+app.AskOldKey+`"}`)
}

// nameKey asks for the file of the exported old key.
func (w *walker) nameKey(ctx context.Context) error {
	for {
		w.c.say("Export your old GPG key to a file: gpg --export-secret-keys --armor YOUR-ADDRESS > old-key.asc")
		w.c.say("Type the path of that file and press Enter, or type stop.")
		line, err := w.c.line()
		if err != nil || line == "stop" {
			return w.stop(ctx)
		}
		if w.places.setKey(line) {
			return nil
		}
		w.c.say("There is no file with this name.")
	}
}

// twoPlaces shows the two folders for files, or asks for them, and presses the button.
func (w *walker) twoPlaces(ctx context.Context, now app.Now, act string) (bool, error) {
	if len(now.Places) == 2 {
		line, err := w.enter(ctx, "The two places are "+now.Places[0]+" and "+now.Places[1]+
			". Press Enter to use them, or type other, or stop.", "other")
		if err != nil {
			return false, err
		}
		if line == "" {
			return true, w.act(ctx, act)
		}
	}
	for {
		var folders []string
		for _, which := range []string{"first", "second"} {
			w.c.say("Type the path of the %s folder for files, for example on a USB stick, and press Enter, or type stop.", which)
			line, err := w.c.line()
			if err != nil || line == "stop" {
				return false, w.stop(ctx)
			}
			folders = append(folders, line)
		}
		if w.places.setFolders(folders[0], folders[1]) {
			return false, nil // the goal looks at the folders again, and shows them
		}
		w.c.say("These are not two folders that are there. Each must exist, and they must differ.")
	}
}

// end is what is left and what does the same.
func (w *walker) end(v app.View) Done {
	w.c.say("\nYour GPG key is made. These are TEST keys: never rely on them and never publish them.")
	for _, l := range v.Left {
		w.c.say("Left to do: put %s in its place, apart from %s.", l.Card, l.ApartFrom)
	}
	return w.same()
}
