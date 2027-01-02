package goalterm

import (
	"context"
	"encoding/json"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"ritueel.id/ritueel/internal/app"
)

// walk does what each state asks for, until the goal is reached or the person stops.
func (w *walker) walk(ctx context.Context) (Done, error) {
	var n int64
	seen := false
	w.step = -1
	for {
		// a state that was there before the last act says nothing any more
		next, state, err := w.s.View(ctx, max(n, w.acted))
		if err != nil {
			return Done{}, err
		}
		n = next
		v := state.(app.View)
		open, _, halted := w.c.state()
		if v.Goal == nil {
			switch {
			case v.Just != nil && v.Just.Ended != nil:
				w.left(v.Left)
				return Done{}, ErrEnded
			case v.Just != nil:
				return w.end(v), nil
			case w.practising && seen && v.Practice != nil && !open:
				return w.practised(v.Practice), nil
			case (seen || halted) && !open && w.way == waySign:
				return Done{}, ErrNotSigned
			case (seen || halted) && !open:
				return Done{}, ErrNoStart // nothing of the goal was kept
			}
			continue
		}
		seen, w.root, w.goal = true, v.Goal.Way == wayRoot, v.Goal.ID
		w.software = v.Goal.Way == waySoftware
		if open {
			continue
		}
		if w.c.wantsStop() { // said to a question of the goal
			return Done{}, w.stop(ctx)
		}
		if v.Goal.Now.Answered { // the goal works on the answer, and the next state says what it wants then
			continue
		}
		switch {
		case v.Choose != nil:
			err = w.choose(ctx, v.Choose)
		case v.Goal.Now.Phase == app.PhasePick:
			err = w.pickCard(ctx, v, n)
		case v.Goal.Now.Phase == app.PhaseLook:
			err = w.look(ctx, v)
		default:
			err = w.react(ctx, v.Goal)
		}
		if err != nil {
			return Done{}, err
		}
	}
}

// practised says at the end of a practice what to do with its cards and its files.
func (w *walker) practised(p *app.PracticeView) Done {
	w.c.say("\nYour practice is done. These are TEST keys: they are not your keys, and nothing was sent to a server.")
	w.c.say("The cards you practised with: %s. %s", strings.Join(p.Cards, ", "), app.EmptyACard)
	w.c.say("The files of the practice are apart from your real keys. Delete their folder when you do not need them:")
	for _, dir := range p.Folders {
		w.c.say("  %s", dir)
	}
	return Done{}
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
		if line == "" || slices.Contains(words, line) {
			return line, nil
		}
	}
}

// stop ends the goal and waits until it holds nothing any more.
func (w *walker) stop(ctx context.Context) error {
	if _, err := w.halt(ctx); err != nil {
		return err
	}
	return ErrStopped
}

// halt stops the goal, waits until it holds nothing any more, and gives the stopped goal, nil when nothing of it was kept.
func (w *walker) halt(ctx context.Context) (*app.GoalView, error) {
	if err := w.act(ctx, `{"do":"stop"}`); err != nil {
		return nil, err
	}
	var n int64
	for {
		next, state, err := w.s.View(ctx, n)
		if err != nil {
			return nil, err
		}
		n = next
		if v := state.(app.View); v.Goal == nil || !v.Goal.Open {
			return v.Goal, nil
		}
	}
}

// ask presses the button of a question after the person pressed Enter.
func (w *walker) ask(ctx context.Context, words, kind string) error {
	if _, err := w.enter(ctx, words+" Press Enter, or type stop."); err != nil {
		return err
	}
	return w.act(ctx, `{"do":"ask","kind":"`+kind+`"}`)
}

// about names the step once.
func (w *walker) about(g *app.GoalView) {
	b := base(g.Steps[g.At])
	// without an old key another step stands at the same number
	if g.At == w.step && b.Title == w.title {
		return
	}
	w.step, w.title = g.At, b.Title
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

// react does the one thing that a state asks for.
func (w *walker) react(ctx context.Context, g *app.GoalView) error {
	if !g.Open {
		return w.stopped(ctx, g)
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
		} else if s != nil && s.Why == app.StopSignedOut {
			why = "The session in AWS has ended."
		}
		if run, ok := step.(*app.CloudRunStep); ok && run.Run == app.RunCloudRoot {
			w.c.say("If the account, a Region or a role is wrong, do not try again: type end, and begin again with the same command.")
		}
		line, err := w.enter(ctx, why+" Press Enter to try the step again, type end to end this plan, or type stop.", typeEnd)
		if err != nil {
			return err
		}
		if line == typeEnd {
			return w.stopAndEnd(ctx)
		}
		return w.act(ctx, `{"do":"again"}`)
	case now.Ask != nil && now.Ask.Kind == app.AskOldKey:
		return w.openKey(ctx, now)
	case now.Ask != nil && now.Ask.Kind == app.AskNewPassphrase:
		return w.ask(ctx, "Next you choose the passphrase.", now.Ask.Kind)
	case now.Ask != nil && now.Ask.Kind == app.AskNewPIN:
		if _, err := w.enter(ctx, w.picked(ctx, now.Fresh)+"Next you choose its PIN. Press Enter, or type stop."); err != nil {
			return err
		}
		return w.act(ctx, `{"do":"ask","kind":"`+now.Ask.Kind+`","card":"`+now.Fresh+`"}`)
	case now.Ask != nil:
		w.cloudSure(step)
		return w.ask(ctx, "Next the plan of this step is shown.", now.Ask.Kind)
	case now.Phase == app.PhasePlug:
		now.Missing = w.labels(ctx, now.Missing)
		w.once(plug(step, now))
	case now.Phase == app.PhaseCards:
		var parts []string
		if len(now.Missing) > 0 {
			parts = append(parts, "Put in: "+strings.Join(w.labels(ctx, now.Missing), ", ")+".")
		}
		if touch, ok := step.(*app.TouchStep); ok && len(now.Extra) > 0 {
			parts = append(parts, "Take out every card but "+strings.Join(touch.Cards, ", ")+".")
		}
		w.once(strings.Join(parts, " "))
	case now.Phase == app.PhaseTouch && now.Waits != nil:
		w.once("Touch " + w.labels(ctx, []string{now.Waits.Name})[0] + " when it blinks.")
	case now.Phase == app.PhaseDone && base(step).Kind == stepCertificate && now.Root != nil:
		saved := now.Root.Certificate
		if _, err := w.enter(ctx, "The file is saved in "+saved.SavedIn+". Give it to every machine that must trust your root. Press Enter to go on, or type stop."); err != nil {
			return err
		}
		return w.act(ctx, `{"do":"next"}`)
	case now.Phase == app.PhaseDone && base(step).Kind == app.StepKeyring && now.Keyring != nil:
		if _, err := w.enter(ctx, "The file is saved in "+now.Keyring.SavedIn+". ritueel publishes nothing: put it on the release page of your project, and the fingerprints on its site. Press Enter to go on, or type stop."); err != nil {
			return err
		}
		return w.act(ctx, `{"do":"next"}`)
	case now.Phase == app.PhaseForm:
		return w.form(ctx, step, now)
	}
	return nil
}

// plug says which card to put in.
func plug(step app.Step, now app.Now) string {
	var line string
	card, isNew := step.(*app.NewCardStep)
	switch {
	case len(now.Missing) > 0:
		line = "Put in the card " + strings.Join(now.Missing, ", ") + "."
	case isNew:
		line = "Put in a new card for " + card.Card + "."
	}
	if now.Stop != nil && now.Stop.Why == app.StopUnplugged && isNew {
		line = takenOut + " " + line
	}
	if len(now.Wrong) > 0 {
		line += " Already in: " + strings.Join(now.Wrong, ", ") + ". A card that is not new can stay."
	}
	return line
}

// form is a step that no card changes.
func (w *walker) form(ctx context.Context, step app.Step, now app.Now) error {
	// every goal that uses a root card ends with this step
	if base(step).Kind == app.StepCardBack {
		return w.cardBack(ctx, step.(*app.CardBackStep))
	}
	if done, err := w.cloudForm(ctx, step, now); done {
		return err
	}
	if w.way == waySign {
		return w.signForm(ctx, base(step).Kind, now)
	}
	switch base(step).Kind {
	case "new-card-now":
		return w.cardNow(ctx)
	case "end-key":
		for _, line := range step.(*app.EndKeyStep).Sure {
			w.c.say("  %s", line)
		}
		if _, err := w.enter(ctx, "Press Enter to choose the files that end it, or type stop."); err != nil {
			return err
		}
		return w.act(ctx, `{"do":"end-choose"}`)
	case app.StepOldKey:
		return w.openKey(ctx, now)
	case app.StepWho:
		return w.who(ctx)
	case app.StepRootName:
		return w.rootName(ctx, step.(*app.RootNameStep))
	case app.StepOverlapDay:
		return w.overlapDay(ctx, step.(*app.OverlapDayStep))
	case app.StepProject:
		return w.project(ctx)
	case app.StepKeyring:
		return w.keyring(ctx, now)
	case stepCertificate:
		return w.certificate(ctx, now)
	case app.StepEndPlaces:
		return w.twoPlaces(ctx, now, `{"do":"places-chosen"}`, 0)
	case "files":
		// the first copy is written by now, so only the second place can be changed
		return w.twoPlaces(ctx, now, `{"do":"save-files"}`, 1)
	case "root-away":
		roots := step.(*app.AwayStep).Cards
		w.c.say("Put the root cards %s in two different places.", strings.Join(roots, " and "))
		w.c.say("Type the names of those that are in their places now, with a space between them, and press Enter.")
		line, err := w.c.line()
		if err != nil || line == "stop" {
			return w.stop(ctx)
		}
		there, err := json.Marshal(append([]string{}, strings.Fields(line)...))
		if err != nil {
			return err
		}
		return w.act(ctx, `{"do":"root-away","there":`+string(there)+`}`)
	}
	return nil
}

// cardNow asks whether the new card is made now.
func (w *walker) cardNow(ctx context.Context) error {
	for range tries {
		w.c.say("Do you want to make a new day-to-day card now? Type yes, later or stop.")
		switch line, err := w.c.line(); {
		case err != nil || line == "stop":
			return w.stop(ctx)
		case line == "yes":
			return w.act(ctx, `{"do":"card-now","now":true}`)
		case line == "later":
			w.noNewCard = true
			return w.act(ctx, `{"do":"card-now","now":false}`)
		}
	}
	return w.stop(ctx)
}

// cardBack is the step that puts a root card back.
func (w *walker) cardBack(ctx context.Context, step *app.CardBackStep) error {
	// a signature does not name the card: either of the two root cards can have signed
	ask := "Press Enter when the card is back in its place, or type later, or stop."
	if step.Card != "" {
		away := ""
		if step.ApartFrom != "" {
			away = ", away from " + step.ApartFrom
		}
		w.c.say("Put %s back in its place%s.", step.Card, away)
		ask = "Press Enter when it is there, or type later, or stop."
	}
	line, err := w.enter(ctx, ask, "later")
	if err != nil {
		return err
	}
	return w.act(ctx, `{"do":"card-is-back","placed":`+strconv.FormatBool(line == "")+`}`)
}

// who is the step "say whose keys these are", of a person who has no old key.
func (w *walker) who(ctx context.Context) error {
	w.c.say("The name and the address are written into your keys. People see them.")
	answers := map[string]string{"do": "who"}
	for _, q := range []struct{ member, words string }{{"name", "your name"}, {"address", "your mail address"}} {
		w.c.say("Type %s and press Enter, or type stop.", q.words)
		line, err := w.c.line()
		if err != nil || line == "stop" {
			return w.stop(ctx)
		}
		answers[q.member] = line
	}
	text, err := json.Marshal(answers)
	if err != nil {
		return err
	}
	return w.act(ctx, string(text))
}

// stepCertificate is the kind of the step "take your root certificate".
const stepCertificate = "root-certificate"

// rootName is the step "name your root". It sends the name as it was typed.
func (w *walker) rootName(ctx context.Context, step *app.RootNameStep) error {
	w.c.say("The name of your root is written into its certificates. People see it.")
	w.c.say("Type a name and press Enter, or type stop.")
	line, err := w.c.line()
	if err != nil || line == "stop" {
		return w.stop(ctx)
	}
	for app.ValidRootName(line) {
		called, hint := rootNameSaid(line, step.Labels, step.Test)
		w.c.say("%s", called)
		if hint == "" {
			break
		}
		w.c.say("%s", hint)
		w.c.say("Press Enter to keep this name, or type another one, or type stop.")
		next, err := w.c.line()
		if err != nil || next == "stop" {
			return w.stop(ctx)
		}
		if next == "" {
			break
		}
		line = next
	}
	text, err := json.Marshal(map[string]string{"do": "root-name", "name": line})
	if err != nil {
		return err
	}
	return w.act(ctx, string(text))
}

// endsInRoot matches a name whose last word is "Root".
var endsInRoot = regexp.MustCompile(`(?i)(^|[ -])root *$`)

// rootNameSaid is what is said of a typed name: what the certificates will be called, and a hint when the name ends in
// the word that ritueel adds, else "".
func rootNameSaid(name string, labels []string, test bool) (called, hint string) {
	mark := ""
	if test {
		mark = " (TEST ONLY)"
	}
	names := make([]string, len(labels))
	for i, label := range labels {
		names[i] = strings.TrimRight(name, " ") + " Root " + label + mark
	}
	if len(names) == 1 {
		called = "Your certificate will be called: " + names[0]
	} else {
		called = "Your certificates will be called: " + strings.Join(names, " and ")
	}
	if endsInRoot.MatchString(name) {
		hint = "ritueel adds the word Root itself. Leave it out of the name."
	}
	return called, hint
}

// certificate is the step "take your root certificate", before the file is saved.
func (w *walker) certificate(ctx context.Context, now app.Now) error {
	if now.Root == nil || now.Root.Certificate == nil {
		return nil
	}
	c := now.Root.Certificate
	w.c.say("Your root certificate: %s, valid until %s.", c.Root, c.Until)
	line, err := w.enter(ctx, "Press Enter to save it in "+c.SavedIn+", or type other to choose a folder, or stop.", "other")
	if err != nil {
		return err
	}
	if line == "other" {
		return w.act(ctx, `{"do":"root-certificate-place"}`)
	}
	return w.act(ctx, `{"do":"root-certificate-save"}`)
}

// project is the step "name your project".
func (w *walker) project(ctx context.Context) error {
	w.c.say("The name of the project and the release address are written into the keys. Everybody who checks a release sees them.")
	answers := map[string]string{"do": "project"}
	for _, q := range []struct{ member, words string }{{"name", "the name of the project"}, {"address", "the release address, such as releases@example.org"}} {
		w.c.say("Type %s and press Enter, or type stop.", q.words)
		line, err := w.c.line()
		if err != nil || line == "stop" {
			return w.stop(ctx)
		}
		answers[q.member] = line
	}
	text, err := json.Marshal(answers)
	if err != nil {
		return err
	}
	return w.act(ctx, string(text))
}

// keyring is the step that saves the keyring file, before the file is saved.
func (w *walker) keyring(ctx context.Context, now app.Now) error {
	k := now.Keyring
	if k == nil {
		return nil
	}
	w.c.say("The keyring file holds the public keys of %s. Whoever checks your releases needs it.", k.Project)
	for _, p := range k.Prints {
		w.c.say("  %s: %s", p.Name, p.Text)
	}
	line, err := w.enter(ctx, "Press Enter to save "+k.File+" in "+k.SavedIn+", or type other to choose a folder, or stop.", "other")
	if err != nil {
		return err
	}
	if line == "other" {
		return w.act(ctx, `{"do":"keyring-place"}`)
	}
	return w.act(ctx, `{"do":"keyring-save"}`)
}

// openKey is the step "open your old key". The computer names the file that it found, and "other" opens the choice of
// another one. "none" goes on with a first key, without an old one.
func (w *walker) openKey(ctx context.Context, now app.Now) error {
	old := now.OldKey
	switch {
	case old == nil:
		return nil
	case old.Opened != nil:
		k := old.Opened
		w.c.say("This is the key:\n  %s <%s>\n  fingerprint %s\n  made %s", k.Name, k.Address, k.Fingerprint, k.Made)
		line, err := w.enter(ctx, "Press Enter when it is your key, or type other, or stop.", "other")
		if err != nil {
			return err
		}
		if line == "other" {
			return w.act(ctx, `{"do":"old-key-other"}`)
		}
		return w.act(ctx, `{"do":"next"}`)
	}
	// "back" from the choice of a file comes here again
	ask, words := "No file of an old key was found. Press Enter to choose its file", []string(nil)
	if !old.NoFile {
		ask, words = "Press Enter to open "+old.File+", or type other to choose another file", []string{"other"}
	}
	if old.None {
		ask, words = ask+", or type none if you have no GPG key yet", append(words, "none")
	}
	line, err := w.enter(ctx, ask+", or stop.", words...)
	switch {
	case err != nil:
		return err
	case line == "none":
		return w.act(ctx, `{"do":"old-key-none"}`)
	case line == "other" || old.NoFile:
		return w.act(ctx, `{"do":"old-key-file"}`)
	}
	return w.act(ctx, `{"do":"ask","kind":"`+app.AskOldKey+`"}`)
}

// twoPlaces shows the two places for files and presses the button. The person can change those after the first fixed
// ones.
func (w *walker) twoPlaces(ctx context.Context, now app.Now, press string, fixed int) error {
	if len(now.Places) < 2 {
		w.once("ritueel needs two places for files and finds fewer. Put in a USB stick.")
		return nil
	}
	words := []string{"1", "2"}[fixed:]
	w.c.say("The places for files:\n  1. %s\n  2. %s", now.Places[0], now.Places[1])
	line, err := w.enter(ctx, "Press Enter to use them, or type "+strings.Join(words, " or ")+" to change that one, or stop.", words...)
	if err != nil {
		return err
	}
	switch line {
	case "1":
		return w.act(ctx, `{"do":"change-place","at":0}`)
	case "2":
		return w.act(ctx, `{"do":"change-place","at":1}`)
	}
	return w.act(ctx, press)
}

// end is what is left and what does the same.
func (w *walker) end(v app.View) Done {
	done, never := "Your GPG key is made.", " and never publish them"
	switch {
	case w.way == waySign:
		done, never = "Your root signed the certificate of "+w.service+".", ""
	case v.Just.Made == wayRoot:
		done, never = "Your certificate root is made.", ""
	case v.Just.Made == waySoftware:
		done = "Your software key is made."
	case v.Just.Made != "":
	case w.software:
		done = "Done. With real keys you would now publish your new keyring file yourself."
	case w.root:
		done = "Done. With a real root you would now publish its new files yourself."
	default:
		done = "Done. With real keys you would now publish your public key again yourself."
	}
	w.c.say("\n%s These are TEST keys: never rely on them%s.", done, never)
	w.left(v.Left)
	return w.same(v.Just.Made == "")
}

// andStandby is the second command of the end of a replaced pair, "" without a standby.
func andStandby(label string) string {
	if label == "" {
		return ""
	}
	return ", and the same for " + label + " with its own file"
}

// left says what is left to do.
func (w *walker) left(all []app.Left) {
	for _, l := range all {
		if l.Kind == "publish-ended" {
			if l.Key == wayRoot {
				w.c.say("Left to do: give the new files of your root to every machine that trusts it.")
			} else {
				w.c.say("Left to do: publish your public key again, so that others see which key is ended: ritueel keys publish")
			}
			continue
		}
		if l.Kind == "no-day-card" {
			w.c.say("Left to do: you have no day-to-day card. ritueel keys add makes one.")
			continue
		}
		if l.Kind == "install-root" {
			which := "the root certificate"
			if l.Renewed {
				which = "the new root certificate"
			}
			w.c.say("Left to do: install %s on your machines: “%s”.", which, l.Root)
			continue
		}
		if l.Kind == "end-replaced" {
			w.c.say("Left to do: after %s, end your old main keys, which %s keeps until then: ritueel --dir DIR revoke %s --reason superseded --material FILE%s, then ritueel --dir DIR keys publish.",
				l.Day, l.Card, l.Key, andStandby(l.Name))
			continue
		}
		if l.Kind == "release-workflow" {
			w.c.say("Left to do: put these into your release workflow. Key: %s. Region: %s. Signing role: %s.", l.Key, l.Region, l.Role)
			continue
		}
		if l.Kind == "signing-key-left" {
			w.c.say("Left to do: %s", signingKeyLeft(l))
			continue
		}
		if l.Kind == "calendar" {
			w.c.say("Left to do: save your dates. ritueel files calendar writes them.")
			continue
		}
		if l.Kind == leftEndStopped {
			key, by := "your old GPG key", "ritueel keys end finishes it."
			if l.Card != "" {
				key = "the key on " + l.Card
			}
			if l.Key == "" {
				by = "ritueel cards lost " + l.Card + " finishes it."
			}
			if l.Why == "elsewhere" {
				by = "The command ritueel revoke finishes it."
			}
			w.c.say("Left to do: the end of %s stopped half way. Finish that end before any other work with these keys. %s", key, by)
			continue
		}
		if l.Card == "" {
			w.c.say("Left to do: put the root card back in its place.")
			continue
		}
		apart := ""
		if l.ApartFrom != "" {
			apart = ", apart from " + l.ApartFrom
		}
		w.c.say("Left to do: put %s in its place%s.", l.Card, apart)
	}
}
