package goalterm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"ritueel.id/ritueel/internal/app"
)

// This file is the goal "sign an intermediate" at a terminal: the plan, and the pages of its own steps. What the other goals
// share with it (the cards, the touches, the plan of the ceremony) is in walk.go.

// ErrNotSigned is a goal that ended without a signature: the person said no, or ritueel refused the request.
var ErrNotSigned = errors.New("the goal ended, and nothing was signed")

const testOnlySign = "This version signs with test keys on test cards only."

// SignIntermediate leads a person to a certificate that their root signs for one of their services.
func SignIntermediate(ctx context.Context, s Setup) (Done, error) {
	return lead(ctx, s, waySign, func(ctx context.Context, w *walker, v app.View) error { return w.startSign(ctx, v.Owners) })
}

// wayOf is the way of an unfinished goal. The signature has the way of the root, so its first step tells it apart, and a
// change of keys that are there has the way of its keys, so its ID tells it apart.
func wayOf(g *app.GoalView) string {
	switch g.ID {
	case goalAddCard, goalLostCard, goalRenew, goalLostRoot, goalNewPair:
		return wayChange
	}
	if len(g.Steps) > 0 && base(g.Steps[0]).Kind == app.StepSignProgram {
		return waySign
	}
	return g.Way
}

// command is the command of a way, which goes on with its goal. A change has its own command, which the caller says.
func command(way string) string {
	switch way {
	case waySign:
		return "ritueel keys sign intermediate"
	case wayChange:
		return "the same command"
	case wayPractise:
		return "ritueel practise"
	}
	return "ritueel keys make " + way
}

// rootOwner asks whose root signs, when more than one owner has one.
func (w *walker) rootOwner(owners []app.Owner) (app.Owner, error) {
	var with []app.Owner
	for _, o := range owners {
		for _, g := range o.Groups {
			if g.Way == wayRoot && !g.NoSign {
				with = append(with, o)
				break
			}
		}
	}
	switch len(with) {
	case 0:
		return app.Owner{}, fmt.Errorf("%w: you have no certificate root yet; make one with ritueel keys make root", ErrNoStart)
	case 1:
		return with[0], nil
	}
	w.c.say("\nWhose root signs?")
	for i, o := range with {
		w.c.say("  %d. %s", i+1, o.Name)
	}
	i, err := w.number(len(with))
	if err != nil {
		return app.Owner{}, err
	}
	return with[i-1], nil
}

// startSign shows the plan of the signature and starts the goal on the word of the person.
func (w *walker) startSign(ctx context.Context, owners []app.Owner) error {
	o, err := w.rootOwner(owners)
	if err != nil {
		return err
	}
	want, err := json.Marshal(map[string]string{"goal": "sign", "key": o.ID + "/root-main"})
	if err != nil {
		return err
	}
	out, err := w.previewOf(ctx, string(want))
	if err != nil {
		return err
	}
	p, ok := out.(app.SignPlan)
	switch {
	case !ok:
		return ErrNoStart
	case !p.CanStart && p.Why != "":
		return &NotBuilt{Msg: p.Why}
	case !p.CanStart:
		return ErrNoStart
	}
	w.c.say("\n%s", p.Lead)
	w.c.say("\nThe plan:")
	for i, r := range p.Rows {
		w.c.say("  %d. %s. %s", i+1, r.Title, r.Does)
	}
	w.c.say("\nHave ready: %s", p.Ready)
	for _, who := range p.Who {
		w.c.say("%s", who.Text)
	}
	w.c.say("The plan that signs is shown before it runs, and you type the first eight characters of its digest.")
	w.c.say("\nPress Enter to start, or type stop.")
	if line, err := w.c.line(); err != nil || line != "" {
		return ErrNoStart
	}
	return w.act(ctx, `{"do":"change","want":`+string(want)+`}`)
}

// send is one act of a page, with its values.
func (w *walker) send(ctx context.Context, act map[string]any) error {
	text, err := json.Marshal(act)
	if err != nil {
		return err
	}
	return w.act(ctx, string(text))
}

// do is one act of a page without values.
func (w *walker) do(ctx context.Context, word string) error {
	return w.send(ctx, map[string]any{"do": word})
}

// signForm is a step of the signature that no card changes.
func (w *walker) signForm(ctx context.Context, kind string, now app.Now) error {
	if now.Root == nil || now.Root.Sign == nil {
		return nil
	}
	s := now.Root.Sign
	if s.Service != "" {
		w.service = s.Service
	}
	switch kind {
	case app.StepSignProgram:
		return w.signProgram(ctx, s.Programs)
	case app.StepSignGet:
		return w.signGet(ctx, s)
	case app.StepSignOpen:
		return w.signOpen(ctx, s)
	case app.StepSignLimits:
		return w.signLimits(ctx)
	case app.StepSignCompare:
		return w.signCompare(ctx, s)
	case app.StepSignAnswer:
		return w.signAnswer(ctx, s)
	case app.StepSignInstall:
		return w.signInstall(ctx, s)
	}
	return nil
}

func (w *walker) signProgram(ctx context.Context, programs []app.SignProgram) error {
	w.c.say("Which program holds the key of the intermediate?")
	for i, p := range programs {
		w.c.say("  %d. %s. %s", i+1, p.Title, p.Summary)
		if p.Note != "" {
			w.c.say("     %s", p.Note)
		}
		switch {
		case p.NotTried:
			w.c.say("     Not tried with the real program yet.")
		case p.Tried != "":
			w.c.say("     Tried with %s.", p.Tried)
		}
	}
	for {
		w.c.say("Type a number from 1 to %d and press Enter, or type stop.", len(programs))
		line, err := w.c.line()
		if err != nil || line == "stop" {
			return w.stop(ctx)
		}
		for i, p := range programs {
			if line == fmt.Sprint(i+1) {
				return w.send(ctx, map[string]any{"do": "sign-program", "id": p.ID})
			}
		}
	}
}

// steps shows what to do in the other program.
func (w *walker) steps(s *app.SignSteps) {
	if s == nil {
		return
	}
	for i, h := range s.List {
		w.c.say("  %d. %s", i+1, h.Text)
		if h.Command != "" {
			w.c.say("       %s", h.Command)
		}
	}
	if s.Saved != "" {
		w.c.say("The steps are saved in the file %s.", s.Saved)
	}
}

func (w *walker) signGet(ctx context.Context, s *app.SignNow) error {
	if s.Program != nil {
		w.c.say("You need %s.", s.Program.Have)
	}
	w.steps(s.Steps)
	line, err := w.enter(ctx, "Press Enter when you have the request, or type save to write these steps into a file, other for another program, or stop.", "save", "other")
	switch {
	case err != nil:
		return err
	case line == "save":
		return w.do(ctx, "sign-save-steps")
	case line == "other":
		return w.do(ctx, "sign-other-program")
	}
	return w.do(ctx, "sign-have-files")
}

// refusedWords say why a file is not taken as a request.
func refusedWords(why, program string) string {
	switch why {
	case "key-type":
		return "ritueel cannot sign this request. It signs an intermediate only over a key of the type P-384. Make a new key and a new request in " + program + "."
	case "no-proof":
		return "The proof is missing. " + program + " writes two files: the request, and a proof of where the key lives. Put both files in one folder and choose the request."
	case "other-program":
		return "This is from another program. You said that " + program + " holds the intermediate, and this request is not from it."
	}
	return "ritueel cannot read this file. It is not a request, or it is damaged."
}

// request shows the request that was chosen.
func (w *walker) request(r *app.SignRequest) {
	if r == nil {
		return
	}
	w.c.say("The request of the service %s: %s", r.Service, strings.Join(r.Files, " and "))
	if r.Subject != "" {
		w.c.say("  Name in the request: %s", r.Subject)
	}
	if r.KeyType != "" {
		w.c.say("  Type of the key: %s", r.KeyType)
	}
	if r.Names != "" {
		w.c.say("  It may sign for names that end in: %s", r.Names)
	}
	if r.Lives != nil {
		w.c.say("  The proof says where the key lives: %s", r.Lives.Place)
	}
}

func (w *walker) signOpen(ctx context.Context, s *app.SignNow) error {
	title := ""
	if s.Program != nil {
		title = s.Program.Title
	}
	switch {
	case s.Refused != nil:
		w.c.say("%s", refusedWords(s.Refused.Why, title))
		line, err := w.enter(ctx, "Press Enter to choose another file, or type other for another program, end to end this plan, or stop.", "other", "end")
		switch {
		case err != nil:
			return err
		case line == "other":
			return w.do(ctx, "sign-other-program")
		case line == "end":
			return w.do(ctx, "sign-end")
		}
	case s.Request != nil:
		w.request(s.Request)
		line, err := w.enter(ctx, "Press Enter when this is the request, or type file to choose another one, other for another program, or stop.", "file", "other")
		switch {
		case err != nil:
			return err
		case line == "other":
			return w.do(ctx, "sign-other-program")
		case line == "":
			return w.do(ctx, "sign-request-yes")
		}
	default:
		line, err := w.enter(ctx, "Press Enter to choose the request file, or type other for another program, or stop.", "other")
		switch {
		case err != nil:
			return err
		case line == "other":
			return w.do(ctx, "sign-other-program")
		}
	}
	return w.do(ctx, "sign-choose")
}

func (w *walker) signLimits(ctx context.Context) error {
	w.c.say("A plain request says nothing about what the service may sign for. You say it.")
	w.c.say("Type the names, such as mesh.example.org, and ranges of addresses, with a space between them, and press Enter, or type stop.")
	line, err := w.c.line()
	if err != nil || line == "stop" {
		return w.stop(ctx)
	}
	names := append([]string{}, strings.Fields(line)...)
	for {
		w.c.say("Is it for servers, clients or both? Type servers, clients or both, or stop.")
		use, err := w.c.line()
		switch {
		case err != nil || use == "stop":
			return w.stop(ctx)
		case use == "servers" || use == "clients" || use == "both":
			return w.send(ctx, map[string]any{"do": "sign-limits", "names": names, "use": use})
		}
	}
}

func (w *walker) signCompare(ctx context.Context, s *app.SignNow) error {
	if s.Differs {
		w.c.say("The service shows another key. Nothing was signed, and the request can be tried again.")
		if _, err := w.enter(ctx, "Press Enter to end, or type stop."); err != nil {
			return err
		}
		return w.do(ctx, "sign-end")
	}
	w.request(s.Request)
	w.c.say("Fingerprint of the key in the request:\n  %s", s.Fingerprint)
	if s.KeyID != "" {
		w.c.say("Some programs show the key identifier instead, as subject_key_id:\n  %s", s.KeyID)
	}
	w.c.say("Ask the service itself for this value, not the file that you brought here.")
	for {
		w.c.say("Does the service show the same? Type yes or no, or stop.")
		line, err := w.c.line()
		switch {
		case err != nil || line == "stop":
			return w.stop(ctx)
		case line == "yes" || line == "no":
			return w.send(ctx, map[string]any{"do": "sign-compared", "same": line == "yes"})
		}
	}
}

func (w *walker) signAnswer(ctx context.Context, s *app.SignNow) error {
	if s.Answer == nil {
		return nil
	}
	w.c.say("The answer for the service: %s", strings.Join(s.Answer.Files, " and "))
	line, err := w.enter(ctx, "Press Enter to save it in "+s.Answer.SavedIn+", or type other to choose a folder, or stop.", "other")
	switch {
	case err != nil:
		return err
	case line == "other":
		return w.do(ctx, "sign-answer-place")
	}
	return w.do(ctx, "sign-answer-save")
}

func (w *walker) signInstall(ctx context.Context, s *app.SignNow) error {
	w.steps(s.Steps)
	line, err := w.enter(ctx, "Press Enter when the answer is installed, or type save to write these steps into a file, or stop.", "save")
	switch {
	case err != nil:
		return err
	case line == "save":
		return w.do(ctx, "sign-save-steps")
	}
	return w.do(ctx, "sign-installed")
}
