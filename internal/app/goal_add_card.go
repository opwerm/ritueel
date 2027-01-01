package app

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/window"
)

// This file is the goal "one more day-to-day card" of a GPG key whose main keys are on cards: a new card is made ready, makes its
// keys, and the published key signs for them on its root card. The other day-to-day cards stay as they are.

type addCardGoal struct{}

const addCardID = "add-card"

// ID implements [Goal].
func (addCardGoal) ID() string { return addCardID }

// Listed says which goal of the list this is.
func (addCardGoal) Listed() guide.GoalID { return guide.GoalAddCard }

// Read implements [Goal].
func (addCardGoal) Read(wish window.Message) (Job, error) {
	w, ok := readChange(wish)
	if !ok || w.Goal != wantAddCard {
		return nil, nil
	}
	owner, main := strings.CutSuffix(w.Key, "/main")
	if !main || owner == "" {
		return nil, fmt.Errorf("%w: the wish names no GPG key", window.ErrMessage)
	}
	return &addCardJob{key: w.Key}, nil
}

// Resume implements [Goal].
func (addCardGoal) Resume(p Plan) (Job, error) {
	if len(p.Roots) < 1 || len(p.Days) != 1 {
		return nil, fmt.Errorf("app: the plan file does not name the cards of its goal")
	}
	return &addCardJob{name: p.Days[0]}, nil
}

// addCardJob is the goal with its answers. name is the name of the new card, chosen when the goal starts.
type addCardJob struct {
	key, name string
	// use is the answer of the step "Use it on this computer", "" while there is none.
	use string
}

func (j *addCardJob) find(s sight) (*Facts, error) {
	i := slices.IndexFunc(s.bundles, func(f *Facts) bool { return f.Published != "" && gpgKeyID(s.owner(f.Dir)) == j.key })
	if i < 0 {
		return nil, window.ErrNotNow
	}
	return s.bundles[i], nil
}

// newName is the name of the new card.
func (j *addCardJob) newName(f *Facts) string {
	if j.name != "" {
		return j.name
	}
	if free := f.Book.free("day", 1); len(free) == 1 {
		return free[0]
	}
	return ""
}

// Preview implements [Job].
func (j *addCardJob) Preview(f *Facts) (any, error) {
	name, signer := j.newName(f), f.Published
	p := ChangesPreview{
		Lead: "After this you have one more day-to-day card. Your other cards stay as they are.",
		Rows: List[ChangeRow]{
			{Title: "New card", Does: fmt.Sprintf("Make %s ready and make its keys. You need a new card and %s. About %d touches.", name, signer, dayTouches)},
			{Title: "Publish", Does: publishRow},
			{Title: "Put " + signer + " back", Does: "In its place."},
		},
		Ready:    "a new card, " + signer + " and its PIN.",
		Who:      List[Who]{{Text: "Others fetch your public key again. The new login key goes onto each server."}},
		Guide:    &Link{Page: "guide", Slug: gpgGuide, Place: placeCards},
		CanStart: true,
	}
	if !f.Publishes {
		p.NotBuilt, p.Rows[1].Does = notPublished, "You publish your public key again yourself."
	}
	switch {
	case name == "" || len(f.dayCards()) >= guide.MaxDailyCards:
		return p.cannot("You have as many day-to-day cards as ritueel makes a list for."), nil
	case f.Open != "":
		return p.cannot(unfinished), nil
	}
	due, err := dueNow(f)
	if err != nil {
		return p.cannot(sentence(err)), nil
	}
	if due != next.Nothing {
		return p.cannot(otherDue), nil
	}
	return p, nil
}

const (
	unfinished = "A ceremony of these keys stopped and is not closed. Close it first."
	otherDue   = "The files of your keys wait for something else. Finish that first."
)

// Outline implements [Job].
func (j *addCardJob) Outline(f *Facts) Outline {
	j.name = j.newName(f)
	name, signer := j.name, f.Published
	out := Outline{Title: "Add a day-to-day card", Way: wayGPG, Place: placeCards, Parts: []string{"New card", "Put away"}}
	out.Steps = newDayCard(name, signer, f, 0, func(ctx context.Context, l *Leader) error {
		return l.s.cfg.Keeper.KeepPlan(Plan{Goal: addCardID, Owner: l.owner().Name, Dir: l.s.dir, AgreedAt: l.s.cfg.Now(),
			Roots: l.Facts().mainCards(), Days: []string{name}})
	})
	back := 1
	if f.Publishes {
		out.Parts, back = []string{"New card", "Publish", "Put away"}, 2
		out.Steps = append(out.Steps, publishWork(PublishStep{Base: publishBase(1, "Publish the keys of "+name), Which: "new-day", Main: signer, Names: []string{name}}))
	}
	last := cardBack(signer, f.Standby, back)
	if f.Window {
		out.Steps = append(out.Steps, useCard(name, back-1, &j.use))
		do := last.Do
		back, _ := last.View.(*CardBackStep)
		last.Do = func(ctx context.Context, l *Leader) error {
			l.noteUseNotSaved(&back.UseNotSaved, name, j.use)
			if err := do(ctx, l); err != nil {
				return err
			}
			if j.use == actCardUseLater {
				l.left = append(l.left, Left{Kind: leftUseCard, Card: name})
			}
			return nil
		}
	}
	out.Steps = append(out.Steps, last)
	return out
}

// newDayCard are the steps that make one new day-to-day card below the published key. keep keeps the plan before the card
// gets anything.
func newDayCard(name, signer string, f *Facts, part int, keep func(context.Context, *Leader) error) []Work {
	colour := colourOf(RoleDay, f.Book.days())
	if k, known := f.Book.card(f.Cards[name].Serial); known && k.Name == name {
		colour = k.Colour
	}
	ready := Work{
		View: newCardStep(part, 1, name, RoleDay, colour, "a new card"),
		Done: func(f *Facts) bool { return f.Cards[name].Ready },
		Do: func(ctx context.Context, l *Leader) error {
			if err := l.open(ctx, l.Facts()); err != nil {
				return err
			}
			if err := keep(ctx, l); err != nil {
				return err
			}
			return l.NewCard(ctx, NewCard{Name: name, Role: RoleDay, Colour: colour, Want: func(serial openpgpapp.Serial) error {
				return wantDayCard(l.s.dir, name, serial, l.person())
			}})
		},
	}
	keys := &TouchStep{Base: Base{Kind: "touch", Part: part, Title: "Make the keys of " + name, Needs: fmt.Sprintf("%s and %s, about %d touches, 3 minutes", name, signer, dayTouches)},
		Run: RunDayKeys, Card: name, Cards: []string{name, signer}, Touches: dayTouches,
		Sure: []string{name + " makes two keys, to sign and to log in.", "Your main key on " + signer + " signs for them."}}
	steps := []Work{ready, {View: keys, Done: func(f *Facts) bool { return f.Cards[name].Keys }, Do: func(ctx context.Context, l *Leader) error {
		if err := l.open(ctx, l.Facts()); err != nil {
			return err
		}
		return l.Ceremony(ctx, Ceremony{Kind: next.Subkeys, Card: name, Phase: PhaseRun, Name: l.Facts().Name, Step: keys})
	}}}
	if !f.Encrypted {
		return steps
	}
	load := &TouchStep{Base: Base{Kind: "touch", Part: part, Title: "Put the key for your mail on " + name, Needs: name + ", no touches"},
		Run: RunDayKeys, Card: name, Cards: []string{name}}
	return append(steps, Work{View: load, Done: func(f *Facts) bool { return f.Cards[name].Loaded }, Do: func(ctx context.Context, l *Leader) error {
		if err := l.open(ctx, l.Facts()); err != nil {
			return err
		}
		return l.Ceremony(ctx, Ceremony{Kind: next.EncryptionLoad, Card: name, Phase: PhaseWork, Step: load})
	}})
}

// owner is the owner of the bundle of the goal.
func (l *Leader) owner() BookOwner {
	for _, o := range l.Facts().Book.Owners {
		if slices.Contains(o.Bundles, l.s.dir) {
			return o
		}
	}
	return BookOwner{}
}

// cardBack is the last step of a change: the root card that signed goes back to its place. One that is not there yet is a line of
// "Left to do".
func cardBack(card, apart string, part int) Work {
	step := &CardBackStep{Base: Base{Kind: "card-back", Part: part, Title: "Put " + card + " back in its place", Needs: "its place"}, Card: card, ApartFrom: apart}
	return Work{View: step, Do: func(ctx context.Context, l *Leader) error {
		a, err := l.Form(ctx, Now{Phase: PhaseForm}, actCardBack)
		if err != nil {
			return err
		}
		if !a.yes {
			l.left = append(l.left, Left{Kind: leftCardPlace, Card: card, ApartFrom: apart})
		}
		return nil
	}}
}

// dueNow is the ceremony that the wanted files of the bundle wait for. It writes nothing.
func dueNow(f *Facts) (next.Kind, error) {
	b, err := next.Open(f.Dir)
	if err != nil {
		return 0, err
	}
	defer func() { _ = b.Close() }()
	c, err := b.Next(context.Background(), f.now, next.Options{})
	if err != nil {
		return 0, err
	}
	return c.Kind(), nil
}
