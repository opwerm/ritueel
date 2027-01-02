package app

import (
	"context"
	"fmt"
	"slices"
	"strconv"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/window"
)

// This file is the goal "a card is lost or stolen" for a day-to-day card: the published key ends the keys of that card on its root
// card, as compromised, and the person makes a new card at once or later. The loss of a root card is the goal “lost-root”.

type lostCardGoal struct{}

const lostCardID = "lost-card"

// newMailKey is where a person reads how a new key for mail is made: this window does not make one.
const newMailKey = "To make a new one, see the guide “Main keys on root cards”, under “A day card is lost”."

// ID implements [Goal].
func (lostCardGoal) ID() string { return lostCardID }

// Listed says which goal of the list this is.
func (lostCardGoal) Listed() guide.GoalID { return guide.GoalLostCard }

// Read implements [Goal].
func (lostCardGoal) Read(wish window.Message) (Job, error) {
	w, ok := readChange(wish)
	if !ok || w.Goal != wantLostCard {
		return nil, nil
	}
	if w.Card == "" {
		return nil, fmt.Errorf("%w: the wish names no card", window.ErrMessage)
	}
	return &lostCardJob{id: w.Card}, nil
}

// Resume implements [Goal].
func (lostCardGoal) Resume(p Plan) (Job, error) {
	if len(p.Roots) < 1 || len(p.Days) < 1 || len(p.Days) > 2 {
		return nil, fmt.Errorf("app: the plan file does not name the cards of its goal")
	}
	j := &lostCardJob{card: p.Days[0]}
	if len(p.Days) == 2 {
		j.name = p.Days[1]
	}
	return j, nil
}

// lostCardJob is the goal with its answers: the lost card, and the name of the new one once the person wants it now.
type lostCardJob struct {
	id, card, name string
}

func (j *lostCardJob) find(s sight) (*Facts, error) {
	for _, f := range s.bundles {
		for name, c := range f.Cards {
			if s.cardID(c) == j.id {
				j.card = name
				return f, nil
			}
		}
	}
	return nil, window.ErrNotNow
}

// revocation is the plan of the end of the keys of the lost card, judged now. It writes nothing.
func (j *lostCardJob) revocation(f *Facts) (*ceremony.PlanOut, error) {
	b, err := next.Open(f.Dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = b.Close() }()
	c, err := b.Revocation(context.Background(), j.what())
	if err != nil {
		return nil, err
	}
	if err := c.MakePlan(context.Background(), next.PlanInputs{Env: f.env}); err != nil {
		return nil, err
	}
	return c.Plan(), nil
}

// what is the revocation: a card that is lost or stolen is always compromised.
func (j *lostCardJob) what() ceremony.RevokeCardIn {
	return ceremony.RevokeCardIn{Card: j.card, Reason: openpgp.Compromised}
}

// Preview implements [Job].
func (j *lostCardJob) Preview(f *Facts) (any, error) {
	p := ChangesPreview{
		Lead: fmt.Sprintf("After this everybody can see that the keys of %s are ended. Your main keys and your other cards stay as they are.", j.card),
		Warn: "This cannot be taken back. The key that opens your mail is not ended: whoever has " + j.card +
			" and its PIN can still read the mail sent to you so far. " + newMailKey,
		Who:   List[Who]{{Text: "Others fetch your public key again. Take the old login key off each server."}},
		Guide: &Link{Page: "guide", Slug: gpgGuide, Place: placeCards},
	}
	if !f.Publishes {
		p.NotBuilt = notPublished
	}
	if j.card == f.Published || j.card == f.Standby {
		p.Lead = j.card + " holds a main key."
		why := "The loss of " + j.card + " is reported on the page of that card."
		p.NotBuilt, p.Warn = why, ""
		return p.cannot(why), nil
	}
	switch c := f.Cards[j.card]; {
	case c.Lost:
		return p.cannot("The keys of " + j.card + " are ended already."), nil
	case c.Old && !c.Keys && f.Pair != nil:
		why := fmt.Sprintf("The keys of %[1]s are valid, under your old main key. Type: ritueel --dir DIR revoke --card %[1]s --reason compromised. "+
			"DIR is the folder of your keys. You need %[2]s, the card of your old main key.", j.card, f.Pair.Card)
		p.Lead, p.NotBuilt, p.Warn = j.card+" holds keys under your old main key.", why, ""
		return p.cannot(why), nil
	case f.Pair != nil && (j.card == f.Pair.Card || j.card == f.oldStandby()):
		label := f.Pair.Label
		if j.card != f.Pair.Card {
			label = f.Pair.Standby
		}
		why := fmt.Sprintf("%s holds a main key of your old pair, which is valid. Type: ritueel --dir DIR revoke %s --reason compromised --material FILE. "+
			"DIR is the folder of your keys, and FILE the “compromised” file of that key. No card is needed.", j.card, label)
		p.Lead, p.NotBuilt, p.Warn = j.card+" holds a main key of your old pair.", why, ""
		return p.cannot(why), nil
	case !c.Keys:
		return p.cannot(j.card + " holds no key of yours that can be ended."), nil
	case f.Open != "":
		return p.cannot(unfinished), nil
	case f.HalfEnded != nil:
		return p.cannot(f.endFirst()), nil
	}
	plan, err := j.revocation(f)
	if err != nil {
		return p.cannot(sentence(err)), nil
	}
	root := plan.CardRevocation.RootCard
	if root == nil {
		return p.cannot("The keys of " + j.card + " are below your old key. Ending them is not built in this window yet."), nil
	}
	if f.Cards[root.Card].Kind != testCard && !f.realRootCards {
		return p.cannot(realRefused), nil
	}
	signer := root.Card
	p.Rows = List[ChangeRow]{
		{Title: "End the keys of " + j.card, Does: fmt.Sprintf("You need %s and its PIN. %s. This cannot be taken back.", signer, touchesText(len(plan.CardRevocation.Subkeys)))},
		{Title: "New card", Does: "Make a new day-to-day card, now or later."},
		{Title: "Put " + signer + " back", Does: "In its place."},
	}
	if f.Publishes {
		p.Rows = slices.Insert(p.Rows, len(p.Rows)-1, ChangeRow{Title: "Publish", Does: publishRow})
	}
	p.Ready, p.CanStart = signer+" and its PIN.", true
	return p, nil
}

func touchesText(n int) string {
	if n == 1 {
		return "1 touch"
	}
	return strconv.Itoa(n) + " touches"
}

// Outline implements [Job].
func (j *lostCardJob) Outline(f *Facts) Outline {
	signer := f.Published
	// the passphrase opens nothing here unless a new card is made, so it is asked then
	out := Outline{Title: "A card is lost: " + j.card, Way: wayGPG, Place: placeCards, Parts: []string{"End", "New card", "Put away"}, Later: true}

	// the number of touches is that of the plan, and it is set at the step
	end := &TouchStep{Base: Base{Kind: "touch", Part: 0, Title: "End the keys of " + j.card, Needs: signer + " and its PIN"},
		Run: RunEndDayKeys, Card: j.card, Cards: []string{signer}, Touches: len(capabilities), Local: !f.Publishes, PublishNext: f.Publishes,
		Sure: []string{
			"The keys of " + j.card + " are ended, with the date of today. This cannot be taken back.",
			"ritueel does not publish this. Publish your public key again yourself.",
			"Your main keys and your other cards stay as they are.",
			"The key that opens your mail is not ended.",
			newMailKey,
		}}
	if f.Publishes {
		end.Sure[1] = "Others see it when you publish your public key, later in this plan."
	}
	out.Steps = append(out.Steps, Work{View: end, Done: func(f *Facts) bool { return f.Cards[j.card].Lost }, Do: func(ctx context.Context, l *Leader) error {
		if err := j.keep(l); err != nil {
			return err
		}
		what := j.what()
		return l.Ceremony(ctx, Ceremony{Kind: next.CardRevocation, Card: j.card, Phase: PhaseRun, Name: l.Facts().Name, Step: end, Revoke: &what})
	}})

	choice := &NewCardNowStep{Base: Base{Kind: "new-card-now", Part: 1, Title: "A new card", Needs: "a new card, now or later"}, Card: j.card, Here: signer}
	out.Steps = append(out.Steps, Work{View: choice, Done: func(*Facts) bool { return j.name != "" }, Do: j.ask})
	if j.name != "" {
		out.Steps = append(out.Steps, newDayCard(j.name, signer, f, 1, func(_ context.Context, l *Leader) error { return j.keep(l) })...)
	}
	back := 2
	if f.Publishes {
		out.Parts, back = []string{"End", "New card", "Publish", "Put away"}, 3
		var names []string
		if j.name != "" {
			names = []string{j.name}
		}
		out.Steps = append(out.Steps, publishWork(PublishStep{Base: publishBase(2, "Publish what changed"), Which: "changed", Main: signer, Names: names, Gone: j.card}))
	}
	out.Steps = append(out.Steps, cardBack(signer, f.Standby, back))
	return out
}

// keep writes the plan of the goal.
func (j *lostCardJob) keep(l *Leader) error {
	days := []string{j.card}
	if j.name != "" {
		days = append(days, j.name)
	}
	return l.s.cfg.Keeper.KeepPlan(Plan{Goal: lostCardID, Owner: l.owner().Name, Dir: l.s.dir, AgreedAt: l.s.cfg.Now(),
		Roots: l.Facts().mainCards(), Days: days})
}

// ask asks whether the new card is made now.
func (j *lostCardJob) ask(ctx context.Context, l *Leader) error {
	a, err := l.Form(ctx, Now{Phase: PhaseForm}, actCardNow)
	if err != nil {
		return err
	}
	if !a.yes {
		if len(l.Facts().dayCards()) == 0 {
			l.left = append(l.left, Left{Kind: leftNoDayCard, Key: gpgKeyID(l.owner().ID)})
		}
		return nil
	}
	free := l.Facts().Book.free("day", 1)
	if len(free) != 1 || slices.Contains(l.Facts().mainCards(), free[0]) {
		return l.Say(ctx, haltTitle, "No name is free for a new card.")
	}
	j.name = free[0]
	if err := j.keep(l); err != nil {
		return err
	}
	return errOtherSteps
}
