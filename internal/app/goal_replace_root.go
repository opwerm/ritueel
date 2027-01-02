package app

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/window"
)

// This file is the goal "replace a root key": a new root key on a new card beside the present ones, until a day that the
// person names (record 0007, rules 5 to 9). The old key signs until then, and is ended by another goal.

type replaceRootGoal struct{}

const (
	replaceRootID = "replace-root"
	wantReplace   = "replace"
	replaceGuide  = "rotate-a-key"
)

// ID implements [Goal].
func (replaceRootGoal) ID() string { return replaceRootID }

// Listed says which goal of the list this is.
func (replaceRootGoal) Listed() guide.GoalID { return guide.GoalReplace }

// Read implements [Goal].
func (replaceRootGoal) Read(wish window.Message) (Job, error) {
	w, ok := readChange(wish)
	if !ok || w.Goal != wantReplace {
		return nil, nil
	}
	owner, ok := strings.CutSuffix(w.Key, rootKeyEnd)
	if !ok || owner == "" {
		return nil, nil // another key is not replaced here
	}
	return &replaceRootJob{owner: owner, id: w.Card}, nil
}

// Resume implements [Goal]. Roots are the card of the old key and the new card.
func (replaceRootGoal) Resume(p Plan) (Job, error) {
	if len(p.Roots) != 2 {
		return nil, fmt.Errorf("app: the plan file does not name the cards of its goal")
	}
	return &replaceRootJob{old: p.Roots[0], name: p.Roots[1]}, nil
}

// replaceRootJob is the goal with the answers of the person.
type replaceRootJob struct {
	owner, id string
	// old is the card of the key that is replaced, name the new card, and day the last day of the overlap, as the person
	// gave it: once it is written in ritueel.yaml, that counts.
	old, name, day string
}

func (j *replaceRootJob) find(s sight) (*Facts, error) {
	for _, f := range s.bundles {
		if f.Company == nil || f.Root == nil || s.owner(f.Dir) != j.owner {
			continue
		}
		if j.old == "" && j.id != "" {
			for name, c := range f.Cards {
				if s.cardID(c) == j.id {
					j.old = name
				}
			}
			if j.old == "" {
				return nil, window.ErrNotNow
			}
		}
		return f, nil
	}
	return nil, window.ErrNotNow
}

// settle takes from the facts what the job does not know yet: a new key that is asked for already.
func (j *replaceRootJob) settle(f *Facts) {
	old := f.rootKey(j.old)
	k := pendingRootKey(f)
	if k != nil && (old == nil || k.Replaces == old.Label) {
		if j.name == "" {
			j.name = k.Card
		}
		if j.old == "" {
			for _, c := range f.Company.Keys {
				if c.Label == k.Replaces {
					j.old = c.Card
				}
			}
		}
	}
	if j.name == "" {
		j.name = begunRootCard(f)
	}
	if j.name == "" {
		j.name = freeRootName(f)
	}
}

// overlap is the last day of the overlap as ritueel.yaml has it, or else as the person gave it.
func (j *replaceRootJob) overlap(f *Facts) string {
	if k := pendingRootKey(f); k != nil && k.Card == j.name && !k.OverlapUntil.IsZero() {
		return k.OverlapUntil.String()
	}
	return j.day
}

// refused is why the key cannot be replaced, "" when it can.
func (j *replaceRootJob) refused(f *Facts) string {
	switch {
	case f.Company == nil || f.Root == nil || !f.Root.Made:
		return "Make your certificate root first."
	case f.Root.Cloud:
		return "A root in a cloud key service has one key. ritueel does not add another."
	case j.old == "":
		return "Choose the root key that the new one replaces, on the page of its card."
	case f.rootKey(j.old) == nil:
		return "The card " + j.old + " holds no root key that signs."
	case f.HalfEnded != nil:
		return f.endFirst()
	}
	if why := openReplacement(f, j.name); why != "" {
		return why
	}
	if k := pendingRootKey(f); k != nil {
		if old := f.rootKey(j.old); k.Card != j.name || k.Replaces != old.Label {
			return "ritueel.yaml asks for another new root key already, on " + k.Card + ". One new root key is made at a time."
		}
	} else if len(f.Company.Keys) > 2 {
		return "Three root keys sign already. End one of them first."
	}
	for _, name := range []string{j.old, j.name} {
		if c, ok := f.Cards[name]; ok && c.Kind != testCard && !f.realRootCards {
			return realRefused
		}
	}
	switch {
	case !f.Test && !f.realRootCards:
		return realRefused
	case f.Open != "":
		return unfinished
	case !canWriteRootKeys(f.Dir):
		return handEditedKeys
	case j.name == "":
		return "No name is free for a new root card."
	}
	return rootAdd{name: j.name}.otherWork(f)
}

// Preview implements [Job].
func (j *replaceRootJob) Preview(f *Facts) (any, error) {
	j.settle(f)
	p := ChangesPreview{Guide: &Link{Page: "guide", Slug: replaceGuide, Place: placeCards},
		Lead: "A new root key on a new card, beside the keys that you have.",
		Who:  List[Who]{{Text: "Your machines and services need the new files before the old key ends."}}}
	if why := j.refused(f); why != "" {
		return p.cannot(why), nil
	}
	cards, touches := addTouches(f, "", j.name)
	stay := cards[1:]
	p.Lead = fmt.Sprintf("A new root key on %s takes the place of the key on %s. Both sign until a day that you choose.", j.name, j.old)
	day := "You choose the last day of the overlap. There is no usual day: your slowest machine needs time."
	if d := j.overlap(f); d != "" {
		day = "The old key signs until " + d + ", as ritueel.yaml says."
	}
	need, card := fmt.Sprintf("You need one new card, %s. It gets its PIN and is set up. 1 touch.", j.name), "one new card"
	if f.begunRoot(j.name) {
		need, card = fmt.Sprintf("You need %s, %s.", j.name, begunWords), j.name
	}
	p.Rows = List[ChangeRow]{
		{Title: "The last day", Does: day},
		{Title: "The new card", Does: need},
		{Title: "The new root key", Does: fmt.Sprintf("You need %s and %s with their PINs. %s", j.name, strings.Join(stay, " and "), touchesOfEach(cards, touches))},
		{Title: "The new files", Does: "Every machine and person that trusts your root needs them, and each service a new certificate, before the old key ends."},
	}
	p.Warn = "A key that signs once cannot be taken back. Ending the old key comes later."
	p.Ready, p.CanStart = strings.Join(slices.Concat([]string{card}, stay), ", ")+", their PINs and two places for files.", true
	return p, nil
}

// Outline implements [Job].
func (j *replaceRootJob) Outline(f *Facts) Outline {
	j.settle(f)
	out := Outline{Title: "Replace the root key on " + j.old, Way: wayRoot, Place: placeCards, Parts: []string{"Last day", "New card", "New root key", "Put away"}, Later: true}
	var label string
	if old := f.rootKey(j.old); old != nil {
		label = old.Label
	}
	add := rootAdd{name: j.name, replaces: label, day: func() string { return j.day }, keep: j.keep}
	dayStep := &OverlapDayStep{Base: Base{Kind: StepOverlapDay, Part: 0, Title: "Choose the last day of the overlap", Needs: "a day"}, Card: j.old}
	out.Steps = append(out.Steps, Work{View: dayStep,
		Done: add.asked,
		Do:   func(ctx context.Context, l *Leader) error { return j.askDay(ctx, l, add) }})
	var signers []string
	for _, k := range f.Company.Keys {
		if k.Card != j.name {
			signers = append(signers, k.Card)
		}
	}
	add.steps(&out, 1, f, signers)
	// the parts of the steps: the card, the key and the files
	for _, w := range out.Steps[1:] {
		if b := w.View.base(); b.Kind == "touch" || b.Kind == "files" {
			b.Part = 2
		}
	}
	// the second copy is saved once, so the words of what comes next stand in the step before the cards go away
	files := &out.Steps[len(out.Steps)-1]
	save := files.Do
	files.Do = func(ctx context.Context, l *Leader) error {
		if err := save(ctx, l); err != nil {
			return err
		}
		return j.sayNext(ctx, l)
	}
	out.Steps = append(out.Steps, rootsAway(3, slices.Concat(signers, []string{j.name}), func(l *Leader) {
		l.left = append(l.left, installLeft(l.Facts().Company.Name))
	}))
	return out
}

func (j *replaceRootJob) keep(l *Leader) error {
	return l.s.cfg.Keeper.KeepPlan(Plan{Goal: replaceRootID, Owner: l.owner().Name, Dir: l.s.dir, AgreedAt: l.s.cfg.Now(), Roots: []string{j.old, j.name}, Root: true})
}

// askDay asks the last day of the overlap. There is no default (record 0007): only the person knows their slowest machine.
func (j *replaceRootJob) askDay(ctx context.Context, l *Leader, add rootAdd) error {
	if err := add.check(ctx, l); err != nil {
		return err
	}
	if err := j.keep(l); err != nil {
		return err
	}
	for {
		a, err := l.Form(ctx, Now{Phase: PhaseForm}, actOverlapDay)
		if err != nil {
			return err
		}
		if _, ok := readDay(a.name, l.s.cfg.Now()); ok {
			j.day = a.name
			return nil
		}
		if err := l.Say(ctx, "Choose a later day", "The last day of the overlap is a day after today."); err != nil {
			return err
		}
	}
}

// sayNext says what each machine and service has to do before the old key ends.
func (j *replaceRootJob) sayNext(ctx context.Context, l *Leader) error {
	f := l.Facts()
	until := j.day
	if s, err := rootSettings(f.Dir); err == nil {
		for _, k := range s.RootKeys() {
			if k.Card == j.name && !k.OverlapUntil.IsZero() {
				until = k.OverlapUntil.String()
			}
		}
	}
	lines := []string{l.copyRootFiles(), "Give them to every machine and person that trusts your root, before " + dayName(until) + ". They hold both root keys."}
	if names := serviceNames(f, false); len(names) > 0 {
		lines = append(lines, "Each of these services needs a new certificate from a key that stays, before the old key ends: "+strings.Join(names, ", ")+
			". Make a new request with the same key, and sign it.")
	}
	lines = append(lines, "After "+dayName(until)+" you end the key on "+j.old+", from the page of your root. Keep "+j.old+" until then.",
		"ritueel sends nothing by itself.")
	return l.Say(ctx, "What comes before the old key ends", lines...)
}

// dayName is a day of the bundle as the page writes one.
func dayName(day string) string {
	t, err := time.Parse(time.DateOnly, day)
	if err != nil {
		return "the last day of the overlap"
	}
	return dayText(t)
}

func (j *replaceRootJob) ending(f *Facts) ending {
	e := ending{later: "To replace the key later, start this again from the page of your root."}
	if f.rootKey(j.name) != nil {
		e.stays = []string{"The new root key on " + j.name + " signs beside the others. That cannot be taken back. " +
			"Give the new files of your root to every machine that trusts it."}
		e.left = []Left{installLeft(f.Company.Name)}
		return e
	}
	e.stays = []string{"No new root key is made, and your root keys are as they were."}
	e.stays = append(e.stays, newRootCardEnding(f, j.name)...)
	return e
}

// abandon takes the entry of a key that is not made out of ritueel.yaml, so that no later apply makes it.
func (j *replaceRootJob) abandon(f *Facts) error { return dropNewKey(f, j.name) }
