package app

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/window"
)

// This file is the goal "a new pair of main keys" of a GPG key on cards (record 0035): a new published key and a new standby
// are born on two new root cards, the present published key signs once more on its own card and vouches for both, and a new
// day-to-day card gets its keys under the new published key. The present pair stays valid until a day that the person names,
// and is ended after that with the commands of the guide.
//
// In the names below old is the card of the present published key (B), and pub and standby are the new root cards (D and E).

type newPairGoal struct{}

const newPairID = "new-pair"

// ID implements [Goal].
func (newPairGoal) ID() string { return newPairID }

// Listed says which goal of the list this is.
func (newPairGoal) Listed() guide.GoalID { return guide.GoalReplace }

// Read implements [Goal].
func (newPairGoal) Read(wish window.Message) (Job, error) {
	w, ok := readChange(wish)
	if !ok || w.Goal != wantReplace || w.Place != placeCards {
		return nil, nil
	}
	owner, main := strings.CutSuffix(w.Key, "/main")
	if !main {
		owner, main = strings.CutSuffix(w.Key, "/"+waySoftware)
	}
	if !main || owner == "" {
		return nil, nil
	}
	return &newPairJob{owner: owner, software: strings.HasSuffix(w.Key, "/"+waySoftware)}, nil
}

// Resume implements [Goal]. Roots are the card of the present published key and the two new root cards, and the day is the new
// day-to-day card, with the last day of the overlap after it once the person gave it.
func (newPairGoal) Resume(p Plan) (Job, error) {
	if len(p.Roots) != 3 || len(p.Days) < 1 || len(p.Days) > 2 {
		return nil, fmt.Errorf("app: the plan file does not name the cards of its goal")
	}
	j := &newPairJob{old: p.Roots[0], pub: p.Roots[1], standby: p.Roots[2], day: p.Days[0]}
	if len(p.Days) == 2 {
		j.until = p.Days[1]
	}
	return j, nil
}

// newPairJob is the goal with the answers of the person.
type newPairJob struct {
	owner                  string
	software               bool // the wish named the key for software of the owner
	old, pub, standby, day string
	// until is the last day of the overlap as the person gave it. Once the wanted file has it, that counts.
	until string
	// use is the answer of the step "Use it on this computer", "" while there is none.
	use string
}

func (j *newPairJob) find(s sight) (*Facts, error) {
	// an owner can have a folder of a key for software too: the folder that fits the wish comes first
	for _, fits := range []bool{true, false} {
		for _, f := range s.bundles {
			if s.owner(f.Dir) == j.owner && (f.Published != "" || f.Adopted || f.Software != nil) && (!fits || (f.Software != nil) == j.software) {
				return f, nil
			}
		}
	}
	return nil, window.ErrNotNow
}

// settle takes from the facts the cards that the job does not know yet.
func (j *newPairJob) settle(f *Facts) {
	if j.old == "" {
		j.old = f.Published
	}
	if pub, standby, _, ok := askedPair(f, j.old); ok {
		if j.pub == "" {
			j.pub, j.standby = pub, standby
		}
	}
	if j.pub == "" {
		j.pub = freeRootName(f)
		j.standby = freeRootName(f, j.pub)
	}
	if j.day == "" {
		for _, name := range f.Book.free("day", 26) {
			if _, here := f.Cards[name]; !here {
				j.day = name
				break
			}
		}
	}
}

// born reports whether the new published key is made: the history holds a main key on its card. It can be ended since, and
// it was made all the same.
func (j *newPairJob) born(f *Facts) bool { return j.pub != "" && f.labelOf(j.pub) != "" }

// expired reports whether the wanted file asks for the new pair with a last day of the overlap that is not after today.
func (j *newPairJob) expired(f *Facts) bool {
	_, _, day, ok := askedPair(f, j.old)
	if !ok || j.born(f) || f.now == nil {
		return false
	}
	_, good := readDay(day, f.now())
	return !good
}

// The refusals of the goal, each with its way out.
const (
	noCardKey      = "This goal needs your published main key on a root card. A main key in a file, in software or in a cloud key service is not replaced here."
	revokedKey     = "Your published main key is ended already, so it cannot vouch for a new one. Report its card as lost or stolen, or make new keys."
	oldKeyFirst    = "The GPG key that you brought along is not ended yet. One key is replaced at a time: end it first, from its page."
	pairFirst      = "A new pair took the place of your key already, and the old pair is not ended yet. One replacement goes on at a time: end it first, after its day."
	handEditedPair = "The file of your main keys was changed by hand, so ritueel does not change it. The guide says how to do this with the command."
	shortOverlap   = "Your key on %s, or a day-to-day key under it, ends on %s, before that day is over. Renew first, or choose an earlier day."
	longOverlap    = "A renewal reaches 13 months at most, and nothing under the old key is renewed after the new keys are made. Choose an earlier day."
	noFreeName     = "No name is free for a new card."
)

// refused is why the key cannot be replaced, "" when it can.
func (j *newPairJob) refused(f *Facts) string {
	switch {
	case f.Published == "" || f.Software != nil:
		return noCardKey
	case j.born(f):
		return ""
	case f.Ended[f.Published] != "":
		return revokedKey
	case f.HalfEnded != nil:
		return f.endFirst()
	case f.Open != "":
		return unfinished
	case f.Brought != nil && !f.Brought.Ended:
		return oldKeyFirst
	case f.Pair != nil:
		return pairFirst
	case !f.Test && !f.realRootCards:
		return realRefused
	case j.pub == "" || j.standby == "" || j.day == "":
		return noFreeName
	}
	if c, ok := f.Cards[j.old]; ok && c.Kind != testCard && !f.realRootCards {
		return realRefused
	}
	if why := j.tooShort(f, f.now().UTC().AddDate(0, 0, 1)); why != "" {
		return why
	}
	if _, _, _, asked := askedPair(f, j.old); asked {
		return "" // the wanted file of this goal stands, and the rest waits for it
	}
	if _, err := pairText(f, j.old, j.pub, j.standby, "2000-01-01"); err != nil {
		return handEditedPair
	}
	kind, err := dueNow(f)
	switch {
	case err != nil:
		return sentence(err)
	case kind == next.RootCardAdoption:
		for name, c := range f.Cards { // another card that waits for its set-up comes first
			if name != j.pub && name != j.standby && !c.Ready && f.Ended[name] == "" && !c.Day {
				return otherDue
			}
		}
	case kind != next.Nothing:
		return otherDue
	}
	return ""
}

// tooShort is why the overlap cannot last until the day, "" when it can: the present published key and the keys under it
// live until that day is over, and a renewal before the birth reaches no further than 13 months.
func (j *newPairJob) tooShort(f *Facts, day time.Time) string {
	now := f.now()
	over := day.UTC().Truncate(24 * time.Hour).Add(24 * time.Hour)
	var first time.Time
	for _, e := range f.underEnds {
		if e.After(now) && e.Before(over) && (first.IsZero() || e.Before(first)) {
			first = e
		}
	}
	if !first.IsZero() {
		return fmt.Sprintf(shortOverlap, j.old, dayText(first.UTC()))
	}
	if reach, err := pki.AddMonths(now, pki.IntermediateValidityMonths); err != nil || over.After(reach) {
		return longOverlap
	}
	return ""
}

// overlap is the last day of the overlap as the wanted file has it, or else as the person gave it.
func (j *newPairJob) overlap(f *Facts) string {
	if f.Pair != nil && j.born(f) {
		return f.Pair.Day.UTC().Format(time.DateOnly)
	}
	if _, _, day, ok := askedPair(f, j.old); ok {
		return day
	}
	return j.until
}

// Preview implements [Job].
func (j *newPairJob) Preview(f *Facts) (any, error) {
	j.settle(f)
	p := ChangesPreview{Guide: &Link{Page: "guide", Slug: gpgGuide, Place: placeCards},
		Lead: "New main keys on two new root cards take the place of the keys that you have.",
		Who:  List[Who]{{Text: "Others fetch your public key again. The new login key goes onto each server."}}}
	if why := j.refused(f); why != "" {
		return p.cannot(why), nil
	}
	p.Lead = fmt.Sprintf("Your new published key lives on %s and its standby on %s. Your key on %s signs for them once more.", j.pub, j.standby, j.old)
	p.Rows = List[ChangeRow]{
		{Title: "The last day", Does: "You choose the last day of the overlap. Until then your old and your new key are both valid."},
		{Title: "New root cards", Does: fmt.Sprintf("You need two new cards, %s and %s. Each gets its PIN and is set up.", j.pub, j.standby)},
		{Title: "New main keys", Does: fmt.Sprintf("You type your name and say yes. You need %s, %s and %s plugged in together, with their PINs.", j.old, j.pub, j.standby)},
		{Title: "New day-to-day card", Does: fmt.Sprintf("Make %s and its keys. You need a new card and %s.", j.day, j.pub)},
		{Title: "Publish", Does: "Your old and your new public key are sent together. This cannot be taken back."},
		{Title: "Afterwards", Does: fmt.Sprintf("Keep %s until the last day. Then you end the old keys with two commands.", j.old)},
	}
	if !f.Publishes {
		p.NotBuilt, p.Rows[4].Does = notPublished, "You publish your public key again yourself."
	}
	p.Warn = "A main key that signed cannot be taken back."
	p.Ready = fmt.Sprintf("%s and its PIN, three new cards, three free USB ports or a hub, your passphrase and two places for files.", j.old)
	p.CanStart = true
	return p, nil
}

// Outline implements [Job].
func (j *newPairJob) Outline(f *Facts) Outline {
	j.settle(f)
	out := Outline{Title: "Replace my main keys", Way: wayGPG, Place: placeCards, Later: true,
		Parts: []string{"Last day", "New root cards", "New main keys", "New day-to-day card", "Put away"}}
	add := func(w Work) { out.Steps = append(out.Steps, w) }
	asked := func(f *Facts) bool {
		_, _, _, ok := askedPair(f, j.old)
		return ok || j.born(f)
	}
	dayStep := &OverlapDayStep{Base: Base{Kind: StepOverlapDay, Part: 0, Title: "Choose the last day of the overlap", Needs: "a day"}, Card: j.old, Gpg: true}
	add(Work{View: dayStep, Done: asked, Do: j.askDay})
	for i, name := range []string{j.pub, j.standby} {
		add(j.newRoot(i, name))
	}
	for i, name := range []string{j.pub, j.standby} {
		add(j.setUp(i, name))
	}
	add(Work{View: plain(StepEndPlaces, 2, "Choose two places for files", "two places for files, for example two USB sticks"),
		Do: func(ctx context.Context, l *Leader) error { return l.ChoosePlaces(ctx) }})
	if j.expired(f) {
		// it has no Done: it is there only while the day is over, and stands before the birth alone
		again := &OverlapDayStep{Base: Base{Kind: StepOverlapDay, Part: 2, Title: "Choose a new last day of the overlap", Needs: "a day"}, Card: j.old, Gpg: true}
		add(Work{View: again, Do: j.askNewDay})
	}
	three := []string{j.old, j.pub, j.standby}
	birth := &TouchStep{Base: Base{Kind: "touch", Part: 2, Title: "Make the two new main keys", Needs: fmt.Sprintf("%s, %s and %s, 5 minutes", j.old, j.pub, j.standby)},
		Run: RunMainKeys, Cards: three, Only: true,
		Sure: []string{"Two new main keys are made, one on " + j.pub + " and one on " + j.standby + ".",
			"Your key on " + j.old + " signs for both, so that others can trust them. Nothing on " + j.old + " is changed."}}
	add(Work{View: birth, Done: j.born, Do: func(ctx context.Context, l *Leader) error { return j.birth(ctx, l, birth) }})
	add(Work{View: &FilesStep{Base: Base{Kind: "files", Part: 2, Title: "Save the files that can end a key", Needs: "the second of your two places"}, Second: true},
		// the bundle does not say that the files were copied, but the step after this one begins with a card file
		Done: func(f *Facts) bool { _, next := f.Cards[j.day]; return next },
		Do:   func(ctx context.Context, l *Leader) error { return l.SaveNotices(ctx) }})
	gpg := &gpgJob{roots: []string{j.pub, j.standby}}
	day := gpg.dayCard(0, j.day)
	card, make := day.View.(*NewCardStep), day.Do
	card.Part, card.Colour = 3, colourOf(RoleDay, f.Book.days())
	if k, known := f.Book.card(f.Cards[j.day].Serial); known && k.Name == j.day {
		card.Colour = k.Colour
	}
	day.Do = func(ctx context.Context, l *Leader) error {
		if err := l.open(ctx, l.Facts()); err != nil {
			return err
		}
		return make(ctx, l)
	}
	add(j.after(day))
	add(j.after(j.unlocked(dayKeysWork(3, j.day, j.pub))))
	if f.Encrypted || encrypts(f.Dir) {
		// before the birth the old key has its encryption key, which says nothing of the new one
		add(j.after(j.unlocked(mailKeyWork(3, j.pub, j.day))))
		add(j.after(j.unlocked(mailLoadWork(3, j.day))))
	}
	if f.Publishes {
		out.Parts = slices.Insert(out.Parts, 4, "Publish")
		add(publishWork(PublishStep{Base: publishBase(4, "Publish your new keys"), Which: "new-main", Main: j.pub, Names: []string{j.pub, j.day}}))
	}
	last := len(out.Parts) - 1
	if f.Window {
		add(useCard(j.day, last-1, &j.use))
	}
	away := rootsAway(last, three, func(l *Leader) {
		if j.use == actCardUseLater {
			l.left = append(l.left, Left{Kind: leftUseCard, Card: j.day})
		}
	})
	put := away.Do
	view := away.View.(*AwayStep)
	away.Do = func(ctx context.Context, l *Leader) error {
		if f.Window {
			l.noteUseNotSaved(&view.UseNotSaved, j.day, j.use)
		}
		if err := j.sayNext(ctx, l); err != nil {
			return err
		}
		return put(ctx, l)
	}
	add(away)
	return out
}

// after is a step of the new keys, which is not done while they do not exist.
func (j *newPairJob) after(w Work) Work {
	done := w.Done
	w.Done = func(f *Facts) bool { return j.born(f) && done(f) }
	return w
}

// unlocked asks for the passphrase before the step, which a goal that goes on after a restart does not have.
func (j *newPairJob) unlocked(w Work) Work {
	do := w.Do
	w.Do = func(ctx context.Context, l *Leader) error {
		if err := l.open(ctx, l.Facts()); err != nil {
			return err
		}
		return do(ctx, l)
	}
	return w
}

func (j *newPairJob) keep(l *Leader) error {
	days := []string{j.day}
	if j.until != "" {
		days = append(days, j.until)
	}
	return l.s.cfg.Keeper.KeepPlan(Plan{Goal: newPairID, Owner: l.owner().Name, Dir: l.s.dir, AgreedAt: l.s.cfg.Now(),
		Roots: []string{j.old, j.pub, j.standby}, Days: days})
}

// check holds the job to what the plan of the goal refused, also when it goes on from a saved plan.
func (j *newPairJob) check(ctx context.Context, l *Leader) error {
	return l.stopFor(ctx, j.refused(l.Facts()))
}

// askDay asks the last day of the overlap. There is no default: only the person knows who has to move.
func (j *newPairJob) askDay(ctx context.Context, l *Leader) error {
	if err := j.check(ctx, l); err != nil {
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
		title, why := "Choose a later day", "The last day of the overlap is a day after today."
		if day, ok := readDay(a.name, l.s.cfg.Now()); ok {
			if why = j.tooShort(l.Facts(), day); why == "" {
				j.until = a.name
				return j.keep(l)
			}
			title = "Choose another day"
		}
		if err := l.Say(ctx, title, why); err != nil {
			return err
		}
	}
}

// askNewDay asks the last day again, when the one that the wanted file has is over, and writes it there.
func (j *newPairJob) askNewDay(ctx context.Context, l *Leader) error {
	if !j.expired(l.Facts()) {
		return nil
	}
	if err := j.due(ctx, l, next.MainKeys, next.Nothing); err != nil {
		return err
	}
	// Where even the next day is too late, no day helps: it is said once, and the step stops.
	if why := j.tooShort(l.Facts(), l.s.cfg.Now().AddDate(0, 0, 1)); why != "" {
		return l.stopFor(ctx, why)
	}
	for {
		a, err := l.Form(ctx, Now{Phase: PhaseForm}, actOverlapDay)
		if err != nil {
			return err
		}
		title, why := "Choose a later day", "The last day of the overlap that you chose is over. The new one is a day after today."
		if day, ok := readDay(a.name, l.s.cfg.Now()); ok {
			if why = j.tooShort(l.Facts(), day); why == "" {
				if err := writeDay(l.Facts().Dir, j.pub, a.name); err != nil {
					return err
				}
				j.until = a.name
				if err := j.keep(l); err != nil {
					return err
				}
				return l.s.look(ctx)
			}
			title = "Choose another day"
		}
		if err := l.Say(ctx, title, why); err != nil {
			return err
		}
	}
}

// due stops the step while the files of the keys wait for something else than the step does, such as the yearly renewal.
// A stopped ceremony is judged by the run itself.
func (j *newPairJob) due(ctx context.Context, l *Leader, allowed ...next.Kind) error {
	f := l.Facts()
	if f.Open != "" {
		return nil
	}
	kind, err := dueNow(f)
	switch {
	case err != nil:
		return l.stopFor(ctx, sentence(err))
	case !slices.Contains(allowed, kind):
		return l.stopFor(ctx, otherDue)
	}
	return nil
}

// newRoot is the step that gives a new root card its name, its PIN and its card file. Its set-up is a step of its own.
func (j *newPairJob) newRoot(i int, name string) Work {
	colour := colourOf(RoleRoot, i)
	return Work{
		View: newCardStep(1, i+1, name, RoleRoot, colour, "a new card"),
		Done: func(f *Facts) bool {
			c, ok := f.Cards[name]
			if !ok {
				return false
			}
			k, known := f.Book.card(c.Serial)
			return known && k.Name == name
		},
		Do: func(ctx context.Context, l *Leader) error {
			if err := j.check(ctx, l); err != nil {
				return err
			}
			if err := j.keep(l); err != nil {
				return err
			}
			return l.NewCard(ctx, NewCard{Name: name, Role: RoleRoot, Colour: colour, Later: true, Want: func(serial openpgpapp.Serial) error {
				return wantOwnRootCard(l.s.dir, name, serial, l.Facts().Test)
			}})
		},
	}
}

// setUp is the step that sets a new root card up. The first one writes the wanted file of the main keys before.
func (j *newPairJob) setUp(i int, name string) Work {
	view := &NewCardStep{Base: Base{Kind: "new-card", Part: 1, Title: "Set up " + name, Needs: name + ", 1 touch"}, Card: name, Role: RoleRoot, Colour: colourOf(RoleRoot, i), Nth: i + 1}
	return Work{View: view, Done: func(f *Facts) bool { return f.Cards[name].Ready }, Do: func(ctx context.Context, l *Leader) error {
		if err := j.want(ctx, l); err != nil || l.Facts().Cards[name].Ready {
			return err
		}
		if err := l.open(ctx, l.Facts()); err != nil {
			return err
		}
		if err := l.back(ctx, name); err != nil {
			return err
		}
		// it can have been put to use since it got its PIN
		after := " Or end this plan, and start the goal again with another card."
		if err := l.keyless(ctx, l.Facts().Cards[name].Serial, after); err != nil {
			return err
		}
		if err := j.due(ctx, l, next.RootCardAdoption); err != nil {
			return err
		}
		return l.Ceremony(ctx, Ceremony{Kind: next.RootCardAdoption, Card: name, Phase: PhaseTouch, Now: true, After: after})
	}}
}

// want writes the wanted file of the main keys for the new pair, once.
func (j *newPairJob) want(ctx context.Context, l *Leader) error {
	f := l.Facts()
	if _, _, _, ok := askedPair(f, j.old); ok || j.born(f) {
		return nil
	}
	// A day that is over by now is written all the same: the cards are set up, and the day is asked again before the birth.
	if err := j.check(ctx, l); err != nil {
		return err
	}
	if err := writePair(l.Facts(), j.old, j.pub, j.standby, j.until); err != nil {
		return err
	}
	return l.s.look(ctx)
}

// birth makes the two new main keys. The typed name is the yes, and the card of the old key signs for both.
func (j *newPairJob) birth(ctx context.Context, l *Leader, step *TouchStep) error {
	if err := l.settle(ctx, ""); err != nil {
		return err
	}
	if err := j.want(ctx, l); err != nil {
		return err
	}
	// a ceremony that became due first is said as that; with a day that is over the engine has nothing to make
	if err := j.due(ctx, l, next.MainKeys, next.Nothing); err != nil {
		return err
	}
	f := l.Facts()
	if j.expired(f) {
		return errOtherSteps // the step that asks for a new day comes first
	}
	until, err := time.Parse(time.DateOnly, j.overlap(f))
	if err != nil {
		return err
	}
	if err := l.stopFor(ctx, j.tooShort(f, until)); err != nil {
		return err
	}
	if err := l.open(ctx, f); err != nil {
		return err
	}
	return l.Ceremony(ctx, Ceremony{Kind: next.MainKeys, Phase: PhaseRun, Name: f.Name, Only: true, Step: step, EndNotices: l.noticeFolder})
}

// replacedLeft is the line of "Left to do" for the end of the old pair, from what the bundle says now.
func (f *Facts) replacedLeft() (Left, bool) {
	if f.Pair == nil {
		return Left{}, false
	}
	return Left{Kind: leftEndReplaced, Card: f.Pair.Card, Key: f.Pair.Label, Name: f.Pair.Standby,
		Day: dayName(f.Pair.Day.UTC().Format(time.DateOnly))}, true
}

// sayNext says how the old pair ends. An old key that was ended meanwhile, outside the window, has no commands to show.
func (j *newPairJob) sayNext(ctx context.Context, l *Leader) error {
	f := l.Facts()
	left, ok := f.replacedLeft()
	if !ok {
		return nil
	}
	lines := []string{fmt.Sprintf("Your old and your new keys are both valid. Keep %s until you end the old ones: with it you end the keys of an old day-to-day card that is lost.", j.old),
		fmt.Sprintf("After %s you end the old keys. Until you do, they stay valid.", left.Day),
		"End your old published key with this command. FILE is " + f.supersededFile(j.old) + ", which you saved when it was made:",
		endCommand(left.Key)}
	if left.Name != "" {
		lines = append(lines, "End its standby the same way. FILE is "+f.supersededFile(f.Labels[left.Name])+":", endCommand(left.Name))
	}
	lines = append(lines, "Then send your public key again: ritueel --dir DIR keys publish", "DIR is the folder of your keys. This window does not end these keys.")
	return l.Say(ctx, "What comes after the overlap", lines...)
}

// supersededFile names the file that ends the key on the card in good order, by the start of the fingerprint of the key.
func (f *Facts) supersededFile(card string) string {
	if p := f.Prints[card]; len(p) >= 8 {
		return "the “superseded” file of the key whose fingerprint starts with " + strings.ToUpper(p[:8])
	}
	return "its “superseded” file"
}

func endCommand(label string) string {
	return "ritueel --dir DIR revoke " + label + " --reason superseded --material FILE"
}

func (j *newPairJob) ending(f *Facts) ending {
	e := ending{later: "To replace your main keys later, start this again from the page of your key."}
	if j.born(f) {
		e.later = noMore
		e.stays = []string{fmt.Sprintf("Your new main keys on %s and %s are made, and they stay. Look that the files that can end a key are in both of your places.", j.pub, j.standby)}
		if f.Pair != nil {
			e.stays = append(e.stays, fmt.Sprintf("Your old key on %s stays valid until you end it. You end it after %s.", j.old, dayName(j.overlap(f))))
		}
		e.stays = append(e.stays, newCardEnding(f, j.day)...)
		if f.waits() {
			e.stays = append(e.stays, filesWait)
		}
		e.left = []Left{{Kind: leftCardPlace, Card: j.pub, ApartFrom: j.standby}, {Kind: leftCardPlace, Card: j.standby, ApartFrom: j.pub},
			{Kind: leftCardPlace, Card: j.old, ApartFrom: j.pub}}
		if f.Window && f.Cards[j.day].Keys && j.use != actCardUsed {
			e.notUsedYet(j.day)
		}
		return e
	}
	e.stays = []string{"No new main key is made, and your keys are as they were."}
	for _, name := range []string{j.pub, j.standby} {
		c, there := f.Cards[name]
		if !there {
			continue // it got nothing, and its files are taken back
		}
		state := name + " is set up and holds no new main key. A new try takes two other cards."
		if !c.Ready {
			state = name + " is not set up to its end, and until then this window does not add a card or renew."
		}
		e.stays = append(e.stays, fmt.Sprintf("%s To use it again, take %s out of the folder of your keys, then empty it with ykman piv reset. "+
			"If the making of the keys was started, it can hold a key that was not finished. %s", state, cardPath(name), emptyCaution))
	}
	return e
}

// restore takes the new pair out of the wanted file again, when no new key exists. It runs after the files of the cards that
// got nothing are gone.
func (j *newPairJob) restore(f *Facts) error {
	if j.born(f) || f.Pair != nil {
		return nil
	}
	return dropPair(f.Dir, j.pub, j.standby)
}
