package app

import (
	"context"
	"slices"
)

// This file is the part of "end a root key" that finishes an end that stopped half way. The new files of that end stand in the
// folder of the keys, signed by the keys that stay, so no card is asked for. Nothing else ends here: a GPG main key on the same card
// still signs afterwards. The reason is the one that the person chose, and the record keeps it for ever.

// oneRootKey is said when one root key is left.
const oneRootKey = "Your root has one key now. Keep its card safe. The command ritueel apply makes a second one, when root_keys of ritueel.yaml names it."

// finishes reports whether the end of the key of the job stopped half way. A wish that names no card is about that key: its end comes
// before every other one.
func (j *endRootJob) finishes(f *Facts) bool {
	if f.halfEndedRoot() == nil {
		return false
	}
	if j.card == "" {
		j.card = f.halfEndedCard()
	}
	return j.card == f.halfEndedCard()
}

// means is what the reason of the job says for ever.
func (j *endRootJob) means() string {
	if j.stolen {
		return whatStolenMeans
	}
	return whatReplacedMeans
}

func (j *endRootJob) finishPreview(f *Facts, p ChangesPreview) ChangesPreview {
	key := f.halfEndedRoot()
	title := "Finish the end of the root key on " + j.card
	p.Lead = "The end of the root key on " + j.card + " stopped half way. You finish it here, and no other key ends."
	p.Warn = "This cannot be taken back. " + j.means()
	if f.eitherReason() {
		p.Warn += " If that is not true of this key, go back and choose the other way under “Left to do”."
	}
	p.Warn += " " + newerCopy
	switch why := f.otherEndFirst(key.Label, j.reason()); {
	case f.Open != "":
		return p.cannot(unfinished)
	case why != "":
		return p.cannot(why)
	case f.Cards[j.card].Kind != testCard && !f.realRootCards:
		return p.cannot(realRefused)
	}
	p.Rows = List[ChangeRow]{{Title: title, Does: finishNeeds}}
	if j.mainKey {
		does := "It is not ended, and it still signs."
		if j.stolen {
			does += " If the card is lost, end that key afterwards, from the page of " + j.card + ": “It is lost or stolen”."
		}
		p.Rows = append(p.Rows, ChangeRow{Title: "Your GPG main key on " + j.card, Does: does})
	}
	p.Rows = append(p.Rows, ChangeRow{Title: "The new files", Does: "Every machine and person that trusts your root gets them."})
	p.Ready, p.CanStart = "the files that can end a key.", true
	return p
}

func (j *endRootJob) finishOutline() Outline {
	title := "Finish the end of the root key on " + j.card
	out := Outline{Title: title, Way: wayRoot, Place: placeCards, Parts: []string{"End"}, Later: true}
	as := "as replaced"
	if j.stolen {
		as = "as lost or stolen"
	}
	end := &EndKeyStep{Base: Base{Kind: "end-key", Part: 0, Title: title, Needs: "the files that can end a key"}, Card: j.card, Sure: List[string]{
		"The root key on " + j.card + " goes off the list of your root, " + as + ". This cannot be taken back.",
		"You type the name of your root to say yes. " + signedAlready,
	}}
	// the step has no proof in the bundle on purpose: after a stop it runs again, and says what is left to publish
	out.Steps = []Work{{View: end, Do: j.finishEnd}}
	return out
}

// keepFinish writes the plan of the goal, with the reason that the person chose.
func (j *endRootJob) keepFinish(l *Leader) error {
	how := wantReplaced
	if j.stolen {
		how = wantStolen
	}
	return l.s.cfg.Keeper.KeepPlan(Plan{Goal: endRootID, Owner: l.owner().Name, Dir: l.s.dir, AgreedAt: l.s.cfg.Now(),
		Roots: []string{j.card, l.Facts().otherRootCard(j.card)}, Days: []string{how}, Root: true})
}

// finishEnd puts the end on record. What the plan refused is refused here too.
func (j *endRootJob) finishEnd(ctx context.Context, l *Leader) error {
	if err := l.settle(ctx, ""); err != nil {
		return err
	}
	f := l.Facts()
	// the program ended after the record: what is left is to publish
	if f.Company != nil && f.rootKey(j.card) == nil && f.Ended[j.card] != "" {
		return l.sayPublish(ctx, "The root key on "+j.card+" is ended. The new files are in your bundle, in "+f.Company.SetDir+".", j.published(l)...)
	}
	why := ""
	switch key := f.halfEndedRoot(); {
	case f.HalfEnded == nil:
		why = "No end of a root key stopped half way in this folder, so there is nothing to finish. Nothing was changed."
	case key == nil || key.Card != j.card:
		why = f.endFirst() + " " + endPlanFirst
	case f.otherEndFirst(key.Label, j.reason()) != "":
		why = f.endFirst() + " " + endPlanFirst
	case f.Cards[j.card].Kind != testCard && !f.realRootCards:
		why = realRefused
	}
	if err := l.stopFor(ctx, why); err != nil {
		return err
	}
	if err := j.keepFinish(l); err != nil {
		return err
	}
	j.finish = true // the record comes now, and after it nothing in the bundle says that this was a finish
	folder, done, err := l.endRootKey(ctx, *f.halfEndedRoot(), j.reason())
	if err != nil {
		return err
	}
	return l.publishEnded(ctx, folder, done, j.published(l)...)
}

// published is what is said after the end, and what stays left to do.
func (j *endRootJob) published(l *Leader) []string {
	left := Left{Kind: leftPublishEnded, Key: wayRoot}
	if !slices.Contains(l.left, left) {
		l.left = append(l.left, left)
	}
	who := []string{needRootKey, pinsOnly}
	if len(l.Facts().Company.Keys) == 1 {
		who = append(who, oneRootKey)
	}
	return who
}
