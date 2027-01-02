package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/keyend"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/window"
)

// This file is the goal "end a root key" in good order: a key that was replaced goes off the root list when the overlap is
// over (record 0007, rules 5, 8, 11 and 12). Every root key signs, the one that ends too. What still holds the key is the
// engine's answer, and the plan says all of it before anything is asked. A lost or stolen key is ended by another goal.
//
// The same goal finishes an end of a root key that stopped half way, and nothing else then: see halfended.go. The person says whether
// the key was replaced, or is lost or stolen.

type endRootGoal struct{}

const (
	endRootID = "end-root"
	wantEnd   = "end"
	endGuide  = "revoke-a-key"
)

// ID implements [Goal].
func (endRootGoal) ID() string { return endRootID }

// Listed says which goal of the list this is.
func (endRootGoal) Listed() guide.GoalID { return guide.GoalEnd }

// Read implements [Goal].
func (endRootGoal) Read(wish window.Message) (Job, error) {
	w, ok := readChange(wish)
	if !ok || w.Goal != wantEnd && w.Goal != wantStolen {
		return nil, nil
	}
	owner, ok := strings.CutSuffix(w.Key, rootKeyEnd)
	if !ok || owner == "" {
		return nil, nil
	}
	return &endRootJob{owner: owner, id: w.Card, stolen: w.Goal == wantStolen}, nil
}

// wantReplaced is what the plan of a finish keeps for a key that another key replaced. For one that is lost or stolen it is [wantStolen].
const wantReplaced = "replaced"

// Resume implements [Goal]. Roots are the card of the key that ends and a card of a key that stays. Days say why the key ends when
// the goal finishes an end that stopped half way.
func (endRootGoal) Resume(p Plan) (Job, error) {
	if len(p.Roots) != 2 {
		return nil, fmt.Errorf("app: the plan file does not name the cards of its goal")
	}
	return &endRootJob{card: p.Roots[0], finish: len(p.Days) > 0, stolen: slices.Contains(p.Days, wantStolen)}, nil
}

// endRootJob is the goal with the key that ends.
type endRootJob struct {
	owner, id string
	// card is the card of the key that ends.
	card string
	// stolen is true for a key that is lost or stolen, which this goal ends only to finish. finish is true in a plan that finishes an end
	// that stopped half way, also after that end is on record.
	stolen, finish bool
	// mainKey is true when the card holds a GPG main key that signs too. This goal never ends it.
	mainKey bool
}

// reason is why the key ends.
func (j *endRootJob) reason() openpgp.Reason {
	if j.stolen {
		return openpgp.Compromised
	}
	return openpgp.Superseded
}

func (j *endRootJob) find(s sight) (*Facts, error) {
	for _, f := range s.bundles {
		if f.Company == nil || f.Root == nil && f.halfEndedRoot() == nil || s.owner(f.Dir) != j.owner {
			continue
		}
		if j.card == "" && j.id != "" {
			for name, c := range f.Cards {
				if s.cardID(c) == j.id {
					j.card = name
				}
			}
			if j.card == "" {
				return nil, window.ErrNotNow
			}
		}
		if j.finishes(f) {
			j.mainKey = holdsMainKey(s.bundles, f.Cards[j.card].Serial)
		}
		return f, nil
	}
	return nil, window.ErrNotNow
}

// rootEnds are the root keys of the bundle that have an end, with what holds each: the answer of the engine, as status has
// it.
func rootEnds(f *Facts) ([]ceremony.CompanyKeyEnd, error) {
	fsys, err := fsx.OpenFS(f.Dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = fsys.Close() }()
	settings, err := rootSettings(f.Dir)
	if err != nil {
		return nil, err
	}
	insp, err := history.Inspect(context.Background(), fsys)
	if err != nil {
		return nil, err
	}
	if insp.State == nil {
		return nil, errors.New("app: the history of the bundle is not clean")
	}
	return ceremony.CompanyKeyEnds(fsys, settings, insp.State, f.now())
}

// held is one thing that holds a key: its code of the engine and what it says.
type held struct{ code, text string }

// holds are what holds the key on the card of the job now, and the end that it has, if it has one.
func (j *endRootJob) holds(f *Facts) (out []held, end *ceremony.CompanyKeyEnd, err error) {
	key := f.rootKey(j.card)
	ends, err := rootEnds(f)
	if err != nil {
		return nil, nil, err
	}
	if len(f.Company.Keys) < 2 {
		out = append(out, held{keyend.LastRoot, "This is your only root key. Replace it first."})
	}
	i := slices.IndexFunc(ends, func(e ceremony.CompanyKeyEnd) bool { return e.Label == key.Label })
	if i < 0 {
		return append(out, held{keyend.TargetRequired, "This key has no last day: no key replaces it. Replace it first."}), nil, nil
	}
	e := ends[i]
	if !e.Over {
		out = append(out, held{keyend.OverlapOpen, "It signs until " + dayText(e.Day) + ". It can end after that day."})
	}
	for _, o := range e.Obstacles {
		if o.Code == keyend.LastRoot && len(out) > 0 && out[0].code == keyend.LastRoot {
			continue
		}
		out = append(out, held{o.Code, o.Why + " " + o.Do})
	}
	return out, &e, nil
}

// endThisPlan is the way out of a plan that waits for the end of another key: one plan runs at a time, and this one stops here on each try.
const endThisPlan = "This plan waits for that end and cannot go on before it, so end this plan first. Then end the other key, from the page of your root."

// dueFirst says that the engine takes another key before that of the job.
func (j *endRootJob) dueFirst(f *Facts) string {
	if first := j.firstDue(f); first != "" && first != j.card {
		return "The key on " + first + " is due first. End that key, then this one."
	}
	return ""
}

// choose is the key that ends when the wish named no card: the one that is due first, else the first that has an end.
func (j *endRootJob) choose(f *Facts) {
	if j.card != "" || f.Company == nil {
		return
	}
	if j.card = j.firstDue(f); j.card != "" {
		return
	}
	ends, err := rootEnds(f)
	if err != nil || len(ends) == 0 {
		return
	}
	for _, k := range f.Company.Keys {
		if k.Label == ends[0].Label {
			j.card = k.Card
		}
	}
}

// Preview implements [Job].
func (j *endRootJob) Preview(f *Facts) (any, error) {
	p := ChangesPreview{Guide: &Link{Page: "guide", Slug: endGuide, Place: placeCards}, Lead: "End a root key that was replaced.",
		Who: List[Who]{{Text: "Your machines need the new files of your root."}}}
	if j.finishes(f) {
		return j.finishPreview(f, p), nil
	}
	if f.Company == nil || f.Root == nil || f.Root.Cloud {
		return p.cannot("This folder holds no certificate root on two cards."), nil
	}
	if j.stolen && f.HalfEnded == nil {
		return p.cannot("A lost or stolen root key is ended from the page of its card."), nil
	}
	j.choose(f)
	if j.card == "" {
		return p.cannot("No root key has a last day. Replace a key first. A lost or stolen key is ended from the page of its card."), nil
	}
	key := f.rootKey(j.card)
	if key == nil {
		return p.cannot("The card " + j.card + " holds no root key that signs."), nil
	}
	if f.Open != "" {
		return p.cannot(unfinished), nil
	}
	if f.HalfEnded != nil {
		return p.cannot(f.endFirst()), nil
	}
	obstacles, end, err := j.holds(f)
	if err != nil {
		return p.cannot(sentence(err)), nil
	}
	p.Lead = fmt.Sprintf("The root key on %s goes off the list of your root. The other keys stay.", j.card)
	unseen, _ := keyend.UnseenText(keyend.UnseenMachineTrust, key.Label)
	p.Warn = "This cannot be taken back. " + unseen + " A lost or stolen key is ended from the page of its card instead."
	for _, o := range obstacles {
		p.Rows = append(p.Rows, ChangeRow{Title: "Holds it: " + o.code, Does: o.text})
	}
	if len(obstacles) > 0 || end == nil {
		return p.cannot("The key on " + j.card + " cannot end yet. " + obstacles[0].text), nil
	}
	for _, k := range f.Company.Keys {
		if c := f.Cards[k.Card]; c.Kind != testCard && !f.realRootCards {
			return p.cannot(realRefused), nil
		}
	}
	switch kind, err := dueNow(f); {
	case err != nil:
		return p.cannot(sentence(err)), nil
	case kind != next.CompanyRetire:
		return p.cannot(otherStepFirst), nil
	}
	if why := j.dueFirst(f); why != "" {
		return p.cannot(why), nil
	}
	cards, touches := j.touches(f)
	p.Rows = List[ChangeRow]{
		{Title: "End the key on " + j.card,
			Does: fmt.Sprintf("You need %s with their PINs, the card of the key that ends too. %s", strings.Join(cards, " and "), touchesOfEach(cards, touches))},
		{Title: "The new files", Does: "Every machine and person that trusts your root gets them. A machine that is behind takes them first."},
	}
	p.Ready, p.CanStart = strings.Join(cards, " and ")+" with their PINs, and two places for files.", true
	return p, nil
}

// firstDue is the card of the key that ends first of those that are due and held by nothing.
func (j *endRootJob) firstDue(f *Facts) string {
	ends, err := rootEnds(f)
	if err != nil {
		return ""
	}
	for _, e := range ends {
		if e.Over && len(e.Obstacles) == 0 {
			for _, k := range f.Company.Keys {
				if k.Label == e.Label {
					return k.Card
				}
			}
		}
	}
	return ""
}

// touches are the touches of each card in the ceremony, by the plan of the engine.
func (j *endRootJob) touches(f *Facts) (cards []string, touches []int) {
	var active, crls []string
	retired := ""
	for _, k := range f.Company.Keys {
		active = append(active, k.Label)
		if k.SignsCRL {
			crls = append(crls, k.Label)
		}
		if k.Card == j.card {
			retired = k.Label
		}
	}
	count := map[string]int{}
	for _, s := range ceremony.PlanCompanyRetireSignatures(active, crls, retired, 0) {
		count[s.Label]++
	}
	for _, k := range f.Company.Keys {
		cards, touches = append(cards, k.Card), append(touches, count[k.Label])
	}
	return cards, touches
}

// Outline implements [Job].
func (j *endRootJob) Outline(f *Facts) Outline {
	if j.finish || j.finishes(f) {
		return j.finishOutline()
	}
	j.choose(f)
	out := Outline{Title: "End the root key on " + j.card, Way: wayRoot, Place: placeCards, Parts: []string{"End", "Put away"}, Later: true}
	cards := []string{j.card}
	var stay string
	for _, k := range f.Company.Keys {
		if k.Card != j.card {
			cards, stay = append(cards, k.Card), k.Card
		}
	}
	slices.Sort(cards)
	names, touches := j.touches(f)
	var sure []string
	if f.rootKey(j.card) != nil {
		sure = []string{"The root key on " + j.card + " goes off the list of your root. This cannot be taken back.", touchesOfEach(names, touches)}
	}
	end := &TouchStep{Base: Base{Kind: "touch", Part: 0, Title: "End the root key on " + j.card, Needs: strings.Join(cards, " and ") + " with their PINs"},
		Run: RunEndRootKey, Card: j.card, Cards: cards, Only: true, Sure: sure}
	out.Steps = append(out.Steps,
		Work{View: plain(StepEndPlaces, 0, "Choose two places for files", "two places for files, for example two USB sticks"),
			Do: func(ctx context.Context, l *Leader) error { return l.ChoosePlaces(ctx) }},
		Work{View: end, Done: func(f *Facts) bool { return f.Company != nil && f.rootKey(j.card) == nil }, Do: func(ctx context.Context, l *Leader) error {
			return j.end(ctx, l, end, stay)
		}})
	out.Steps = append(out.Steps, rootsAway(1, cards, func(l *Leader) {
		l.left = append(l.left, installLeft(l.Facts().Company.Name))
	}))
	return out
}

// end runs the ceremony, and says what is left. What the plan of the goal refused is refused here too.
func (j *endRootJob) end(ctx context.Context, l *Leader, step *TouchStep, stay string) error {
	f := l.Facts()
	why := ""
	if f.Company == nil || f.rootKey(j.card) == nil {
		why = "This folder holds no such root key."
	} else if f.Open == "" {
		obstacles, _, err := j.holds(f)
		switch {
		case f.HalfEnded != nil:
			why = f.endFirst() + " " + endPlanFirst
		case err != nil:
			why = sentence(err)
		case len(obstacles) > 0:
			why = "The key on " + j.card + " cannot end yet. " + obstacles[0].text
		default:
			if kind, err := dueNow(f); err != nil {
				why = sentence(err)
			} else if kind != next.CompanyRetire {
				why = otherStepFirst
			} else if why = j.dueFirst(f); why != "" {
				why += " " + endThisPlan
			}
		}
	}
	if why != "" {
		if err := l.Say(ctx, haltTitle, why); err != nil {
			return err
		}
		return errHalt
	}
	if err := l.s.cfg.Keeper.KeepPlan(Plan{Goal: endRootID, Owner: l.owner().Name, Dir: l.s.dir, AgreedAt: l.s.cfg.Now(), Roots: []string{j.card, stay}, Root: true}); err != nil {
		return err
	}
	if err := l.open(ctx, l.Facts()); err != nil {
		return err
	}
	retires := l.Facts().rootKey(j.card)
	if retires == nil {
		return errHalt
	}
	if err := l.Ceremony(ctx, Ceremony{Kind: next.CompanyRetire, Phase: PhaseRun, Name: l.Facts().Name, Ends: true, Only: true, Step: step, Retires: retires.Label}); err != nil {
		return err
	}
	return l.Say(ctx, "Publish the new files now", l.copyRootFiles(), "Every machine and person that trusts your root needs them. A machine that is behind takes them first.",
		j.card+" may stay where it is, or you keep it apart. Its key signs nothing that counts any more.", "ritueel sends nothing by itself.")
}

func (j *endRootJob) ending(f *Facts) ending {
	if j.finishes(f) {
		return ending{stays: []string{"No record says yet that the root key on " + j.card + " is ended. " + halfDone}, later: "To finish it later, take the line under “Left to do”."}
	}
	if f.Company != nil && f.rootKey(j.card) != nil {
		return ending{stays: []string{"No key is ended. The root key on " + j.card + " still signs."},
			later: "To end it later, start this again from the page of your root."}
	}
	return ending{stays: []string{"The root key on " + j.card + " is off the list of your root. That cannot be taken back. " +
		"Give the new files of your root to every machine that trusts it."}, later: noMore, left: []Left{{Kind: leftPublishEnded, Key: wayRoot}}}
}
