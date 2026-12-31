package app

import (
	"context"
	"errors"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/window"
)

// This file is "Practise with test cards": a whole goal with test keys on spare cards. The steps and their code are those of the
// goal for real keys. What differs is where the program keeps things ([Config].Practice instead of [Config].Keeper), that the
// switch for real root cards is off, whatever it is for real keys, and that a card in use or with any key on it is refused.
// Whatever sends something out of this computer must refuse while [Sitting].practising is true.

// practiseGoalID is the goal of a wish. A plan file has the ID of the goal that is practised: the list in which it lies says
// that it is practice.
const practiseGoalID = "practise"

type practiseGoal struct{}

// ID implements [Goal].
func (practiseGoal) ID() string { return practiseGoalID }

// Listed says which goal of the list this is.
func (practiseGoal) Listed() guide.GoalID { return guide.GoalPractise }

// Read implements [Goal].
func (practiseGoal) Read(wish window.Message) (Job, error) {
	w, ok := readChange(wish)
	if !ok || w.Goal != practiseGoalID {
		return nil, nil
	}
	var kind Goal
	switch w.Way {
	case wayGPG:
		kind = gpgGoal{}
	case wayRoot:
		kind = rootGoal{}
	default:
		return nil, nil
	}
	m, err := messageOf(Want{Way: w.Way, Place: placeCards, Days: 1, Old: true})
	if err != nil {
		return nil, err
	}
	job, err := kind.Read(m)
	if job == nil || err != nil {
		return nil, err
	}
	return &practiseJob{kind: kind, job: job}, nil
}

// Resume implements [Goal]. No plan file names this goal.
func (practiseGoal) Resume(Plan) (Job, error) {
	return nil, errors.New("app: a plan file does not say practise")
}

// practiseJob is a goal that is practised. The Sitting leads the job inside it.
type practiseJob struct {
	kind Goal
	job  Job
}

const practiseLead = "Only for spare cards. Every key is marked TEST ONLY, nothing is sent to a server, and the files are kept apart from " +
	"your real keys. A card in use, or a card that holds any key, is refused. Without cards, use “Try it” on the website."

// Preview implements [Job]: the plan of the goal inside, as the page of a change shows it.
func (j *practiseJob) Preview(f *Facts) (any, error) {
	out, err := j.job.Preview(f)
	if err != nil {
		return nil, err
	}
	inner, ok := out.(Preview)
	if !ok {
		return nil, errors.New("app: this goal cannot be practised")
	}
	p := ChangesPreview{Lead: practiseLead, Ready: inner.Plan.Ready, CanStart: inner.Plan.CanStart, Why: inner.Plan.Why, Who: List[Who]{}}
	if inner.Plan.Who != "" {
		p.Who = append(p.Who, Who{Text: inner.Plan.Who})
	}
	for _, row := range inner.Plan.Rows {
		p.Rows = append(p.Rows, ChangeRow{Title: row.Title, Does: row.Does})
	}
	return p, nil
}

// Outline implements [Job].
func (j *practiseJob) Outline(f *Facts) Outline { return j.job.Outline(f) }

// PracticeView is what practising left on this computer and on its cards.
type PracticeView struct {
	Folders List[string] `json:"folders"`
	Cards   List[string] `json:"cards"`
}

// enterPractice turns the program to the practice keys, and leavePractice back. No goal is led at that moment. The caller holds
// the lock.
func (s *Sitting) enterPractice() {
	s.practising, s.practice = true, nil
	s.own, s.cfg.Keeper = s.cfg.Keeper, s.cfg.Practice
	s.realCards, s.cfg.RealRootCards = s.cfg.RealRootCards, false
	s.kept, s.left = s.left, nil
	s.real = realKeys{facts: s.facts, owners: s.owners, bundles: s.bundles}
}

// realKeys is what the page showed of the real keys when practising began. It is shown again in the very state in which the
// practice ends, and then read again.
type realKeys struct {
	facts   *Facts
	owners  List[Owner]
	bundles []*Facts
}

func (s *Sitting) leavePractice() {
	if !s.practising {
		return
	}
	s.practising = false
	s.cfg.Keeper, s.cfg.RealRootCards = s.own, s.realCards
	s.left, s.kept = s.kept, nil
	if s.real.facts != nil { // nil when the program started in the middle of a practice
		s.facts, s.owners, s.bundles = s.real.facts, s.real.owners, s.real.bundles
	} else {
		s.owners, s.bundles = nil, nil
	}
	s.real = realKeys{}
}

// ownKeeper is the keeper of the real keys, also while the person practises. The caller holds the lock, or a goal is led.
func (s *Sitting) ownKeeper() Keeper {
	if s.practising {
		return s.own
	}
	return s.cfg.Keeper
}

// inUse reports whether the list of the real keys knows the card.
func (s *Sitting) inUse(book Book, serial uint32) bool {
	return slices.ContainsFunc(book.Cards, func(c KnownCard) bool { return uint32(c.Serial) == serial })
}

// practiceSummary is what practising left, from the practice list and the folders that are still there. nil is nothing.
func (s *Sitting) practiceSummary(ctx context.Context) *PracticeView {
	if s.cfg.Practice == nil {
		return nil
	}
	book, err := s.cfg.Practice.Read()
	if err != nil {
		s.cfg.Fault(err)
		return nil
	}
	v := &PracticeView{}
	for _, o := range book.Owners {
		for _, dir := range o.Bundles {
			f, err := readFacts(ctx, book, dir)
			if err != nil {
				s.cfg.Fault(err)
				continue
			}
			if !f.Started {
				continue // the person deleted it, and then there is nothing to say
			}
			v.Folders = append(v.Folders, dir)
			for name := range f.Cards {
				if !slices.Contains(v.Cards, name) {
					v.Cards = append(v.Cards, name)
				}
			}
		}
	}
	if len(v.Folders) == 0 {
		return nil
	}
	slices.SortFunc(v.Cards, strings.Compare)
	return v
}
