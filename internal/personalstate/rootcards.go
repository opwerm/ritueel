package personalstate

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
)

// The adoptions of root cards in the walk of [ReadFacts]. Their records change nothing of the key: they count in none of the members of the key,
// and only [Facts.RootCards] holds what they say. A closing record of a stopped adoption is a closing record as any other.

// MaxCardAdoptions is the most completed adoptions of root cards that [ReadFacts] takes.
const MaxCardAdoptions = 64

// ErrTooManyCardAdoptions is the cause of the fault of a history with more than [MaxCardAdoptions] completed adoptions of root cards. It wraps
// [ErrTooManyApplies].
var ErrTooManyCardAdoptions = fmt.Errorf("%w: it holds too many adoptions of root cards", ErrTooManyApplies)

// ErrRootCardChain marks adoptions of root cards that do not agree with each other. It is the cause of an [*Error] of the stage [StageFiles].
var ErrRootCardChain = errors.New("the adoptions of root cards in the history do not agree")

const adoptionWords = "the files of an adoption of a root card are not what its record says"

// SealedRootCard is a sealed file of a root card, with the name of the card file, the generation and the row of the plan that sealed it.
type SealedRootCard struct {
	Card            string
	Generation, Row int64
	File            files.FileRef
	// Ceremony is the folder of the adoption that sealed the file: the completed one that drew it, or the stopped one whose closing record
	// listed it first. It is the ceremony that the content of the file names.
	Ceremony string
}

// same reports whether two files are one, as a plan that finishes a file names it: the ceremony that sealed it is no part of that.
func (s SealedRootCard) same(o SealedRootCard) bool {
	s.Ceremony, o.Ceremony = "", ""
	return s == o
}

// RootCardSealed are the sealed files that the adoptions of one serial left.
type RootCardSealed struct {
	// Current is the file of the newest completed adoption, nil when none was completed.
	Current *SealedRootCard
	// Stopped are the files of the adoptions that stopped after it and were not given up, oldest first, each once.
	Stopped []*SealedRootCard
	// Generation is the highest generation of them.
	Generation int64
}

// givesUp reports whether what the plan of an adoption that seals a new file gives up agrees with the stopped files that stand. A plan that gives
// files up names all of them and raises the generation. A plan that gives none up does not raise the generation over them.
func (s RootCardSealed) givesUp(p *files.CardAdoptionPlan) bool {
	if len(p.GivesUp) == 0 {
		return len(s.Stopped) == 0 || p.Generation <= s.Generation
	}
	stand := make([]files.FileRef, 0, len(s.Stopped))
	for _, x := range s.Stopped {
		stand = append(stand, x.File)
	}
	slices.SortFunc(stand, func(a, b files.FileRef) int { return strings.Compare(a.Path, b.Path) })
	return slices.Equal(stand, p.GivesUp) && p.Generation > s.Generation
}

// rootWalk takes the adoptions of the chain in their order.
type rootWalk struct {
	cards map[string]RootCardSealed
	// listed are the files that any record listed.
	listed map[files.FileRef]bool
	count  int
}

func newRootWalk() *rootWalk { return &rootWalk{listed: map[files.FileRef]bool{}} }

func (w *rootWalk) note(artifacts []files.FileRef) {
	for _, a := range artifacts {
		w.listed[a] = true
	}
}

func (w *rootWalk) set(serial string, s RootCardSealed) {
	if w.cards == nil {
		w.cards = map[string]RootCardSealed{}
	}
	w.cards[serial] = s
}

func disagrees(folder, why string) error {
	return fault(StageFiles, ErrRootCardChain, "%s: the record of history/%s %s", ErrRootCardChain, folder, why)
}

const (
	lowersWords   = "lowers the generation of its card"
	notNewWords   = "seals a new file, and an earlier record listed it"
	finishesWords = "finishes a file that no stopped adoption of that card, generation and row left"
	givesUpWords  = "does not give up exactly the stopped files that stood then, with a higher generation"
)

// completed takes the record of a completed adoption, which holds card_adoption: its file is the current one of its card, and no stopped file of
// that card stands after it.
func (w *rootWalk) completed(fsys fsx.FS, folder string, rec *files.Record) error {
	if w.count++; w.count > MaxCardAdoptions {
		return fmt.Errorf("%w: at most %d are read", ErrTooManyCardAdoptions, MaxCardAdoptions)
	}
	a := rec.CardAdoption
	if len(rec.Artifacts) != 1 {
		return fault(StageFiles, nil, "%s", adoptionWords)
	}
	plan, err := planAt(fsys, folder, rec.PlanSHA256, adoptionWords)
	if err != nil {
		return err
	}
	p := plan.CardAdoption
	if p == nil {
		return fault(StageFiles, nil, "%s", adoptionWords)
	}
	s := w.cards[a.Serial]
	done := SealedRootCard{Card: a.Card, Generation: a.Generation, Row: a.Row, File: rec.Artifacts[0], Ceremony: folder}
	finishes := p.Finishes != nil
	stopped := slices.IndexFunc(s.Stopped, func(x *SealedRootCard) bool { return x.same(done) })
	switch {
	case a.Generation < s.Generation:
		return disagrees(folder, lowersWords)
	case !finishes && w.listed[done.File]:
		return disagrees(folder, notNewWords)
	case finishes && stopped < 0:
		return disagrees(folder, finishesWords)
	case !finishes && !s.givesUp(p):
		return disagrees(folder, givesUpWords)
	}
	if finishes {
		done.Ceremony = s.Stopped[stopped].Ceremony
	}
	w.set(a.Serial, RootCardSealed{Current: &done, Generation: a.Generation})
	w.note(rec.Artifacts)
	return nil
}

// closed takes the closing record of a stopped adoption with the plan p: a new sealed file that it lists is a stopped file of its card, and the
// files that the plan gives up stand no more. A record that lists no file changes nothing.
func (w *rootWalk) closed(folder string, p *files.CardAdoptionPlan, rec *files.Record) error {
	s := w.cards[p.Serial]
	if p.Finishes == nil && !slices.ContainsFunc(rec.Artifacts, func(f files.FileRef) bool { return files.SealedCardFits(f, p.Card) }) && !s.givesUp(p) {
		return disagrees(folder, givesUpWords)
	}
	for _, f := range rec.Artifacts {
		if !files.SealedCardFits(f, p.Card) {
			continue
		}
		left := SealedRootCard{Card: p.Card, Generation: p.Generation, Row: p.Row, File: f, Ceremony: rec.Closes.Ceremony}
		known := slices.ContainsFunc(s.Stopped, func(x *SealedRootCard) bool { return x.same(left) })
		switch {
		case p.Generation < s.Generation:
			return disagrees(folder, lowersWords)
		case p.Finishes == nil && w.listed[f]:
			return disagrees(folder, notNewWords)
		case p.Finishes != nil && !known:
			return disagrees(folder, finishesWords)
		case p.Finishes == nil && !s.givesUp(p):
			return disagrees(folder, givesUpWords)
		}
		if len(p.GivesUp) > 0 {
			s.Stopped = nil // what stood is what the plan gives up
		}
		if !known {
			s.Stopped, s.Generation = append(s.Stopped, &left), p.Generation
		}
	}
	w.set(p.Serial, s)
	w.note(rec.Artifacts)
	return nil
}

// closedAdoption is the member card_adoption of the plan of the closed ceremony, and nil when the closed ceremony is no adoption of a root card or
// its plan cannot be read: the readers of the other files then judge the record.
func closedAdoption(fsys fsx.FS, rec *files.Record) *files.CardAdoptionPlan {
	plan, err := closedPlanOf(fsys, rec, adoptionWords)
	if err != nil {
		return nil
	}
	return plan.CardAdoption
}

// ReadRootCards reads the adoptions of root cards in the chain of a history that was judged clean, and nothing else of it:
// the sealed files by the serial of the card, nil when there is none. It is for a bundle whose other records are not those
// of a person's key: the bundle of a certificate root that adopted its own root cards (record 0019, rule 3).
func ReadRootCards(fsys fsx.FS, hs *history.State) (map[string]RootCardSealed, error) {
	if hs == nil {
		return nil, errors.New("personalstate: there is no state of the history")
	}
	roots := newRootWalk()
	for _, c := range hs.Chain {
		if c.Command != files.CommandClose && (c.Command != files.CommandApply || c.Outcome != files.OutcomeCompleted) {
			continue
		}
		rec, err := readChainRecord(fsys, c)
		if err != nil {
			return nil, err
		}
		switch p := closedRootCard(fsys, c, rec); {
		case p != nil:
			err = roots.closed(c.Folder, p, rec)
		case rec.CardAdoption != nil:
			err = roots.completed(fsys, c.Folder, rec)
		default:
			roots.note(rec.Artifacts)
		}
		if err != nil {
			return nil, err
		}
	}
	return roots.cards, nil
}

// closedRootCard is [closedAdoption] for a closing record, and nil for any other.
func closedRootCard(fsys fsx.FS, c history.CeremonyInfo, rec *files.Record) *files.CardAdoptionPlan {
	if c.Command != files.CommandClose || rec.Closes == nil {
		return nil
	}
	return closedAdoption(fsys, rec)
}
