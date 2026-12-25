package personalstate

import (
	"errors"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/wanted"
)

// SealedCard is a sealed file of the secrets of a card, as a record lists it.
type SealedCard struct {
	// Path and SHA256 are the file.
	Path, SHA256 string
	// Serial and Generation are those of the plan of the set-up that sealed the file.
	Serial     string
	Generation int64
	// Ceremony is the folder of the set-up whose plan says so: the completed one, or the stopped one.
	Ceremony string
}

// CardID names one card: the name of its card file and its serial, as [wanted.SerialKey] writes it.
type CardID struct{ Name, Serial string }

// CardSealed are the sealed files of one card that the history holds.
type CardSealed struct {
	// Current is the file of the newest completed set-up, nil when no set-up of the card was completed.
	Current *SealedCard
	// Candidates are the files that only closing records list since the newest completed set-up of the card, oldest first, each
	// once: a stopped set-up may have put the secret of one of them on the card.
	Candidates []*SealedCard
}

// SealedOf returns the sealed files of the card with the name and the serial, and the zero value when there is none.
func (f *Facts) SealedOf(name, serial string) CardSealed {
	return f.Cards[CardID{Name: name, Serial: wanted.SerialKey(serial)}]
}

// The faults of the sealed files of a history. Each is the cause of an [*Error] of the stage [StageFiles].
var (
	// ErrGenerationDown marks a set-up of a card with a lower generation than an earlier one of the same serial.
	ErrGenerationDown = errors.New("a set-up of a card has a lower generation than an earlier one of that card")
	// ErrSealedNotNew marks a completed set-up that finishes nothing and lists a file that an earlier record lists.
	ErrSealedNotNew = errors.New("a set-up of a card that finishes nothing lists a sealed file that an earlier record lists")
	// ErrFinishesNoCandidate marks a completed set-up that finishes a file that no stopped set-up of that card, serial and
	// generation left.
	ErrFinishesNoCandidate = errors.New("a set-up of a card finishes a sealed file that no stopped set-up of that card and generation left")
)

const setupWords = "the files of a set-up of a card are not what its record says"

// sealedWalk takes the set-ups of the chain in their order.
type sealedWalk struct {
	cards map[CardID]CardSealed
	// generations is the highest generation seen for a card.
	generations map[CardID]int64
	// waiting are the candidates of each card, to find one by its file.
	waiting map[CardID]map[files.FileRef]*SealedCard
	// done are the files that a completed set-up listed, and listed the paths that any record listed.
	done   map[files.FileRef]bool
	listed map[string]bool
}

func newSealedWalk() *sealedWalk {
	return &sealedWalk{
		generations: map[CardID]int64{}, waiting: map[CardID]map[files.FileRef]*SealedCard{},
		done: map[files.FileRef]bool{}, listed: map[string]bool{},
	}
}

// note holds the generation of a set-up to the earlier ones of its card.
func (w *sealedWalk) note(id CardID, s *SealedCard) error {
	if s.Generation < w.generations[id] {
		return fault(StageFiles, ErrGenerationDown, "%s", ErrGenerationDown)
	}
	w.generations[id] = s.Generation
	if w.cards == nil {
		w.cards = map[CardID]CardSealed{}
	}
	return nil
}

// completed takes the record of a completed set-up: its file is the current one of its card, and no candidate of that card
// stands. The file is new, or it is the candidate that the plan finishes. It returns the card.
func (w *sealedWalk) completed(fsys fsx.FS, folder string, rec *files.Record) (CardID, error) {
	name, ok := rec.SetupCard()
	if !ok || len(rec.Artifacts) != 1 {
		return CardID{}, fault(StageFiles, nil, "%s", setupWords)
	}
	plan, err := planAt(fsys, folder, rec.PlanSHA256, setupWords)
	if err != nil {
		return CardID{}, err
	}
	if plan.CardSetup == nil || plan.CardSetup.Card != name {
		return CardID{}, fault(StageFiles, nil, "%s", setupWords)
	}
	file := rec.Artifacts[0]
	s := sealedCard(file, plan.CardSetup, folder)
	id := cardID(plan.CardSetup)
	if err := w.note(id, s); err != nil {
		return CardID{}, err
	}
	if finishes := plan.CardSetup.Finishes; finishes == nil {
		if w.listed[file.Path] {
			return CardID{}, fault(StageFiles, ErrSealedNotNew, "%s", ErrSealedNotNew)
		}
	} else if c := w.waiting[id][file]; *finishes != file || c == nil || c.Generation != s.Generation {
		return CardID{}, fault(StageFiles, ErrFinishesNoCandidate, "%s", ErrFinishesNoCandidate)
	}
	w.done[file], w.listed[file.Path] = true, true
	delete(w.waiting, id)
	w.cards[id] = CardSealed{Current: s}
	return id, nil
}

// closed takes a closing record: a sealed file that it lists and no completed set-up listed is a candidate of its card.
func (w *sealedWalk) closed(fsys fsx.FS, rec *files.Record) error {
	for _, a := range rec.Artifacts {
		if !strings.HasPrefix(a.Path, files.SealedCardsDir+"/") || w.done[a] {
			continue
		}
		plan, err := closedPlanOf(fsys, rec, setupWords)
		if err != nil {
			return err
		}
		if plan.CardSetup == nil || !files.SealedCardFits(a, plan.CardSetup.Card) {
			return fault(StageFiles, nil, "%s", setupWords)
		}
		w.listed[a.Path] = true
		id := cardID(plan.CardSetup)
		if w.waiting[id][a] != nil {
			continue // a candidate that is listed again
		}
		s := sealedCard(a, plan.CardSetup, rec.Closes.Ceremony)
		if err := w.note(id, s); err != nil {
			return err
		}
		if w.waiting[id] == nil {
			w.waiting[id] = map[files.FileRef]*SealedCard{}
		}
		w.waiting[id][a] = s
		card := w.cards[id]
		card.Candidates = append(card.Candidates, s)
		w.cards[id] = card
	}
	return nil
}

func cardID(s *files.CardSetup) CardID { return cardIDOf(s.Card, s.Serial) }

func cardIDOf(name, serial string) CardID {
	return CardID{Name: name, Serial: wanted.SerialKey(serial)}
}

func sealedCard(f files.FileRef, s *files.CardSetup, folder string) *SealedCard {
	return &SealedCard{Path: f.Path, SHA256: f.SHA256, Serial: s.Serial, Generation: s.Generation, Ceremony: folder}
}

// planAt reads the plan of a ceremony folder and holds it to the digest. words are those of its fault.
func planAt(fsys fsx.FS, folder, digest, words string) (*files.Plan, error) {
	b, err := fsx.ReadFile(fsys, "history/"+folder+"/"+files.PlanFile)
	if err != nil {
		return nil, err
	}
	if files.Digest(b) != digest {
		return nil, fault(StageFiles, nil, "%s", words)
	}
	p, err := files.ReadPlan(b)
	if err != nil {
		return nil, fault(StageFiles, err, "%s", words)
	}
	return p, nil
}

// closedPlanOf reads the plan of the ceremony that the closing record closes, through its attempt.
func closedPlanOf(fsys fsx.FS, rec *files.Record, words string) (*files.Plan, error) {
	b, err := fsx.ReadFile(fsys, "history/"+rec.Closes.Ceremony+"/"+files.AttemptFile)
	if err != nil {
		return nil, err
	}
	attempt, err := files.ReadAttempt(b)
	if err != nil || files.Digest(b) != rec.Closes.AttemptSHA256 {
		return nil, fault(StageFiles, err, "%s", words)
	}
	return planAt(fsys, rec.Closes.Ceremony, attempt.PlanSHA256, words)
}
