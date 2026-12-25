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

// CardSealed are the sealed files of one card that the history holds.
type CardSealed struct {
	// Current is the file of the newest completed set-up, nil when no set-up of the card was completed.
	Current *SealedCard
	// Candidate is a file that only closing records list and that is newer than Current: a stopped set-up may have put its
	// secret on the card. It is nil when there is none.
	Candidate *SealedCard
}

// The faults of the sealed files of a history. Each is the cause of an [*Error] of the stage [StageFiles].
var (
	// ErrTwoCandidates marks a card with two stopped set-ups that left two files.
	ErrTwoCandidates = errors.New("two stopped set-ups of one card left two sealed files, and which one the card holds cannot be told")
	// ErrGenerationDown marks a set-up of a card with a lower generation than an earlier one of the same serial.
	ErrGenerationDown = errors.New("a set-up of a card has a lower generation than an earlier one of that card")
)

const setupWords = "the files of a set-up of a card are not what its record says"

// sealedWalk takes the set-ups of the chain in their order.
type sealedWalk struct {
	cards map[string]CardSealed
	// generations is the highest generation seen for a card name and serial.
	generations map[[2]string]int64
	// done are the files that a completed set-up listed.
	done map[string]bool
}

func newSealedWalk() *sealedWalk {
	return &sealedWalk{generations: map[[2]string]int64{}, done: map[string]bool{}}
}

// note holds the generation of a set-up to the earlier ones, and returns the files of its card.
func (w *sealedWalk) note(name string, s *SealedCard) (CardSealed, error) {
	key := [2]string{name, wanted.SerialKey(s.Serial)}
	if s.Generation < w.generations[key] {
		return CardSealed{}, fault(StageFiles, ErrGenerationDown, "%s", ErrGenerationDown)
	}
	w.generations[key] = s.Generation
	if w.cards == nil {
		w.cards = map[string]CardSealed{}
	}
	return w.cards[name], nil
}

// completed takes the record of a completed set-up: its file is the current one of its card, and no candidate stands.
func (w *sealedWalk) completed(fsys fsx.FS, folder string, rec *files.Record) error {
	name, ok := rec.SetupCard()
	if !ok || len(rec.Artifacts) != 1 {
		return fault(StageFiles, nil, "%s", setupWords)
	}
	plan, err := setupPlan(fsys, folder, rec.PlanSHA256)
	if err != nil {
		return err
	}
	if plan.CardSetup == nil || plan.CardSetup.Card != name {
		return fault(StageFiles, nil, "%s", setupWords)
	}
	s := sealedCard(rec.Artifacts[0], plan.CardSetup, folder)
	if _, err := w.note(name, s); err != nil {
		return err
	}
	w.done[s.Path] = true
	w.cards[name] = CardSealed{Current: s}
	return nil
}

// closed takes a closing record: a sealed file that it lists and no completed set-up listed is the candidate of its card.
func (w *sealedWalk) closed(fsys fsx.FS, rec *files.Record) error {
	for _, a := range rec.Artifacts {
		if !strings.HasPrefix(a.Path, files.SealedCardsDir+"/") || w.done[a.Path] {
			continue
		}
		b, err := fsx.ReadFile(fsys, "history/"+rec.Closes.Ceremony+"/"+files.AttemptFile)
		if err != nil {
			return err
		}
		attempt, err := files.ReadAttempt(b)
		if err != nil || files.Digest(b) != rec.Closes.AttemptSHA256 {
			return fault(StageFiles, err, "%s", setupWords)
		}
		plan, err := setupPlan(fsys, rec.Closes.Ceremony, attempt.PlanSHA256)
		if err != nil {
			return err
		}
		if plan.CardSetup == nil || !files.SealedCardFits(a, plan.CardSetup.Card) {
			return fault(StageFiles, nil, "%s", setupWords)
		}
		name := plan.CardSetup.Card
		s := sealedCard(a, plan.CardSetup, rec.Closes.Ceremony)
		card, err := w.note(name, s)
		if err != nil {
			return err
		}
		switch {
		case card.Candidate == nil:
			card.Candidate = s
		case card.Candidate.Path != s.Path || card.Candidate.SHA256 != s.SHA256:
			return fault(StageFiles, ErrTwoCandidates, "%s", ErrTwoCandidates)
		}
		w.cards[name] = card
	}
	return nil
}

func sealedCard(f files.FileRef, s *files.CardSetup, folder string) *SealedCard {
	return &SealedCard{Path: f.Path, SHA256: f.SHA256, Serial: s.Serial, Generation: s.Generation, Ceremony: folder}
}

// setupPlan reads the plan of a ceremony folder and holds it to the digest.
func setupPlan(fsys fsx.FS, folder, digest string) (*files.Plan, error) {
	b, err := fsx.ReadFile(fsys, "history/"+folder+"/"+files.PlanFile)
	if err != nil {
		return nil, err
	}
	if files.Digest(b) != digest {
		return nil, fault(StageFiles, nil, "%s", setupWords)
	}
	p, err := files.ReadPlan(b)
	if err != nil {
		return nil, fault(StageFiles, err, "%s", setupWords)
	}
	return p, nil
}
