package history

import (
	"ritueel.id/ritueel/internal/ceremony/files"
)

// The adoption of a root card. Its completed record lists one file, the sealed secrets of the card, as a set-up does, and a closing record of a stopped
// adoption may list that file. The reader of records and plans reads card_adoption only with the switch of the keys born on root cards.

// completedCardAdoption says what is wrong with a completed adoption of the root card, or "". An error is a read that failed.
func (ck *checker) completedCardAdoption(folder string, rec *files.Record) (string, error) {
	a := rec.CardAdoption
	if len(rec.Artifacts) != 1 || !files.SealedCardFits(rec.Artifacts[0], a.Card) {
		return "the adoption of a root card lists one artifact, sealed/cards/<name>-<8 characters of its digest>.age of its card", nil
	}
	p, why, err := ck.planOfRecord(folder, rec)
	if p == nil || why != "" || err != nil {
		return why, err // a plan that is not the listed one has the finding of the listed plan
	}
	q := p.CardAdoption
	switch {
	case p.Ceremony != folder || q == nil || q.Card != a.Card || q.Serial != a.Serial || q.Generation != a.Generation || q.Row != a.Row:
		return "its plan is not the plan of this adoption of the card", nil
	case q.Finishes != nil && *q.Finishes != rec.Artifacts[0]:
		return "it lists another file than the one that its plan finishes", nil
	}
	ck.noteCardSealed(a.Card, a.Serial, rec.Artifacts[0])
	return "", nil
}

// sealer is the card and the file to finish of the closed ceremony when it seals a file of a card: a set-up or the adoption of a root card.
func (cp closedPlan) sealer() (card string, finishes *files.FileRef, ok bool) {
	switch {
	case cp.setup != nil:
		return cp.setup.Card, cp.setup.Finishes, true
	case cp.adopts != nil:
		return cp.adopts.Card, cp.adopts.Finishes, true
	}
	return "", nil, false
}
