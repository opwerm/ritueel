package ceremony

import "ritueel.id/ritueel/internal/personalstate"

// sealedOf is the one place where planning asks the facts of the history for the sealed files of a card.
func sealedOf(facts *personalstate.Facts) sealedLookup {
	return func(name, serial string) (current *personalstate.SealedCard, candidates []*personalstate.SealedCard) {
		s := facts.SealedOf(name, serial)
		return s.Current, s.Candidates
	}
}
