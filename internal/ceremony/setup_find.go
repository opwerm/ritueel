package ceremony

import (
	"fmt"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the part of Find that asks whether a card of a personal bundle is to be set up: a new random Admin PIN of its OpenPGP application,
// sealed in the bundle and then set on the card.

// planCardSetups is the switch of the set-up of a card. It is off while the run of a set-up is not built: with it off, Find plans no set-up.
var planCardSetups = false

// changeSetup is the change of the set-up of a card. Its object is cards/<name>.
const changeSetup = files.ChangeSetCardSecret

// setupLeftCard is the reason with which the plan of a set-up leaves out another card that is to be set up.
const setupLeftCard = "one ceremony sets up one card: run apply again after it"

// setupFirst is the reason with which a delegation is left out of the plan of the set-up of a card.
func setupFirst(card string) string {
	return "set up the card " + card + " first, then run apply again"
}

// SetsUp reports whether the plan that this Found makes sets up a card.
func (f *Found) SetsUp() bool { return f != nil && f.setup != nil }

// dueCard is a card that is to be set up.
type dueCard struct {
	card *wanted.Card
	// generation is the generation that the set-up sets, and finishes the sealed file of the stopped set-up that it finishes, nil for a new one.
	generation int64
	finishes   *files.FileRef
}

// sealedLookup gives the sealed files of one card, by the name and the serial of its card file: that of the newest completed set-up, nil when there is
// none, and those of the set-ups that stopped after it.
type sealedLookup func(name, serial string) (current *personalstate.SealedCard, candidates []*personalstate.SealedCard)

// eligible reports whether a card is of a kind that a set-up is for and lists the application openpgp.
func eligible(c *wanted.Card, kinds ...wanted.CardKind) bool {
	return c.Valid() && slices.Contains(kinds, c.Kind) && slices.Contains(c.Applications, wanted.AppOpenPGP) && c.SerialKey() != ""
}

// cardsByName are the card files in the order of their names.
func cardsByName(cardFiles []*wanted.Card) []*wanted.Card {
	sorted := slices.Clone(cardFiles)
	slices.SortFunc(sorted, func(a, b *wanted.Card) int { return strings.Compare(a.Name, b.Name) })
	return sorted
}

// dueCards are the cards that are to be set up, in the order of their names: a day-to-day card of a bundle whose key is not a test key, or a rehearsal
// card of one whose key is, with the application openpgp, for which no completed set-up of the wanted admin_pin_generation names a sealed file. A
// stopped set-up of that generation is finished. The kinds are held together as [wanted.CheckPersonal] holds the card of a delegation to the key; a
// card of the other kind with no delegation is no fault and is never due. A card file with another serial than the recorded one is a card that is
// not set up. A generation below a recorded one is refused, and so are two stopped set-ups of the wanted generation.
func dueCards(cardFiles []*wanted.Card, sealed sealedLookup, test bool) ([]dueCard, error) {
	kind := wanted.CardDayToDay
	if test {
		kind = wanted.CardRehearsal
	}
	var due []dueCard
	for _, c := range cardsByName(cardFiles) {
		if !eligible(c, kind) {
			continue
		}
		current, candidates := sealed(c.Name, c.Serial)
		fault := func(format string, args ...any) error {
			return fmt.Errorf("a wanted file is refused, and nothing was written: %w", &wanted.Error{Path: c.File.Path, Msg: fmt.Sprintf(format, args...)})
		}
		want := int64(c.AdminPINGeneration)
		var highest int64
		var stopped []*personalstate.SealedCard // those of the wanted generation
		if current != nil {
			highest = current.Generation
		}
		for _, s := range candidates {
			highest = max(highest, s.Generation)
			if s.Generation == want {
				stopped = append(stopped, s)
			}
		}
		switch {
		case want < highest:
			return nil, fault("admin_pin_generation is %d, and the bundle holds a set-up of generation %d of this card: write that number or a higher one", want, highest)
		case len(stopped) > 1:
			return nil, fault("%d stopped set-ups of generation %d left a sealed file each, and the card may hold either PIN: raise admin_pin_generation to set the card up again", len(stopped), want)
		case len(stopped) == 1:
			due = append(due, dueCard{card: c, generation: want, finishes: &files.FileRef{Path: stopped[0].Path, SHA256: stopped[0].SHA256}})
		case current == nil || current.Generation < want:
			due = append(due, dueCard{card: c, generation: want})
		}
	}
	return due, nil
}

// companySetUpNotes are what is said of the cards that are to be set up in a bundle that is not personal, where no set-up is planned.
func companySetUpNotes(cardFiles []*wanted.Card) []string {
	var notes []string
	for _, c := range cardsByName(cardFiles) {
		if eligible(c, wanted.CardDayToDay, wanted.CardRehearsal) {
			notes = append(notes, "the card "+c.Name+" is not set up: the set-up of a card in a company bundle is not built yet")
		}
	}
	return notes
}

// planSetup turns found into the set-up of a card when one is due: the card on which a delegation asks for a new key, or, when there is nothing else to
// apply, the first due card by name. The set-up is the one change of its plan, so every other change is left out. found holds what [findChange] found.
func planSetup(found *Found, cardFiles []*wanted.Card, facts *personalstate.Facts, test bool) error {
	due, err := dueCards(cardFiles, sealedOf(facts), test)
	if err != nil {
		return err
	}
	born := ""
	for _, b := range found.binds {
		if b.birth != nil {
			born = b.card.Name // the births of one ceremony are on one card
		}
	}
	at := -1
	switch {
	case born != "":
		at = slices.IndexFunc(due, func(d dueCard) bool { return d.card.Name == born })
	case len(found.Applies) == 0 && len(due) > 0:
		at = 0
	}
	if at < 0 {
		return nil
	}
	chosen := due[at]
	name := chosen.card.Name
	var cardsLeft, delegationsLeft, rest []LeftOut
	for i, d := range due {
		if i != at {
			cardsLeft = append(cardsLeft, LeftOut{Object: files.CardObjectPrefix + d.card.Name, Reason: setupLeftCard})
		}
	}
	for _, c := range found.Applies {
		delegationsLeft = append(delegationsLeft, LeftOut{Object: c.Object, Reason: setupFirst(name)})
	}
	for _, l := range found.LeavesOut {
		if strings.HasPrefix(l.Object, leftOutDelegationPrefix) {
			delegationsLeft = append(delegationsLeft, l)
		} else {
			rest = append(rest, l)
		}
	}
	slices.SortFunc(delegationsLeft, func(a, b LeftOut) int { return strings.Compare(a.Object, b.Object) })
	found.LeavesOut = slices.Concat(cardsLeft, delegationsLeft, rest)
	found.Applies = []Change{{Change: changeSetup, Object: files.CardObjectPrefix + name}}
	found.binds = nil
	found.setup = &files.CardSetup{Card: name, Serial: chosen.card.SerialKey(), Generation: chosen.generation, Secrets: []string{files.SecretOpenPGPAdminPIN}, Finishes: chosen.finishes}
	found.Wanted = []wanted.File{found.Settings.File, chosen.card.File}
	return nil
}
