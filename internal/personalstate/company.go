package personalstate

import (
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
)

// The slots of root cards that may hold a key of a closed birth of a company's root.

// CompanyHalfBorn is the list of slots after one more closed birth of a company's root, by the rule of [halfBornAfter]:
// rec is the closing record and birth the plan of the birth that it closed. Every planned slot of both cards is listed,
// also with no line in the journal and whatever files the record lists: a file or a line may be lost, and only the card
// says whether a slot is empty. A slot has NoEvidence when the birth has no line in its journal and its record lists
// fewer than two sealed files: the run writes both before it changes a key.
func CompanyHalfBorn(fsys fsx.FS, rec *files.Record, birth *files.CompanyBirthPlan, list []HalfBornSlot) ([]HalfBornSlot, error) {
	journal, err := closedBirthLines(fsys, rec.Closes)
	if err != nil {
		return nil, err
	}
	sealed := 0
	for _, a := range rec.Artifacts {
		if strings.HasPrefix(a.Path, files.SealedCardsDir+"/") {
			sealed++
		}
	}
	none := !journal.written && sealed < 2
	for _, k := range birth.Keys {
		for _, slot := range []string{k.Slots.X509Root, k.Slots.OpenPGPPrimary, k.Slots.BackupRecovery} {
			if slot == "" || slices.Index(files.RootCardSlots(k.Row), slot) < 0 {
				continue
			}
			list = mergeHalfBorn(list, journal, HalfBornSlot{Serial: k.Serial, Slot: slot, Card: k.Card, Ceremony: rec.Closes.Ceremony, Label: k.Label, NoEvidence: none})
		}
	}
	return list, nil
}
