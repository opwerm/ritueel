package personalstate

import (
	"slices"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
)

// The slots of root cards that may hold a key of a closed birth of a company's root.

// CompanyHalfBorn is the list of slots after one more closed birth of a company's root, by the rule of [halfBornAfter]:
// rec is the closing record and birth the plan of the birth that it closed. Every planned slot of both cards is listed,
// also with no line in the journal and whatever files the record lists: a file or a line may be lost, and only the card
// says whether a slot is empty.
func CompanyHalfBorn(fsys fsx.FS, rec *files.Record, birth *files.CompanyBirthPlan, list []HalfBornSlot) ([]HalfBornSlot, error) {
	journal, err := closedBirthLines(fsys, rec.Closes)
	if err != nil {
		return nil, err
	}
	for _, k := range birth.Keys {
		for _, slot := range []string{k.Slots.X509Root, k.Slots.OpenPGPPrimary, k.Slots.BackupRecovery} {
			if slot == "" || slices.Index(files.RootCardSlots(k.Row), slot) < 0 {
				continue
			}
			list = mergeHalfBorn(list, journal, HalfBornSlot{Serial: k.Serial, Slot: slot, Card: k.Card, Ceremony: rec.Closes.Ceremony, Label: k.Label})
		}
	}
	return list, nil
}
