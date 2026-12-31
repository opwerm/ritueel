package personalstate

import (
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
)

// The slots of root cards that may hold a key of a closed birth of a company's root, or of a closed adding of a root key.

// CompanyHalfBorn is the list of slots after one more such closed ceremony, by the rule of [halfBornAfter]: rec is the
// closing record and keys are those that the plan of the closed ceremony makes, one on a card. Every planned slot of
// each card is listed, also with no line in the journal and whatever files the record lists: a file or a line may be
// lost, and only the card says whether a slot is empty. A slot has NoEvidence when the ceremony has no line in its
// journal and its record lists fewer sealed files than cards: the run writes all of them before it changes a key.
func CompanyHalfBorn(fsys fsx.FS, rec *files.Record, keys []files.CompanyKeyPlan, list []HalfBornSlot) ([]HalfBornSlot, error) {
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
	none := !journal.written && sealed < len(keys)
	for _, k := range keys {
		for _, slot := range []string{k.Slots.X509Root, k.Slots.OpenPGPPrimary, k.Slots.BackupRecovery} {
			if slot == "" || slices.Index(files.RootCardSlots(k.Row), slot) < 0 {
				continue
			}
			list = mergeHalfBorn(list, journal, HalfBornSlot{Serial: k.Serial, Slot: slot, Card: k.Card, Ceremony: rec.Closes.Ceremony, Label: k.Label, NoEvidence: none})
		}
	}
	return list, nil
}
