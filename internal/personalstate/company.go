package personalstate

import (
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
)

// The slots of root cards that may hold a key of a closed birth of a company's root.

// CompanyKeysPossible says that a stopped birth of a company's root may have made or deleted a key: its sealed files
// of both cards stood, which the run writes and opens before it changes a key, or its journal of births holds a line.
// sealed is the number of sealed files that its closing record lists.
func CompanyKeysPossible(sealed int, journalled bool) bool { return sealed >= 2 || journalled }

// CompanyHalfBorn is the list of slots after one more closed birth of a company's root, by the rule of [halfBornAfter]:
// rec is the closing record and birth the plan of the birth that it closed. Every key of a plan that may have been made
// is listed, also with no line in the journal. A birth that could not have made a key changes nothing.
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
	if !CompanyKeysPossible(sealed, journal.written) {
		return list, nil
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
