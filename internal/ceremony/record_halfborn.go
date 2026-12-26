package ceremony

import (
	"slices"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// halfBornLines is [recordReader.deleteLines] for the slots of a birth of main keys.
func (r *recordReader) halfBornLines(b *files.MainKeyBirthPlan, lines [][]byte) ([][]byte, error) {
	targets := make([]slotTarget, len(b.Keys))
	for i, k := range b.Keys {
		targets[i] = targetOf(k)
	}
	return r.deleteLines(targets, lines)
}

// deleteLines takes the lines of the deletes out of the journal of a birth and holds them to the plan: at most one
// for each slot that held a key of a closed birth, with the digest that the plan names, when it names one. A slot
// with such a digest must have its line: the new key was made in that slot.
func (r *recordReader) deleteLines(targets []slotTarget, lines [][]byte) ([][]byte, error) {
	var born [][]byte
	seen := make([]bool, len(targets))
	for _, raw := range lines {
		l, err := files.ReadBirthLine(raw)
		if err != nil || l.Purpose != files.PurposeHalfBornDeleted {
			born = append(born, raw)
			continue
		}
		i := slices.IndexFunc(targets, func(k slotTarget) bool {
			return k.HalfBorn != nil && k.Label == l.Label && k.Serial+"/"+k.Slot == l.Place
		})
		if i < 0 || seen[i] || l.Store != files.StorePIV || targets[i].HalfBorn.PublicKeySHA256 != "" && targets[i].HalfBorn.PublicKeySHA256 != l.PublicKeySHA256 {
			return nil, r.mismatch("births.jsonl holds a line of a delete that the plan does not list")
		}
		seen[i] = true
	}
	for i, k := range targets {
		if k.HalfBorn != nil && k.HalfBorn.PublicKeySHA256 != "" && !seen[i] {
			return nil, r.mismatch("births.jsonl has no line for the delete of a key that the plan lists")
		}
	}
	return born, nil
}
