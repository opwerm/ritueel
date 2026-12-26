package ceremony

import (
	"context"
	"errors"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/rootcard"
)

// A target may name another slot than a person's, and one label may have several slots of one row.
func TestTheDeleteTakesEachSlotOfALabelByItsPlace(t *testing.T) {
	spki := []byte("a public key")
	digest := digestHex(spki)
	target := func(slot, recorded string) slotTarget {
		return slotTarget{Label: "A", Card: "root-a", Serial: "101", Slot: slot,
			HalfBorn: &files.HalfBornKey{Ceremony: "c", Label: "Z", PublicKeySHA256: recorded}}
	}
	r := &run{ctx: context.Background()}
	held := rootcard.SlotState{Slot: "87", Key: rootcard.Yes, SPKI: spki}

	doomed, shown, err := r.lookAtSlot(mdCard{}, target("87", digest), held, nil, nil)
	if err != nil || string(doomed) != string(spki) || shown.Slot != "87" || shown.Label != "Z" || !shown.Recorded {
		t.Errorf("slot 87: %q %+v %v", doomed, shown, err)
	}
	var refusal *RefusedError
	doomed, _, err = r.lookAtSlot(mdCard{}, target("87", digest), held, [][]byte{spki}, nil)
	if !errors.As(err, &refusal) || doomed != nil || !strings.Contains(err.Error(), "slot 87 of the root card root-a") {
		t.Errorf("a named key in slot 87: %v", err)
	}

	line := func(place string) []byte {
		raw, err := (&files.BirthLine{At: "2026-01-02T03:04:05Z", Label: "A", Purpose: files.PurposeHalfBornDeleted, Store: files.StorePIV,
			Place: place, PublicKeySHA256: digest}).Canonical()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	targets := []slotTarget{target("86", digest), target("87", digest)}
	reader := &recordReader{}
	if born, err := reader.deleteLines(targets, [][]byte{line("101/86"), line("101/87")}); err != nil || len(born) != 0 {
		t.Errorf("a line for each slot: %v", err)
	}
	for name, lines := range map[string][][]byte{
		"one of two":     {line("101/86")},
		"one slot twice": {line("101/86"), line("101/86")},
		"another slot":   {line("101/86"), line("101/89")},
	} {
		if _, err := reader.deleteLines(targets, lines); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
