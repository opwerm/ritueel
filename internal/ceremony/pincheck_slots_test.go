package ceremony_test

import (
	"context"
	"slices"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
)

// A key of another program in a slot of row 1 is a key: the card holds one and may not be emptied.
func TestAForeignKeyInRowOneIsSeen(t *testing.T) {
	t.Parallel()
	look := func(t *testing.T, c *rootcardtest.Card) rootcard.State {
		t.Helper()
		st, err := c.Open(rootcard.JobCheckPIN).Look(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	// A set-up that stopped: the PIN is the person's, the PUK and the management key are the factory ones.
	stopped := rootcardtest.Options{PIN: "135790"}
	if st := look(t, rootcardtest.New(t, stopped)); ceremony.HoldsKey(st) || !ceremony.Emptiable(st) || len(st.AllSlots()) != 24 {
		t.Fatalf("an empty card: %v", st)
	}
	for _, slot := range []string{"9a", "9c", "9d", "9e"} {
		t.Run(slot, func(t *testing.T) {
			t.Parallel()
			c := rootcardtest.New(t, stopped)
			c.ForeignKey(slot, nil)
			st := look(t, c)
			if !ceremony.HoldsKey(st) || ceremony.Emptiable(st) {
				t.Errorf("HoldsKey %v, Emptiable %v: %v", ceremony.HoldsKey(st), ceremony.Emptiable(st), st)
			}
			i := slices.IndexFunc(st.Other, func(s rootcard.SlotState) bool { return s.Slot == slot })
			if i < 0 || st.Other[i].Key != rootcard.Yes || st.Other[i].Row != 1 || len(st.Slots) != 20 {
				t.Errorf("the slot: %v", st)
			}
		})
	}
}

// A slot that the card does not report, or whose certificate is not ritueel's, is never one with no key.
func TestASlotThatIsNotKnownIsNotEmpty(t *testing.T) {
	t.Parallel()
	for name, slot := range map[string]rootcard.SlotState{
		"not reported":        {Slot: "9a", Key: rootcard.NotReported},
		"another certificate": {Slot: "9e", Key: rootcard.No, Certificate: rootcard.OtherCertificate},
		"a key":               {Slot: "9d", Key: rootcard.Yes},
	} {
		st := rootcard.State{PUK: rootcard.Secret{Factory: rootcard.Yes}, Other: []rootcard.SlotState{slot}}
		if !ceremony.HoldsKey(st) || ceremony.Emptiable(st) {
			t.Errorf("%s: taken for no key", name)
		}
	}
}
