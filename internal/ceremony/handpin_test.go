package ceremony_test

import (
	"context"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/rootcard"
)

// handCard is a card that panics in the middle of a change of its PIN.
type handCard struct{ ceremony.HandPINCard }

func (handCard) ChangePINByHand(context.Context, *rootcard.PINMemory, rootcard.PINAlone, []byte, []byte) (rootcard.PINReport, error) {
	panic("in the middle")
}

func (handCard) Close() error { return nil }

func TestNoPUKActByHandWithoutTheWordThatNoFileKeepsIt(t *testing.T) {
	t.Parallel()
	for _, change := range []bool{false, true} {
		opened := 0
		report, err := ceremony.HandPIN(t.Context(), ceremony.HandPINIn{Serial: 20000101, PUK: true, Change: change,
			Open: func(context.Context, uint32, rootcard.Job) (ceremony.HandPINCard, error) {
				opened++
				return handCard{}, nil
			}})
		if err == nil || opened != 0 || report.Outcome != rootcard.Unchanged {
			t.Errorf("change %v: %d opened, %+v, %v", change, opened, report, err)
		}
	}
}

func TestAnActByHandThatPanicsAsksToTakeTheCardOut(t *testing.T) {
	t.Parallel()
	report, err := ceremony.HandPIN(t.Context(), ceremony.HandPINIn{Serial: 20000101, Change: true,
		Open: func(context.Context, uint32, rootcard.Job) (ceremony.HandPINCard, error) { return handCard{}, nil }})
	if err == nil || report.Outcome != rootcard.Unknown || !report.TakeOut {
		t.Errorf("%+v, %v", report, err)
	}
}
