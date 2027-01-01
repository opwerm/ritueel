package ceremony_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/handoff/evidence/piv"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
)

// rrChanges counts the commands that change a card or send a secret to it.
func rrChanges(c *rootcardtest.Card) int {
	return c.Received(rootcardtest.ChangeReference) + c.Received(rootcardtest.SetManagementKey) + c.Received(rootcardtest.Authenticate) +
		c.Received(rootcardtest.PutData) + c.Received(rootcardtest.GenerateKey) + c.Received(rootcardtest.DeleteKey) +
		c.Received(rootcardtest.ResetRetryCounter)
}

// A card with a key of another program in any of its 24 slots is not adopted, and nothing on it changes.
func TestRootCardRunRefusesAForeignKeyInAnySlot(t *testing.T) {
	t.Parallel()
	for _, slot := range piv.Slots() {
		t.Run(slot, func(t *testing.T) {
			t.Parallel()
			w := rrNew(t, rootcardtest.Options{})
			w.card.ForeignKey(slot, nil)
			before := rrChanges(w.card)
			who := rrSomeone()
			p, _, err := w.adopt(who)
			w.refused(slot, p, err, ceremony.ReasonSlotOccupied, "in slot "+slot+",", "nothing was changed on the card", "only when it is empty")
			if !errors.Is(err, ceremony.ErrCardHoldsKeys) {
				t.Errorf("the error does not say that the card holds keys: %v", err)
			}
			if n := rrChanges(w.card) - before; n != 0 || len(who.asks) != 0 || !w.card.State().ManagementKeyFactory || !w.card.State().PUK.Factory {
				t.Errorf("%d commands that change the card, asked %v", n, who.asks)
			}
		})
	}
}

// rrMute is a card that does not say for one slot whether it holds a key.
type rrMute struct{ ceremony.RootCard }

func (c rrMute) Look(ctx context.Context) (rootcard.State, error) {
	st, err := c.RootCard.Look(ctx)
	if len(st.Other) > 0 {
		st.Other[0].Key = rootcard.NotReported
	}
	return st, err
}

func TestRootCardRunRefusesASlotThatDoesNotSay(t *testing.T) {
	t.Parallel()
	w := rrNew(t, rootcardtest.Options{})
	who := rrSomeone()
	w.now = w.now.AddDate(0, 0, 1)
	p, found := w.rcPlan()
	w.ride = func(in *ceremony.RunIn) {
		in.RootCard = w.input(who)
		open := in.RootCard.Open
		in.RootCard.Open = func(ctx context.Context, serial uint32, row int) (ceremony.RootCard, error) {
			c, err := open(ctx, serial, row)
			return rrMute{c}, err
		}
	}
	_, err := w.run(p, found)
	w.refused("mute", p, err, ceremony.ReasonSlotOccupied, "ritueel could not see whether this card is empty", "slot 9a")
	if !errors.Is(err, ceremony.ErrCardUnseen) || strings.Contains(err.Error(), "holds a key") || rrChanges(w.card) != 0 {
		t.Errorf("%v", err)
	}
}

// A run that finishes a stopped adoption finishes it, whatever another row or row 1 holds by then.
func TestRootCardRunFinishesWithAKeyThatCameAfterTheStop(t *testing.T) {
	t.Parallel()
	w := rrNew(t, rootcardtest.Options{})
	w.card.PullBefore(rootcardtest.Point{Command: rootcardtest.SetManagementKey})
	p, _, err := w.adopt(rrSomeone())
	w.stopped("first", err, ceremony.StepSetManagementKey)
	w.card.Insert()
	w.card.ForeignKey("9a", nil) // the management key of the card is still the factory one
	w.finish("with a key in 9a", p.Name, rrSomeone())
}
