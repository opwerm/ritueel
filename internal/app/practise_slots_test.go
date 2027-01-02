package app

import (
	"errors"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// A key of another program in a slot of row 1 makes a card no spare one: it is not taken for practice, and nothing on
// it changes.
func TestAPracticeRefusesACardWithAForeignKeyInRowOne(t *testing.T) {
	t.Parallel()
	for _, slot := range []string{"9a", "9c", "9d", "9e"} {
		t.Run(slot, func(t *testing.T) {
			t.Parallel()
			r, _ := practiseRig(t)
			card := r.roots[serials["root-a"]]
			card.ForeignKey(slot, nil)
			r.start()
			r.plug("root-a")
			leader := &Leader{s: r.s}
			if err := leader.spare(t.Context(), RoleDay, openpgpapp.Serial(serials["root-a"])); err == nil || !strings.Contains(err.Error(), "holds a key") {
				t.Errorf("spare: %v", err)
			}
			if !card.State().ManagementKeyFactory {
				t.Error("the management key changed")
			}
		})
	}
}

// A new root card with a key of another program gets no PIN, and the window says why.
func TestANewRootCardWithAForeignKeyGetsNoPIN(t *testing.T) {
	t.Parallel()
	for _, slot := range []string{"9a", "9e", "95"} {
		t.Run(slot, func(t *testing.T) {
			t.Parallel()
			r := newRig(t)
			card := r.roots[serials["root-a"]]
			card.ForeignKey(slot, nil)
			r.start()
			r.plug("root-a")
			leader := &Leader{s: r.s}
			_, err := leader.lookAtNew(t.Context(), NewCard{Name: "root-a", Role: RoleRoot}, openpgpapp.Serial(serials["root-a"]), false)
			if !errors.Is(err, ceremony.ErrCardHoldsKeys) || newCardSentence(err) != cardHoldsKeys || sentence(err) != cardHoldsKeys {
				t.Errorf("lookAtNew: %v", err)
			}
			if !card.State().PIN.Factory || card.Received(rootcardtest.ChangeReference)+card.Received(rootcardtest.SetManagementKey) != 0 {
				t.Errorf("the card was changed: %+v", card.State())
			}
		})
	}
}
