package app

import (
	"strings"
	"testing"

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
			if err := leader.spare(t.Context(), openpgpapp.Serial(serials["root-a"])); err == nil || !strings.Contains(err.Error(), "holds a key") {
				t.Errorf("spare: %v", err)
			}
			if !card.State().ManagementKeyFactory {
				t.Error("the management key changed")
			}
		})
	}
}
