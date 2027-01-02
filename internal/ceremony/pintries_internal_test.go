package ceremony

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/rootcard"
)

// With two tries or more ritueel gives the tries back itself, and says so before the tool of the maker of the card.
func TestTheWayToTheTriesOfAPIN(t *testing.T) {
	for left, want := range map[int]string{-1: "(ykman)", 0: "(ykman)", 1: "(ykman)", 2: "ritueel cards check-pin root-a"} {
		if said := wayToPINTries("root-a", left); !strings.Contains(said, want) {
			t.Errorf("with %d tries: %s", left, said)
		}
	}
}

// The advice to empty a card names one card, as the only one that is plugged in.
func TestTheAdviceToEmptyACardNamesOneCard(t *testing.T) {
	st := rootcard.State{Serial: 12345678, PUK: rootcard.Secret{Factory: rootcard.Yes}}
	for _, left := range []int{0, 1} {
		said := pinCheckRemains("root-a", left, st)
		if strings.Contains(said, "12345678") || !strings.Contains(said, "so that only root-a is plugged in") || !strings.Contains(said, ResetErases) {
			t.Errorf("with %d tries: %s", left, said)
		}
	}
}
