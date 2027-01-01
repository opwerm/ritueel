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

// The advice to empty a card names one card: by its serial number on the command line, and in the app, which shows none, as
// the only one that is plugged in.
func TestTheAdviceToEmptyACardNamesOneCard(t *testing.T) {
	st := rootcard.State{Serial: 12345678, PUK: rootcard.Secret{Factory: rootcard.Yes}}
	for _, left := range []int{0, 1} {
		line, app := pinCheckRemains("root-a", left, st, false), pinCheckRemains("root-a", left, st, true)
		if !strings.Contains(line, "ykman --device 12345678 piv reset") || !strings.Contains(line, ResetErases) {
			t.Errorf("command line: %s", line)
		}
		if strings.Contains(app, "12345678") || !strings.Contains(app, "so that only root-a is plugged in") || !strings.Contains(app, ResetErases) {
			t.Errorf("app: %s", app)
		}
	}
}
