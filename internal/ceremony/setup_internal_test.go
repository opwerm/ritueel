package ceremony

import (
	"errors"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

func TestTheStoppedSetUpsDecideWhatIsDueForASetUp(t *testing.T) {
	sealed := func(gen int64, file string) *personalstate.SealedCard {
		return &personalstate.SealedCard{Path: file, SHA256: file, Serial: "123", Generation: gen}
	}
	for name, c := range map[string]struct {
		want       string
		current    *personalstate.SealedCard
		candidates []*personalstate.SealedCard
		due        bool
		finishes   string
		fault      string
	}{
		"one of the wanted generation": {want: "2", current: sealed(1, "a"), candidates: []*personalstate.SealedCard{sealed(2, "b")}, due: true, finishes: "b"},
		"one of it and a lower one":    {want: "2", candidates: []*personalstate.SealedCard{sealed(1, "a"), sealed(2, "b")}, due: true, finishes: "b"},
		"two of the wanted generation": {want: "1", candidates: []*personalstate.SealedCard{sealed(1, "a"), sealed(1, "b")}, fault: "the card may hold either PIN: raise admin_pin_generation"},
		"only lower ones":              {want: "3", candidates: []*personalstate.SealedCard{sealed(1, "a"), sealed(2, "b")}, due: true},
		"set up, with a lower one":     {want: "2", current: sealed(2, "a"), candidates: []*personalstate.SealedCard{sealed(1, "b")}},
		"below a stopped one":          {want: "1", candidates: []*personalstate.SealedCard{sealed(2, "a")}, fault: "write that number or a higher one"},
		"below the current one":        {want: "1", current: sealed(2, "a"), fault: "write that number or a higher one"},
	} {
		t.Run(name, func(t *testing.T) {
			card, err := wanted.ParseCard("daily", []byte("version: 1\nserial: \"123\"\nkind: day-to-day\napplications: [openpgp]\nadmin_pin_generation: "+c.want+"\n"))
			if err != nil {
				t.Fatal(err)
			}
			due, err := dueCards([]*wanted.Card{card}, func(string, string) (*personalstate.SealedCard, []*personalstate.SealedCard) {
				return c.current, c.candidates
			}, false)
			if c.fault != "" {
				var bad *wanted.Error
				if !errors.As(err, &bad) || !strings.Contains(bad.Msg, c.fault) || due != nil {
					t.Fatalf("%v %v, want a fault with %q", due, err, c.fault)
				}
				return
			}
			if err != nil || (len(due) == 1) != c.due {
				t.Fatalf("%v %v", due, err)
			}
			if !c.due {
				return
			}
			finishes := due[0].finishes
			if (finishes == nil) != (c.finishes == "") || finishes != nil && finishes.Path != c.finishes {
				t.Errorf("finishes %v, want %q", finishes, c.finishes)
			}
		})
	}
}
