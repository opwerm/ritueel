package status

import (
	"slices"
	"testing"

	"ritueel.id/ritueel/internal/personalstate"
)

// The closed set-ups of cards that wait are facts and no findings, and an open attempt of a set-up names its card.
func TestSetUpsOfCardsThatWait(t *testing.T) {
	sealed := func(gen int64) *personalstate.SealedCard { return &personalstate.SealedCard{Generation: gen} }
	st := stateEnding(now.AddDate(3, 0, 0))
	st.Facts = &personalstate.Facts{Cards: map[personalstate.CardID]personalstate.CardSealed{
		{Name: "daily", Serial: "1"}: {Candidates: []*personalstate.SealedCard{sealed(1), sealed(2)}},
		{Name: "both", Serial: "2"}:  {Candidates: []*personalstate.SealedCard{sealed(2), sealed(2)}},
		{Name: "done", Serial: "3"}:  {Current: sealed(1)},
	}}
	st.Unfinished = []string{"a", "b"}
	r := judge(t, Input{State: st, Setups: map[string]string{"b": "daily"}}, now)
	want := []Waiting{{Card: "both", Serial: "2", Two: true}, {Card: "daily", Serial: "1"}}
	if !slices.Equal(r.Waiting, want) {
		t.Errorf("waiting %+v", r.Waiting)
	}
	cards := map[string]string{}
	for _, f := range r.Findings {
		if f.Kind == KindAttempt {
			cards[f.Name] = f.SetupCard
		}
	}
	if cards["a"] != "" || cards["b"] != "daily" {
		t.Errorf("cards of the attempts %v", cards)
	}
	if st.Facts = nil; judge(t, Input{State: st}, now).Waiting != nil {
		t.Error("waiting with no facts")
	}
}
