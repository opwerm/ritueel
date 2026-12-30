package status

import (
	"context"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

// The bundle of a person who had no key before (record 0027) has no key file: no restore check is due, and no key is to
// retire.
func TestTheFindingsOfABundleWithNoEarlierKey(t *testing.T) {
	at := severaltest.Born.AddDate(0, 1, 0)
	card := severaltest.Card{Name: "day", Serial: "7000001"}
	b := severaltest.New(t)
	b.FirstBirth(nil)
	of := func() *Result {
		t.Helper()
		fsys, err := fsx.OpenFS(b.Dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = fsys.Close() })
		st, err := personalstate.Read(context.Background(), fsys)
		if err != nil {
			t.Fatal(err)
		}
		st.Facts.Cards = map[personalstate.CardID]personalstate.CardSealed{
			{Name: card.Name, Serial: card.Serial}: {Current: &personalstate.SealedCard{Serial: card.Serial, Generation: 1}},
		}
		return judge(t, Input{State: st, Reports: listing()}, at)
	}
	r := of()
	if len(r.Findings) != 0 || slices.Contains(codes(r), InfoNoRestoreCheck) || r.Restore != nil || r.Retirement != nil || r.Due == nil || r.Due.Label != "B" || len(r.Cards) != 0 {
		t.Errorf("after the birth: %q %q %+v", names(r), codes(r), r)
	}
	// more than 13 months later a restore check would be due
	late := at
	at = severaltest.Born.AddDate(1, 6, 0)
	if r = of(); slices.ContainsFunc(names(r), func(n string) bool { return strings.Contains(n, KindDrill) }) {
		t.Errorf("a restore check is asked for: %q", names(r))
	}
	at = severaltest.Born.AddDate(-1, 0, 0)
	if r = of(); !slices.Equal(names(r), []string{"critical root " + NameClockBefore}) || r.Due != nil {
		t.Errorf("a clock before the birth: %q", names(r))
	}
	at = late

	b.Load(card, b.Make("B", 1, at.AddDate(0, 0, -1)))
	if r = of(); len(r.Findings) != 0 || !slices.Equal(r.Cards, []CardKey{{Card: card.Name, Serial: card.Serial}}) || r.Due.Encryption {
		t.Errorf("with an encryption key: %q %+v", names(r), r.Cards)
	}

	b.RevokeKey("B", openpgp.Compromised)
	if r = of(); !slices.Equal(names(r), []string{"critical root " + NameFormerKeyRevoked, "alert root " + NameStandbyDue}) || r.Due.Label != "C" || r.Retirement != nil || len(r.Cards) != 0 {
		t.Errorf("after the takeover: %q %+v", names(r), r.Cards)
	}
}
