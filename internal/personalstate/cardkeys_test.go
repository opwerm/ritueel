package personalstate_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

func ckList(t *testing.T, b *severaltest.Bundle, serial string, now time.Time) ([]personalstate.CardSubkey, error) {
	t.Helper()
	st := mkState(t, b)
	fsys, err := fsx.OpenFS(b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	return st.CardSubkeys(fsys, serial, now)
}

func TestTheSubkeysThatARevocationOfACardNames(t *testing.T) {
	var (
		before  = severaltest.Adopted.Add(time.Hour)
		after   = severaltest.Born.Add(time.Hour)
		dayOld  = severaltest.Card{Name: "day-old", Serial: "7000002"}
		dayNew  = severaltest.Card{Name: "day-new", Serial: "7000001"}
		spare   = severaltest.Card{Name: "spare", Serial: "7000003"}
		stopped = severaltest.Card{Name: "stopped", Serial: "7000004"}
		loaded  = severaltest.Card{Name: "loaded", Serial: "7000005"}
	)
	b := severaltest.New(t)
	b.Adopt()
	old := b.BindCard("A", "authenticate", "ssh", dayOld, false, before)
	b.Birth()
	sign := b.BindCard("B", "sign", "daily-2", dayNew, true, after)
	auth := b.BindCard("B", "authenticate", "ssh-2", dayNew, true, after.Add(time.Hour))
	b.BindCard("B", "sign", "daily-3", spare, false, after.Add(2*time.Hour))
	b.Load(loaded, b.Make("B", 2, after.Add(3*time.Hour)))
	b.StoppedBind("B", "sign", "daily-4", stopped, after.Add(4*time.Hour))

	list := func(serial string) []personalstate.CardSubkey {
		t.Helper()
		out, err := ckList(t, b, serial, mkNow)
		if err != nil {
			t.Fatalf("%s: %v", serial, err)
		}
		return out
	}
	none := func(serial string, now time.Time, want error) {
		t.Helper()
		if out, err := ckList(t, b, serial, now); out != nil || !errors.Is(err, want) {
			t.Errorf("%q: %v %v, want %v", serial, out, err, want)
		}
	}
	st := mkState(t, b)
	a, p := st.Adopted().Fingerprint, st.Published().Fingerprint
	want := []personalstate.CardSubkey{
		{Fingerprint: sign, Capability: "sign", Delegation: "daily-2", Store: "software", Label: "B", Under: p},
		{Fingerprint: auth, Capability: "authenticate", Delegation: "ssh-2", Store: "software", Label: "B", Under: p},
	}
	if got := list("007000001"); !slices.Equal(got, want) {
		t.Errorf("the new card: %+v", got)
	}
	if got := list(dayOld.Serial); !slices.Equal(got, []personalstate.CardSubkey{{Fingerprint: old, Capability: "authenticate", Delegation: "ssh", Store: "software", Label: "A", Under: a}}) {
		t.Errorf("the old card: %+v", got)
	}
	none(stopped.Serial, mkNow, personalstate.ErrNothingToRevoke)
	none(loaded.Serial, mkNow, personalstate.ErrNothingToRevoke)
	none(dayNew.Serial, mkNow.AddDate(3, 0, 0), personalstate.ErrNothingToRevoke) // ended
	none(severaltest.Serial, mkNow, personalstate.ErrRootCard)
	for _, serial := range []string{"7000009", "", "70x"} {
		none(serial, mkNow, personalstate.ErrNoSuchCard)
	}

	// the names stay when a key ends, and a run that stopped bound nothing
	names := st.SubkeyCards()
	if names[old] != "day-old" || names[sign] != "day-new" || names[auth] != "day-new" || len(names) != 4 {
		t.Errorf("the cards of the subkeys: %v", names)
	}
	if got := (&personalstate.State{}).SubkeyCards(); len(got) != 0 {
		t.Errorf("a state with no facts: %v", got)
	}

	b.Revoke("B", mkNow, sign)
	if got := mkState(t, b).SubkeyCards()[sign]; got != "day-new" {
		t.Errorf("after a revocation: %q", got)
	}
	if got := list(dayNew.Serial); !slices.Equal(got, want[1:]) {
		t.Errorf("after one revocation: %+v", got)
	}
	b.Revoke("B", mkNow.Add(time.Hour), auth)
	none(dayNew.Serial, mkNow, personalstate.ErrNothingToRevoke)
}

func TestABindingWithNoRequestsGivesNoList(t *testing.T) {
	b := severaltest.New(t)
	b.Adopt()
	b.NoRequests = true
	b.BindCard("A", "sign", "daily", severaltest.Card{Name: "day", Serial: "7000001"}, false, severaltest.Adopted.Add(time.Hour))
	if _, err := ckList(t, b, "7000001", mkNow); err == nil || !strings.Contains(err.Error(), "holds no requests") {
		t.Errorf("want a refusal: %v", err)
	}
}
