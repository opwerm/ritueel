package status

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

// pairState is the state of a bundle in which D and E replaced B and C (record 0035), with B or C ended or not.
func pairState(t *testing.T, ended ...string) *personalstate.State {
	t.Helper()
	b := severaltest.New(t)
	b.FirstBirth(nil)
	b.NewPair(severaltest.Pair{First: "D", Second: "E", By: "B"})
	for _, label := range ended {
		b.RevokeKey(label, openpgp.Superseded)
	}
	fsys, err := fsx.OpenFS(b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	st, err := personalstate.Read(context.Background(), fsys)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// The key that a new pair replaces has findings of its own end, and they name it as such.
func TestTheEndOfAReplacedKeyIsAFinding(t *testing.T) {
	at := severaltest.Reborn.AddDate(0, 1, 0)
	for _, c := range []struct {
		name   string
		end    time.Time
		hasEnd bool
		want   []string
	}{
		{"far", at.AddDate(1, 0, 0), true, nil},
		{"in six months", at.AddDate(0, 5, 0), true, []string{"notice root replaced-key-ends"}},
		{"ended", at.AddDate(0, 0, -1), true, []string{"critical root replaced-key-ended"}},
		{"without an end", time.Time{}, false, []string{"critical root replaced-key-has-no-end"}},
	} {
		st := pairState(t)
		k := st.Replaced()
		k.End, k.HasEnd = c.end, c.hasEnd
		got := slices.DeleteFunc(names(judge(t, Input{State: st, Reports: listing()}, at)), func(n string) bool { return !strings.Contains(n, "replaced-key-") })
		eq(t, c.name, got, c.want...)
	}
}

// Nothing forces the end of the standby of a replaced key, and its end leaves no finding: the new published key has a standby of its own.
func TestTheStandbyOfAReplacedKeyIsNoFindingWhenItIsEnded(t *testing.T) {
	at := severaltest.Reborn.AddDate(0, 3, 0)
	for name, ended := range map[string][]string{"none ended": nil, "B": {"B"}, "B and C": {"B", "C"}, "C first": {"C"}} {
		st := pairState(t, ended...)
		eq(t, name, otherKeys(t, st, at))
		if r := judge(t, Input{State: st, Reports: listing()}, at); slices.Contains(names(r), "alert root standby-due") {
			t.Errorf("%s: a standby is due", name)
		}
	}
	// the standby of the new pair is another matter
	eq(t, "E", otherKeys(t, pairState(t, "E"), at), "alert root standby-key-revoked")
}
