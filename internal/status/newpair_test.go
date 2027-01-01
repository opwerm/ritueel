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
	return readState(t, b)
}

// readState is the state of the bundle as it is now.
func readState(t *testing.T, b *severaltest.Bundle) *personalstate.State {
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

// The standby C of a replaced key has no work left, so nobody brings its card for a later end: its own end is no finding, near, passed or not stated. That
// of the new standby is one.
func TestTheStandbyOfAReplacedKeyNeedsNoLaterEnd(t *testing.T) {
	at := severaltest.Reborn.AddDate(0, 3, 0)
	for name, end := range map[string]time.Time{"in two months": at.AddDate(0, 2, 0), "in a week": at.AddDate(0, 0, 7), "ended": at.AddDate(0, 0, -3), "none": {}} {
		for _, ended := range [][]string{nil, {"B"}} {
			st := pairState(t, ended...)
			key := func(label string) *personalstate.MainKey {
				return &st.MainKeys[slices.IndexFunc(st.MainKeys, func(k personalstate.MainKey) bool { return k.Label == label })]
			}
			key("C").End, key("C").HasEnd = end, !end.IsZero()
			eq(t, name, otherKeys(t, st, at))
			key("E").End, key("E").HasEnd = end, !end.IsZero()
			if got := otherKeys(t, st, at); len(got) != 1 {
				t.Errorf("%s: the new standby: %q", name, got)
			}
		}
	}
}

// What was settled before the birth of a new pair stays settled: a key that ended long ago is no finding again because the new published key has no
// day-to-day keys yet. The key that the pair replaced is one.
func TestAnEndBeforeTheNewPairIsNoFindingAgain(t *testing.T) {
	at := severaltest.Reborn.AddDate(0, 0, 5)
	days := func(b *severaltest.Bundle, label string) {
		from := severaltest.Born.AddDate(0, 0, 3)
		for i, what := range []string{"sign", "authenticate", "encrypt"} {
			b.Bind(label, what, "day-"+what, from.Add(time.Duration(i)*time.Hour))
		}
	}
	revoked := func(b *severaltest.Bundle) []string {
		t.Helper()
		return slices.DeleteFunc(names(judge(t, Input{State: readState(t, b), Reports: listing()}, at)), func(n string) bool { return !strings.Contains(n, "-key-revoked") })
	}
	for _, c := range []struct {
		name string
		make func(*severaltest.Bundle)
		by   string
		end  string
		want string
	}{
		{"the adopted key", func(b *severaltest.Bundle) { b.Adopt(); b.Birth(); days(b, "B"); b.RevokeKey("A", openpgp.Compromised) }, "B", "B", "critical root former-key-revoked"},
		{"a former key", func(b *severaltest.Bundle) { b.FirstBirth(nil); b.RevokeKey("B", openpgp.Compromised); days(b, "C") }, "C", "C", "critical root former-key-revoked"},
	} {
		b := severaltest.New(t)
		c.make(b)
		eq(t, c.name+", before the pair", revoked(b))
		b.NewPair(severaltest.Pair{First: "D", Second: "E", By: c.by})
		eq(t, c.name+", after the pair", revoked(b))
		b.RevokeKey(c.end, openpgp.Compromised)
		eq(t, c.name+", and the replaced key ended", revoked(b), c.want)
	}
}
