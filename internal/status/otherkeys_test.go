package status

import (
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

// otherKeys are the findings of the main keys that are not the active one.
func otherKeys(t *testing.T, st *personalstate.State, at time.Time) []string {
	t.Helper()
	return slices.DeleteFunc(names(judge(t, Input{State: st, Reports: listing()}, at)), func(n string) bool {
		return !strings.Contains(n, "adopted-key-") && !strings.Contains(n, "standby-key-")
	})
}

func TestARevokedKeyThatIsNotTheActiveOneIsAFinding(t *testing.T) {
	early, late := severaltest.Born.AddDate(0, 1, 0), severaltest.Born.AddDate(0, 7, 0)
	before := severaltest.Adopted.AddDate(-1, 0, 0)
	for _, c := range []struct {
		name, reason string
		key          int // in MainKeys: 0 is A, 2 is C
		at           time.Time
		replaced     bool
		want         string
	}{
		{"compromised", "compromised", 0, late, true, "critical root adopted-key-revoked"},
		{"superseded in the overlap", "superseded", 0, early, true, "alert root adopted-key-revoked"},
		{"superseded with something missing", "superseded", 0, late, false, "alert root adopted-key-revoked"},
		{"superseded and replaced", "superseded", 0, late, true, ""},
		{"retired in the overlap", "retired", 0, early, true, "alert root adopted-key-revoked"},
		{"retired and replaced", "retired", 0, late, true, ""},
		{"no reason", "no reason given", 0, late, true, "alert root adopted-key-revoked"},
		{"another reason", "another reason", 0, late, true, "alert root adopted-key-revoked"},
		{"the clock before the adoption", "superseded", 0, before, true, "alert root adopted-key-revoked"},
		{"a standby", "superseded", 2, late, true, "alert root standby-key-revoked"},
		{"a compromised standby", "compromised", 2, late, true, "alert root standby-key-revoked"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, st, _ := bornState(t)
			if c.replaced {
				st.MainKeys[1].Subkeys = []personalstate.Subkey{{Capabilities: []string{"sign", "authenticate", "encrypt"}, Created: severaltest.Born}}
			}
			k := &st.MainKeys[c.key]
			// an end that has passed: a revoked key has no finding of its end
			k.Revoked, k.Reason, k.End = true, c.reason, severaltest.Born
			var want []string
			if c.want != "" {
				want = []string{c.want}
			}
			eq(t, "findings", otherKeys(t, st, c.at), want...)
		})
	}
}

func TestTheEndOfAKeyThatIsNotTheActiveOneIsAFinding(t *testing.T) {
	at := severaltest.Born.AddDate(0, 1, 0)
	for _, c := range []struct {
		name   string
		key    int
		end    time.Time
		hasEnd bool
		want   string
	}{
		{"far", 0, at.AddDate(1, 0, 0), true, ""},
		{"adopted in six months", 0, at.AddDate(0, 5, 0), true, "notice root adopted-key-ends"},
		{"adopted in three months", 0, at.AddDate(0, 2, 0), true, "alert root adopted-key-ends"},
		{"adopted in thirty days", 0, at.AddDate(0, 0, 20), true, "critical root adopted-key-ends"},
		{"adopted ended", 0, at.AddDate(0, 0, -1), true, "critical root adopted-key-ended"},
		{"adopted without an end", 0, time.Time{}, false, "critical root adopted-key-has-no-end"},
		{"standby in six months", 2, at.AddDate(0, 5, 0), true, "notice root standby-key-ends"},
		{"standby ended", 2, at, true, "critical root standby-key-ended"},
		{"standby without an end", 2, time.Time{}, false, "critical root standby-key-has-no-end"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, st, _ := bornState(t)
			st.MainKeys[c.key].End, st.MainKeys[c.key].HasEnd = c.end, c.hasEnd
			var want []string
			if c.want != "" {
				want = []string{c.want}
			}
			eq(t, "findings", otherKeys(t, st, at), want...)
		})
	}
}
