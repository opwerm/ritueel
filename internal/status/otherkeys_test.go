package status

import (
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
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

// A key that revoke ended, on a day before the recorded one too, is no finding once sign, authenticate and encrypt are live under the published key:
// the person gave another day, or the key was stolen. Until then it stays one, critical for a stolen key.
func TestAnAdoptedKeyThatRevokeEndedIsNoFindingOnceNothingIsMissing(t *testing.T) {
	early := severaltest.Born.AddDate(0, 1, 0)
	for _, c := range []struct {
		name, reason string
		replaced     bool
		want         []string
	}{
		{"superseded", "superseded", true, nil},
		{"superseded with something missing", "superseded", false, []string{"alert root adopted-key-revoked"}},
		{"compromised", "compromised", true, nil},
		{"compromised with something missing", "compromised", false, []string{"critical root adopted-key-revoked"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, st, _ := bornState(t)
			if c.replaced {
				st.MainKeys[1].Subkeys = []personalstate.Subkey{{Capabilities: []string{"sign", "authenticate", "encrypt"}, Created: severaltest.Born}}
			}
			st.MainKeys[0].Revoked, st.MainKeys[0].Reason, st.MainKeys[0].Ended = true, c.reason, true
			eq(t, "findings", otherKeys(t, st, early), c.want...)
			// a clock before the adoption cannot tell what is live: the finding stays
			if got := otherKeys(t, st, severaltest.Adopted.AddDate(-1, 0, 0)); len(got) != 1 {
				t.Errorf("the clock before the adoption: %q", got)
			}
		})
	}
}

// The yearly restore check of the key directory is due for an adopted key that still signs, and for one that is revoked with no record of revoke. Once
// revoke ended the key, status asks for it no more: not when it is old, missing or not passed, and not with the information that none counts yet. A
// report that counts stays a fact.
func TestNoRestoreCheckIsDueForAKeyThatRevokeEnded(t *testing.T) {
	at := severaltest.Born.AddDate(3, 0, 0)
	_, st, _ := bornState(t)
	rep := func(finished time.Time, outcome string) *files.RestoreReport {
		return &files.RestoreReport{FinishedAt: finished.UTC().Format(time.RFC3339), Fingerprint: st.Adopted().Fingerprint, LastRecordSHA256: st.Last, Outcome: outcome}
	}
	old := rep(severaltest.Born.Add(time.Hour), files.ReportPassed)
	for _, c := range []struct {
		name    string
		reports []*files.RestoreReport
		at      time.Time
		asks    []string // of a key that revoke did not end
		fact    bool
	}{
		{"none yet", nil, severaltest.Born.Add(time.Hour), []string{InfoNoRestoreCheck}, false},
		{"none", nil, at, []string{NameDrillMissing}, false},
		{"an old one", []*files.RestoreReport{old}, at, []string{NameDrillOld}, true},
		{"one that did not pass", []*files.RestoreReport{old, rep(severaltest.Born.Add(2*time.Hour), files.ReportFailed)}, severaltest.Born.Add(3 * time.Hour), []string{NameDrillFailed}, true},
	} {
		for name, k := range map[string]struct {
			revoked, ended bool
			reason         string
		}{
			"signs": {}, "revoked with no record": {revoked: true, reason: "compromised"},
			"ended as compromised": {true, true, "compromised"}, "ended as superseded": {true, true, "superseded"},
		} {
			a := &st.MainKeys[0]
			a.Revoked, a.Ended, a.Reason = k.revoked, k.ended, k.reason
			r := judge(t, Input{State: st, Reports: listing(c.reports...)}, c.at)
			var got []string
			for _, f := range r.Findings {
				if f.Kind == KindDrill {
					got = append(got, f.Name)
				}
			}
			if slices.Contains(codes(r), InfoNoRestoreCheck) {
				got = append(got, InfoNoRestoreCheck)
			}
			want := c.asks
			if k.ended {
				want = nil
			}
			eq(t, c.name+", "+name, got, want...)
			if (r.Restore != nil) != c.fact {
				t.Errorf("%s, %s: the fact is %+v", c.name, name, r.Restore)
			}
		}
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
