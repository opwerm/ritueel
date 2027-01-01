package personalstate_test

import (
	"path/filepath"
	"slices"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

var npPair = severaltest.Pair{First: "D", Second: "E", By: "B"}

// npFirst is a bundle of a person who had no key before, with B and C, and npReplaced the same after the birth of D and E.
func npFirst(t *testing.T) *severaltest.Bundle {
	t.Helper()
	b := severaltest.New(t)
	b.FirstBirth(nil)
	return b
}

func npReplaced(t *testing.T) *severaltest.Bundle {
	t.Helper()
	b := npFirst(t)
	b.NewPair(npPair)
	return b
}

func npRoles(t *testing.T, b *severaltest.Bundle, want string) {
	t.Helper()
	if got := tkRoles(mkState(t, b)); got != want {
		t.Errorf("roles: %s, want %s", got, want)
	}
}

// A new pair takes the place of the published key at its birth, and every later end leaves the roles that the record says.
func TestWhichKeyIsPublishedAfterANewPair(t *testing.T) {
	const born = "B replaced, C standby, D published active, E standby"
	end := func(labels ...string) func(*severaltest.Bundle) {
		return func(b *severaltest.Bundle) {
			for _, l := range labels {
				b.RevokeKey(l, openpgp.Superseded)
			}
		}
	}
	for name, c := range map[string]struct {
		change func(*severaltest.Bundle)
		roles  string
		due    bool
		left   string
	}{
		"during the overlap":         {end(), born, false, "C"},
		"the old standby is ended":   {end("C"), born, false, ""},
		"the old key is ended":       {end("B"), "B former, C standby, D published active, E standby", false, "C"},
		"both old keys are ended":    {end("B", "C"), "B former, C standby, D published active, E standby", false, ""},
		"the other way round":        {end("C", "B"), "B former, C standby, D published active, E standby", false, ""},
		"the new standby is lost":    {end("E"), born, true, "C"},
		"the new published is lost":  {end("D"), "B replaced, C standby, D former, E published active", true, "C"},
		"the whole new pair is lost": {end("E", "D"), born, false, "C"},
		"a new standby after it": {func(b *severaltest.Bundle) {
			end("D")(b)
			b.NewStandby(severaltest.Standby{Label: "F", By: "E"})
		}, "B replaced, C standby, D former, E published active, F standby", false, "C"},
		"a new standby of D, and B ended": {func(b *severaltest.Bundle) {
			end("E")(b)
			b.NewStandby(severaltest.Standby{Label: "F", By: "D"})
			end("B")(b)
		}, "B former, C standby, D published active, E standby, F standby", false, "C"},
		"a new standby of D takes over": {func(b *severaltest.Bundle) {
			end("E")(b)
			b.NewStandby(severaltest.Standby{Label: "F", By: "D"})
			end("D")(b)
		}, "B replaced, C standby, D former, E standby, F published active", true, "C"},
		"a second replacement": {func(b *severaltest.Bundle) {
			end("B")(b)
			b.NewPair(severaltest.Pair{First: "F", Second: "G", By: "D", Until: "2027-02-28"})
		}, "B former, C standby, D replaced, E standby, F published active, G standby", false, "C E"},
	} {
		t.Run(name, func(t *testing.T) {
			b := npReplaced(t)
			c.change(b)
			st := mkState(t, b)
			left := ""
			for _, k := range st.LeftStandbys() {
				if left != "" {
					left += " "
				}
				left += k.Label
			}
			if got := tkRoles(st); got != c.roles || st.StandbyDue() != c.due || left != c.left {
				t.Errorf("roles: %s, standby due %v, left %q", got, st.StandbyDue(), left)
			}
		})
	}
}

// The overlap of a new pair is the one of its own record, also after D was lost, and the old key may retire after that day
// when every kind of day-to-day key lives under the published one.
func TestTheRetirementOfAReplacedKey(t *testing.T) {
	b := npReplaced(t)
	day := severaltest.Card{Name: "day", Serial: "7000001"}
	at := severaltest.Reborn.Add(time.Hour)
	b.BindCard("D", "sign", "daily", day, false, at)
	b.BindCard("D", "authenticate", "ssh", day, false, at.Add(time.Hour))
	until := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	st := mkState(t, b)
	r, err := st.RetirementAt(until.Add(-time.Second))
	if err != nil || r == nil || r.Label != "B" || r.Under != "D" || r.Over || !r.OverlapEnds.Equal(until) || !slices.Equal(r.Missing, []string{"encrypt"}) {
		t.Fatalf("before the day: %+v %v", r, err)
	}
	b.Make("D", 1, at.Add(2*time.Hour))
	st = mkState(t, b)
	if r, err = st.RetirementAt(until); err != nil || r == nil || !r.Over || len(r.Missing) != 0 || st.Replaced() == nil || st.Replaced().Label != "B" {
		t.Errorf("after the day: %+v %v", r, err)
	}
	if got := st.Published().Delegations; !slices.Equal(got, []string{"delegations/daily", "delegations/ssh"}) {
		t.Errorf("the delegations of D: %v", got)
	}
	b.RevokeKey("D", openpgp.Compromised)
	st = mkState(t, b)
	if r, err = st.RetirementAt(until); err != nil || r == nil || r.Under != "E" || !r.OverlapEnds.Equal(until) || len(r.Missing) != 3 {
		t.Errorf("after D is lost: %+v %v", r, err)
	}
	b.RevokeKey("B", openpgp.Superseded)
	st = mkState(t, b)
	if r, err = st.RetirementAt(until); r != nil || err != nil || st.Replaced() != nil || !st.MainKeys[0].Ended {
		t.Errorf("after B is ended: %+v %v", r, err)
	}
}

// A bundle with an adopted key starts a new pair once that key is ended.
func TestANewPairInABundleWithAnAdoptedKey(t *testing.T) {
	b := sbBorn(t, "A")
	b.NewPair(npPair)
	npRoles(t, b, "A adopted, B replaced, C standby, D published active, E standby")
	st := mkState(t, b)
	if r, err := st.RetirementAt(mkNow); err != nil || r == nil || r.Label != "B" || !r.OverlapEnds.Equal(time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("retirement: %+v %v", r, err)
	}
	if !st.Published().CertifiedAt.IsZero() {
		t.Error("the adopted key did not certify D")
	}
}

// A later standby behind D is certified by D alone (record 0035, rule 10), also when the older standbys are ended: D keeps its place, and the history is
// accepted after each step. B is ended before the steps, after each of them, or never.
func TestTheNewKeyStaysPublishedWithLaterStandbys(t *testing.T) {
	steps := []struct {
		name, standbys string
		due            bool
		change         func(*severaltest.Bundle)
	}{
		{"E is ended", "E standby", true, func(b *severaltest.Bundle) { b.RevokeKey("E", openpgp.Compromised) }},
		{"F is born", "E standby, F standby", false, func(b *severaltest.Bundle) { b.NewStandby(severaltest.Standby{Label: "F", By: "D"}) }},
		{"F is ended", "E standby, F standby", true, func(b *severaltest.Bundle) { b.RevokeKey("F", openpgp.Compromised) }},
		{"G is born", "E standby, F standby, G standby", false, func(b *severaltest.Bundle) { b.NewStandby(severaltest.Standby{Label: "G", By: "D"}) }},
	}
	for ended := -1; ended <= len(steps); ended++ { // B is ended before the step with this number; the last value is never
		name := "B is ended first"
		if ended == len(steps) {
			name = "B is not ended"
		} else if ended >= 0 {
			name = "B is ended after: " + steps[ended].name
		}
		t.Run(name, func(t *testing.T) {
			b := sbBorn(t, "A")
			b.NewPair(npPair)
			old := "B replaced"
			end := func() {
				b.RevokeKey("B", openpgp.Superseded)
				old = "B former"
			}
			check := func(after, standbys string, due bool) {
				t.Helper()
				st := mkState(t, b)
				want := "A adopted, " + old + ", C standby, D published active, " + standbys
				if got := tkRoles(st); got != want || st.StandbyDue() != due {
					t.Errorf("after %s: %s, standby due %v, want %s", after, got, st.StandbyDue(), want)
				}
				if r := st.Replaced(); (r != nil) != (old == "B replaced") || r != nil && r.Label != "B" {
					t.Errorf("after %s the replaced key is %+v", after, r)
				}
			}
			check("the pair", "E standby", false)
			if ended < 0 {
				end()
				check("the end of B", "E standby", false)
			}
			for i, s := range steps {
				s.change(b)
				check(s.name, s.standbys, s.due)
				if i == ended {
					end()
					check(s.name+" and the end of B", s.standbys, s.due)
				}
			}
			vouches := func(name string) int {
				found, err := filepath.Glob(filepath.Join(b.Dir, "trust", "*", "vouches", name))
				if err != nil {
					t.Fatal(err)
				}
				return len(found)
			}
			for _, label := range []string{"F", "G"} {
				if all, byD := vouches("openpgp-"+label+"-by-*"), vouches("openpgp-"+label+"-by-D.pgp"); all == 0 || all != byD {
					t.Errorf("%d vouch files for %s, and %d of them by D", all, label, byD)
				}
			}
		})
	}
}

func TestABirthOfANewPairThatIsRefused(t *testing.T) {
	never := func(b *severaltest.Bundle) { b.NewPair(npPair) }
	for name, c := range map[string]struct {
		start  func(*testing.T) *severaltest.Bundle
		change func(*severaltest.Bundle)
		words  string
	}{
		"certified by the standby": {npFirst, func(b *severaltest.Bundle) { b.NewPair(severaltest.Pair{First: "D", Second: "E", By: "C"}) },
			"is of a standby key that the published key did not vouch for"},
		"the old key did not certify the standby": {npFirst, func(b *severaltest.Bundle) {
			b.NewPair(severaltest.Pair{First: "D", Second: "E", By: "B", Without: true})
		}, "is of a standby key that the published key did not vouch for"},
		"the adopted key is not ended": {func(t *testing.T) *severaltest.Bundle { return sbBorn(t, "") }, func(b *severaltest.Bundle) {
			never(b)
		}, "has no vouch file of the key"},
		"a pair while the last one is not done": {npReplaced, func(b *severaltest.Bundle) {
			b.NewPair(severaltest.Pair{First: "F", Second: "G", By: "D"})
		}, "an earlier published key was not ended before it"},
		"a second pair of the same key": {npReplaced, func(b *severaltest.Bundle) { b.NewPair(severaltest.Pair{First: "F", Second: "G", By: "B"}) },
			"two new pairs of keys replace"},
		"another certificate changed": {npFirst, func(b *severaltest.Bundle) { b.AddSubkey("B", mkNow); never(b) }, "changes the certificate of another key"},
		"a new standby of the old key": {npReplaced, func(b *severaltest.Bundle) { b.NewStandby(severaltest.Standby{Label: "F", By: "B"}) },
			"not certified by the key that was published before it"},
		"only one of the two keys is named": {npFirst, func(b *severaltest.Bundle) {
			b.NewPair(severaltest.Pair{First: "D", Second: "E", By: "B", Edit: func(r *files.Record) { r.Applied, r.OverlapUntil = r.Applied[:1], "" }})
		}, "lists the root.json of each of its keys"},
	} {
		t.Run(name, func(t *testing.T) {
			b := c.start(t)
			c.change(b)
			sbRefused(t, b, c.words)
		})
	}
}

// A birth of a new pair that stopped and was closed changes nothing, and its two slots may hold keys.
func TestAStoppedBirthOfANewPairIsNoState(t *testing.T) {
	b := npFirst(t)
	stopped := npPair
	stopped.Stopped = true
	b.NewPair(stopped)
	npRoles(t, b, "B published active, C standby")
	st := mkState(t, b)
	if f := st.Facts; len(f.HalfBorn) != 2 || !slices.Equal(f.ClosedLabels, []string{"D", "E"}) || st.Replaced() != nil {
		t.Errorf("the facts: %+v %v", f.HalfBorn, f.ClosedLabels)
	}
	b.NewPair(severaltest.Pair{First: "F", Second: "G", By: "B"})
	npRoles(t, b, "B replaced, C standby, F published active, G standby")
}
