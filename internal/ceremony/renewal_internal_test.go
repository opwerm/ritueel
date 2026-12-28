package ceremony

// The renewal of a person's keys: what is due when, the plan, and that the history takes what the plan says. The
// helpers start with pr.

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
	"ritueel.id/ritueel/internal/wanted"
)

const prDaySerial = "7000001"

var prCard = severaltest.Card{Name: "day", Serial: prDaySerial}

// prAt is a time of a day, at ten.
func prAt(year int, month time.Month, day int) time.Time {
	return time.Date(year, month, day, 10, 0, 0, 0, time.UTC)
}

// prBind binds a signing subkey under label for the delegation name, and wants it.
func prBind(w *pbW, label, what, name string, at time.Time) string {
	w.t.Helper()
	fp := w.b.BindCard(label, what, name, prCard, true, at)
	w.dayCard("day", prDaySerial)
	w.write("want/delegations/"+name+".yaml", "version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: "+what+"\ncard: day\ntouch: off\n")
	return fp
}

// prNew is a born bundle with one signing delegation, bound an hour after the birth: it ends 2027-04-01T11:00Z, and
// the certification of the standby an hour before.
func prNew(t *testing.T) *pbW {
	t.Helper()
	w := pbNew(t, nil)
	prBind(w, "B", "sign", "work", severaltest.Born.Add(time.Hour))
	return w
}

func prFind(w *pbW, now time.Time) (*Found, error) {
	w.now = now
	return Find(context.Background(), FindInput{FS: w.fs, Now: func() time.Time { return w.now }})
}

func prMustFind(w *pbW, now time.Time) *Found {
	w.t.Helper()
	found, err := prFind(w, now)
	if err != nil {
		w.t.Fatal(err)
	}
	return found
}

func prPlan(w *pbW, now time.Time) (*PlanOut, *Found) {
	w.t.Helper()
	found := prMustFind(w, now)
	if !found.ShowsRenewal() {
		w.t.Fatalf("no renewal is due at %s: %q", now, found.Notes)
	}
	plan, err := MakeRenewalPlan(found, w.env())
	if err != nil {
		w.t.Fatal(err)
	}
	return plan, found
}

func prObjects(plan *PlanOut) []string {
	var out []string
	for _, item := range plan.Plan.Renewal.Items {
		out = append(out, item.Object)
	}
	return out
}

func prClean(t *testing.T, w *pbW) {
	t.Helper()
	report, err := history.Inspect(context.Background(), w.fs)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Report.Clean() {
		t.Fatalf("check history is not clean: %v", report.Report.Reasons())
	}
}

func TestARenewalIsDueFourMonthsBeforeAnEnd(t *testing.T) {
	w := prNew(t)
	// the certification of the standby ends first, 2027-04-01T10:00:00Z
	opens := prAt(2026, time.December, 1)
	if found := prMustFind(w, opens.Add(-time.Second)); found.RenewalDue() {
		t.Error("due a second before the window")
	}
	for _, now := range []time.Time{opens, opens.Add(time.Second)} {
		plan, _ := prPlan(w, now)
		want := []string{"delegations/work", "vouches/" + prVouch(t, plan)}
		if got := prObjects(plan); !slices.Equal(got, want) {
			t.Errorf("at %s: %v, want %v", now, got, want)
		}
	}
}

// prVouch is the name of the vouch file that the plan renews.
func prVouch(t *testing.T, plan *PlanOut) string {
	t.Helper()
	for _, o := range prObjects(plan) {
		if name, ok := strings.CutPrefix(o, "vouches/"); ok {
			return name
		}
	}
	t.Fatalf("no vouch file in %v", prObjects(plan))
	return ""
}

func TestWhatEndsWithinSixMonthsGoesAlong(t *testing.T) {
	opens := prAt(2026, time.December, 1)
	// bound at prAt(2026, May, 1), a subkey ends 2027-06-01T10:00:00Z: six months after the window opens, to the second
	for _, c := range []struct {
		bound time.Time
		along bool
	}{
		{prAt(2026, time.May, 1).Add(-time.Second), true},
		{prAt(2026, time.May, 1), true},
		{prAt(2026, time.May, 1).Add(time.Second), false},
	} {
		w := prNew(t)
		prBind(w, "B", "authenticate", "login", c.bound)
		plan, _ := prPlan(w, opens)
		if got := slices.Contains(prObjects(plan), "delegations/login"); got != c.along {
			t.Errorf("bound %s: renewed %v, want %v", c.bound, got, c.along)
		}
	}
}

// What a plan says, signed with the test keys by the code of renew.go and written as a record, is clean for check
// history: the first renewal, a second one, one that extends the key itself and one after the ends have passed.
func TestTheHistoryTakesWhatARenewalPlanSays(t *testing.T) {
	w := prNew(t)
	prBind(w, "B", "authenticate", "login", severaltest.Born.Add(2*time.Hour))
	w.b.Make("B", 1, severaltest.Born.Add(3*time.Hour))
	w.root(1)
	prClean(t, w)

	for i, c := range []struct {
		now      time.Time
		extended bool
	}{
		{prAt(2026, time.December, 15), false},
		{prAt(2027, time.October, 1), false},
		{prAt(2028, time.August, 1), true}, // a new binding would outlive the key
	} {
		plan, found := prPlan(w, c.now)
		objects := prObjects(plan)
		for _, want := range []string{"delegations/login", "delegations/work", "openpgp/encryption", "vouches/" + prVouch(t, plan)} {
			if !slices.Contains(objects, want) {
				t.Errorf("renewal %d: no %s in %v", i+1, want, objects)
			}
		}
		if got := objects[0] == "roots/B"; got != c.extended {
			t.Errorf("renewal %d: the key extended %v, want %v", i+1, got, c.extended)
		}
		again, err := MakeRenewalPlan(found, w.env())
		if err != nil || !bytes.Equal(again.JSON, plan.JSON) || !bytes.Equal(prMustPlan(w, c.now).JSON, plan.JSON) {
			t.Errorf("renewal %d: the same time does not give the same plan: %v", i+1, err)
		}
		w.b.RunRenewalPlan(plan.JSON)
		prClean(t, w)
		if after := prMustFind(w, c.now.Add(time.Minute)); after.RenewalDue() {
			t.Errorf("renewal %d: still due after it", i+1)
		}
	}
}

func prMustPlan(w *pbW, now time.Time) *PlanOut {
	w.t.Helper()
	plan, _ := prPlan(w, now)
	return plan
}

// An end that has passed is renewed too: a later signature makes the subkey and the encryption key valid again. So is
// the published key itself; a standby that has ended cannot be certified and is left out.
func TestAnEndThatHasPassedIsRenewed(t *testing.T) {
	t.Run("bindings", func(t *testing.T) {
		w := prNew(t)
		w.b.Make("B", 1, severaltest.Born.Add(3*time.Hour))
		w.root(1)
		now := prAt(2027, time.May, 1)
		// an ended encryption key is not refused: apply renews it
		plan, found := prPlan(w, now)
		if !found.Renews() {
			t.Errorf("apply does not renew: %v, %q", found.Applies, found.Notes)
		}
		if !slices.Contains(prObjects(plan), "openpgp/encryption") {
			t.Errorf("the ended encryption key is not renewed: %v", prObjects(plan))
		}
		w.b.RunRenewalPlan(plan.JSON)
		prClean(t, w)
	})
	t.Run("the published key", func(t *testing.T) {
		w := prNew(t)
		plan, _ := prPlan(w, prAt(2029, time.February, 1))
		if got := prObjects(plan); !slices.Equal(got, []string{"roots/B", "delegations/work"}) {
			t.Errorf("%v", got)
		}
		if left := strings.Join(plan.Words(), "\n"); !strings.Contains(left, ReasonRenewalStandbyEnded) {
			t.Errorf("the standby that has ended is not named: %s", left)
		}
		w.b.RunRenewalPlan(plan.JSON)
		prClean(t, w)
	})
}

func TestARenewalAfterATakeover(t *testing.T) {
	w := pbTakeover(t, nil)
	w.takenOver(0, pbEntryCNow)
	prBind(w, "C", "sign", "work", severaltest.Born.AddDate(0, 2, 0))
	plan, _ := prPlan(w, prAt(2027, time.March, 1))
	if got := prObjects(plan); !slices.Equal(got, []string{"delegations/work"}) || plan.Plan.Root.Label != "C" {
		t.Errorf("%v under %s", got, plan.Plan.Root.Label)
	}
	w.b.RunRenewalPlan(plan.JSON)
	prClean(t, w)
}

// What the wanted files hold no more is left out with its code, and nothing else is refused for it.
func TestARenewalLeavesOutWhatIsNotWanted(t *testing.T) {
	now := prAt(2026, time.December, 15)
	w := prNew(t)
	w.b.Make("B", 1, severaltest.Born.Add(3*time.Hour))
	w.root(0)
	w.write("want/delegations/work.yaml", "version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: authenticate\ncard: day\ntouch: off\n")
	plan, _ := prPlan(w, now)
	if got := prObjects(plan); len(got) != 1 || !strings.HasPrefix(got[0], "vouches/") {
		t.Errorf("%v", got)
	}
	pbHas(t, strings.Join(plan.Words(), "\n"), ReasonRenewalNotWanted, ReasonRenewalEncryptionOff)
}

func TestWhyABindingIsNotRenewed(t *testing.T) {
	key := &personalstate.State{LostCards: []string{prDaySerial}}
	for code, records := range map[string][]personalstate.BoundFor{
		ReasonRenewalNotRecorded: nil,
		ReasonLostCard:           {{Delegation: "work", Card: true, CardSerial: prDaySerial}},
		ReasonRenewalNotWanted:   {{Delegation: "work", Card: true, CardSerial: "7000002"}},
	} {
		thing := renewalThing{key: "F"}
		renewalDelegation(&thing, records, "sign", true, key, personalFiles{delegations: []*wanted.Delegation{}})
		if thing.code != code {
			t.Errorf("%q, want %q", thing.code, code)
		}
	}
}

// A subkey that was made elsewhere needs a new request (record 0007, rule 19), also when its delegation names a card: it
// is left out, holds no other renewal up, and alone makes nothing due.
func TestASubkeyMadeElsewhereNeedsARequest(t *testing.T) {
	w := prNew(t)
	w.b.BindCard("B", "authenticate", "elsewhere", prCard, false, severaltest.Born.Add(2*time.Hour))
	w.write("want/delegations/elsewhere.yaml", "version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: authenticate\ncard: day\ntouch: off\n")
	w.b.Make("B", 1, severaltest.Born.Add(3*time.Hour))
	w.root(1)

	plan, found := prPlan(w, prAt(2026, time.December, 15))
	want := []string{"delegations/work", "openpgp/encryption", "vouches/" + prVouch(t, plan)}
	if got := prObjects(plan); !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
	says := []string{"delegations/elsewhere is not renewed (" + ReasonRenewalRequestNeeded + ")", "has to send a new request"}
	pbHas(t, strings.Join(found.Notes, "\n"), says...)
	pbHas(t, strings.Join(plan.Words(), "\n"), ReasonRenewalRequestNeeded)
	w.b.RunRenewalPlan(plan.JSON)
	prClean(t, w)

	// now only the foreign subkey ends soon
	after := prMustFind(w, prAt(2026, time.December, 16))
	if after.RenewalDue() || after.Renews() {
		t.Error("a subkey that cannot be renewed makes a renewal due")
	}
	pbHas(t, strings.Join(after.Notes, "\n"), says...)
}

func TestASubkeyOfTheAdoptedKeyIsNotRenewedHere(t *testing.T) {
	now := prAt(2027, time.January, 1)
	found := &Found{Key: &personalstate.State{Subkeys: []personalstate.Subkey{{Fingerprint: "F", HasEnd: true, End: now.AddDate(0, 1, 0)}}}}
	if err := noteNotOnCard(found, map[string][]personalstate.BoundFor{"F": {{Delegation: "work"}}}, now); err != nil {
		t.Fatal(err)
	}
	pbHas(t, strings.Join(found.Notes, "\n"), ReasonRenewalNotOnCard)
}

func TestARenewalIsRefused(t *testing.T) {
	t.Run("a clock behind the newest certification", func(t *testing.T) {
		w := prNew(t)
		found := prMustFind(w, prAt(2026, time.December, 15))
		w.now = severaltest.Born.Add(-time.Hour)
		_, err := MakeRenewalPlan(found, w.env())
		pbRefused(t, err, ReasonTimeBeforeKey, "clock")
	})
	t.Run("a revoked published key with no takeover in the wanted files", func(t *testing.T) {
		w := prNew(t)
		w.b.RevokeKey("B", openpgp.Compromised)
		if found, err := prFind(w, prAt(2026, time.December, 15)); err == nil {
			t.Errorf("applies %v", found.Applies)
		}
	})
}

// A step that needs no root card goes before a due renewal while every end is more than a month away; from then on the
// renewal goes first.
func TestACardStepGoesBeforeARenewalUntilAMonthBeforeAnEnd(t *testing.T) {
	w := prNew(t)
	w.write("want/delegations/second.yaml", "version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: authenticate\ncard: day\ntouch: off\n")
	// the certification of the standby ends first, 2027-04-01T10:00:00Z, and the step here is the secret of the day card
	last := prAt(2027, time.March, 1)
	for _, now := range []time.Time{prAt(2026, time.December, 15), last.Add(-time.Second)} {
		found := prMustFind(w, now)
		if !found.ShowsRenewal() || found.Renews() || found.Nothing() {
			t.Fatalf("at %s: shows %v, renews %v, applies %v", now, found.ShowsRenewal(), found.Renews(), found.Applies)
		}
		pbHas(t, strings.Join(found.Notes, "\n"), renewalWaitsCard)
	}
	for _, now := range []time.Time{last, prAt(2027, time.May, 1)} {
		found := prMustFind(w, now)
		if !found.Renews() || len(found.Applies) != 0 || found.Nothing() {
			t.Fatalf("at %s: renews %v, applies %v", now, found.Renews(), found.Applies)
		}
		pbHas(t, strings.Join(found.Notes, "\n"), renewalFirst)
	}
}

// A new subkey waits behind a due renewal, and is what apply does once the renewal is done.
func TestANewSubkeyWaitsForTheRenewal(t *testing.T) {
	found := &Found{renewal: &dueRenewal{due: true}, binds: []bindWanted{{}}, Applies: []Change{{}}}
	renewalGoesFirst(found, false)
	if !found.Renews() || found.binds != nil || len(found.Applies) != 0 {
		t.Errorf("renews %v, binds %v, applies %v", found.Renews(), found.binds, found.Applies)
	}
	pbHas(t, strings.Join(found.Notes, "\n"), renewalFirst)
	found = &Found{renewal: &dueRenewal{due: true}, mainKeys: &dueMainKeys{}}
	renewalGoesFirst(found, true)
	if found.Renews() || found.mainKeys == nil {
		t.Error("the renewal took the place of the birth of a standby")
	}
	pbHas(t, strings.Join(found.Notes, "\n"), renewalWaitsBirth)
}

func FuzzReadRenewalPlan(f *testing.F) {
	golden := []byte(prGolden)
	f.Add(golden)
	f.Add(golden[:len(golden)/2])
	f.Add([]byte(strings.Replace(prGolden, `"touches":1`, `"touches":2`, 1)))
	f.Add([]byte(strings.Replace(prGolden, `"renewal":{`, `"renewal":{"x":1,`, 1)))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := ReadPlanOut(data)
		if err != nil {
			if p != nil {
				t.Fatalf("an error with a plan: %v", err)
			}
			return
		}
		if !bytes.Equal(p.JSON, data) {
			t.Fatal("an accepted plan is not its own bytes")
		}
		p.Words()
	})
}

// prGolden is a plan with the shape of a renewal of one binding, for the seeds.
var prGolden = `{"applies":[{"change":"renew","object":"delegations/work"}],"base_sequence":2,"ceremony":"20261215T100000Z-apply",` +
	`"ceremony_time":"2026-12-15T10:00:00Z","command":"apply","last_record_sha256":"` + strings.Repeat("d", 64) + `",` +
	`"made_at":"2026-12-15T10:00:00Z","renewal":{"items":[{"ends":"2028-01-15T10:00:00Z","ends_before":"2027-04-01T11:00:00Z",` +
	`"key":"` + strings.Repeat("a", 40) + `","object":"delegations/work"}],"previous_set":"trust/2-3fa9c1d2","writes":["trust/3-*/a.pgp"]},` +
	`"ritueel":{"os_arch":"linux/amd64","sha256":"` + strings.Repeat("e", 64) + `","version":"v1"},` +
	`"root":{"copyable":false,"label":"B","openpgp":"` + strings.Repeat("b", 40) + `","store":"piv"},` +
	`"signatures":[{"key":"` + strings.Repeat("b", 40) + `","kind":"subkey-binding","n":1,"not_after":"2028-01-15T10:00:00Z",` +
	`"not_before":"2026-12-15T10:00:00Z","sig_type":24,"subject":"delegations/work","tbs_sha256":"` + strings.Repeat("c", 64) + `"}],` +
	`"touches":1,"trust_sequence":3,"version":1,"wanted":[{"path":"want/roots/openpgp.yaml","sha256":"` + strings.Repeat("f", 64) + `"}]}`
