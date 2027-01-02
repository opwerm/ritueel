//go:build linux

package app

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/trustset"
)

// An end of a key that stopped between its new files and its record, and the plan of it ended too. Nothing says then by itself
// that the end stands half done, so the pages must. The tests that end the program hear every writer, so they do not run beside
// others.

// halfEndedRoot are the facts of a root on two cards, where the end of key A stopped. The files can be those of an end for each of
// the reasons.
func halfEndedRoot(reasons ...openpgp.Reason) *Facts {
	return &Facts{Company: &ceremony.CompanyState{Keys: []ceremony.CompanyStateKey{{Label: "A", Card: "root-a"}, {Label: "B", Card: "root-b"}}},
		HalfEnded: &ceremony.StoppedRevoke{Label: "A", Set: "trust/2-ab", Reasons: reasons}}
}

func TestThePageThatFinishesAnEnd(t *testing.T) {
	t.Parallel()
	gone := func(reason openpgp.Reason) *ceremony.StoppedRevoke {
		return &ceremony.StoppedRevoke{Label: "A", Reasons: []openpgp.Reason{reason}}
	}
	either := halfEndedRoot(openpgp.Compromised, openpgp.Superseded)
	for name, one := range map[string]struct {
		f       *Facts
		besides bool
		page    string
		say     []string
	}{
		"a root key, for a reason that nobody knows": {either, false, finishLost, []string{"under “Left to do”", "do not say why", whatStolenMeans, whatReplacedMeans}},
		"the same, beside a main key that signs":     {either, true, finishStolen, []string{"under “Left to do”", "do not say why", whatStolenMeans, whatReplacedMeans}},
		"a lost root key":                            {halfEndedRoot(openpgp.Compromised), false, finishLost, []string{"It ends as lost or stolen."}},
		"the same beside a main key that signs":      {halfEndedRoot(openpgp.Compromised), true, finishStolen, []string{"It ends as lost or stolen."}},
		"a root key that was replaced":               {halfEndedRoot(openpgp.Superseded), true, finishEnd, []string{"because another key took its place"}},
		"a stolen key from before":                   {&Facts{Brought: &BroughtKey{Label: "A"}, HalfEnded: gone(openpgp.Compromised)}, false, finishStolen, []string{"as stolen, from the page of your old key"}},
		"a key from before, in good order":           {&Facts{Brought: &BroughtKey{Label: "A"}, HalfEnded: gone(openpgp.Superseded)}, false, finishEnd, []string{"from the page of your old key"}},
		"a main key on a card":                       {&Facts{Labels: map[string]string{"A": "root-a"}, HalfEnded: gone(openpgp.Compromised)}, false, finishLost, []string{"from the page of root-a"}},
		"a main key on a card that was replaced": {&Facts{Labels: map[string]string{"A": "root-a"}, HalfEnded: gone(openpgp.Superseded)}, false, finishElsewhere,
			[]string{"ritueel revoke A --reason superseded --material FILE"}},
		"a key that is on no card any more": {&Facts{HalfEnded: gone(openpgp.Compromised)}, false, finishElsewhere,
			[]string{"ritueel revoke A --reason compromised --material FILE", "the folder of your keys as --dir"}},
	} {
		if got := one.f.finishesEnd(one.besides); got != one.page {
			t.Errorf("%s: the page %q, not %q", name, got, one.page)
		}
		why := one.f.endFirst()
		for _, say := range append(one.say, newerCopy) {
			if !strings.Contains(why, say) {
				t.Errorf("%s: %q does not say %q", name, why, say)
			}
		}
	}
	if (&Facts{}).endFirst() != "" {
		t.Error("an end is wanted where none stopped")
	}
}

// endThePlan ends the plan and starts the program again.
func (r *rig) endThePlan() []string {
	r.t.Helper()
	if err := r.do(`{"do":"end-plan"}`); err != nil {
		r.t.Fatal(err)
	}
	v := r.walk(func(v View) bool { return v.Goal == nil })
	if v.Just == nil || v.Just.Ended == nil {
		r.t.Fatalf("the plan is not ended: %s", asJSON(r.t, v))
	}
	r.stop()
	r.start()
	r.mu.Lock()
	r.faults = nil // what the end of the program itself reported
	r.mu.Unlock()
	return v.Just.Ended.Notes
}

// stoppedLine is the line of "Left to do" about an end that stopped.
func stoppedLine(v View) *Left {
	if i := slices.IndexFunc(v.Left, func(l Left) bool { return l.Kind == leftEndStopped }); i >= 0 {
		return &v.Left[i]
	}
	return nil
}

func (r *rig) refusesAll(wishes map[string]string, say ...string) {
	r.t.Helper()
	for name, wish := range wishes {
		p := r.preview(wish)
		if p.CanStart {
			r.t.Errorf("%s can start", name)
		}
		for _, want := range say {
			if !strings.Contains(p.Why, want) {
				r.t.Errorf("%s: %q does not say %q", name, p.Why, want)
			}
		}
	}
}

func TestAnEndOfARootKeyThatStoppedIsShownAfterItsPlanIsEnded(t *testing.T) {
	r, _ := aRoot(t)
	r.newRootCard("root-c")
	r.wish(r.lostRoot("root-a"))
	r.unplug("root-a")
	happened := r.strandAtTheNextSet()
	r.walk(func(View) bool { return happened() && r.crash.Load() == nil })
	notes := strings.Join(r.endThePlan(), " ")
	if !strings.Contains(notes, halfDone) || strings.Contains(notes, "still on the list") {
		t.Errorf("the end of the plan says %q", notes)
	}

	_, v := r.view(0)
	line := stoppedLine(v)
	if line == nil || line.Card != "root-a" || line.Why != finishLost || line.On != r.idOf("root-a") || !strings.HasSuffix(line.Key, rootKeyEnd) || !line.Either {
		t.Fatalf("left to do: %+v", v.Left)
	}
	holdView(t, "root-end-stopped", v)
	for _, c := range v.Cards {
		if (c.Name == "root-a" || c.Name == "root-b") && (c.Good || c.State == upToDate || !strings.Contains(c.State, "stopped half way")) {
			t.Errorf("%s: %s", c.Name, c.State)
		}
	}
	if g := v.Owners[0].Groups[0]; g.State == "Made." || !strings.Contains(g.About, "stopped half way") {
		t.Errorf("the root: %q, %q", g.State, g.About)
	}
	r.refusesAll(map[string]string{"the loss of the other card": r.lostRoot("root-b"), "a new key": r.rootWishOf("replace", "root-b"),
		"the end of the other key": r.endOf("root-b")}, "The end of the key on root-a stopped half way", "under “Left to do”", whatStolenMeans, whatReplacedMeans)
	if p := r.signPlan(wishToSign); p.CanStart || !strings.Contains(p.Why, "stopped half way") {
		t.Errorf("the root signs: %+v", p)
	}
	if n := len(r.glob("history/*-revoke/record.json")); n != 0 {
		t.Fatalf("the window finished the end by itself: %d records", n)
	}

	// the same end goes on, and asks for the yes
	asked := len(r.person.asked)
	r.wish(r.lostRoot("root-a"))
	r.goesOn()
	if n := len(r.glob("history/*-revoke/record.json")); n != 1 || len(r.person.asked) == asked {
		t.Errorf("%d records of the end; asked %q", n, r.person.asked[asked:])
	}
	if f := r.rootFacts(); f.rootKey("root-a") != nil || f.rootKey("root-c") == nil {
		t.Errorf("the root keys: %+v; said %q", f.Company.Keys, r.person.said)
	}
	if _, v := r.view(0); stoppedLine(v) != nil {
		t.Errorf("left to do: %+v", v.Left)
	}
	r.readsAndRests()
}

func TestAnEndOfTheOldKeyThatStoppedIsShownAfterItsPlanIsEnded(t *testing.T) {
	r, folder := strandedRevocation(t)
	notes := strings.Join(r.endThePlan(), " ")
	if !strings.Contains(notes, halfDone) || strings.Contains(notes, "No key is ended. Your old key is still valid.") {
		t.Errorf("the end of the plan says %q", notes)
	}
	_, v := r.view(0)
	line := stoppedLine(v)
	if line == nil || line.Card != "" || line.Why != finishStolen || !strings.HasSuffix(line.Key, broughtKeyID) {
		t.Fatalf("left to do: %+v", v.Left)
	}
	for _, c := range v.Cards {
		if c.Name != "" && (c.Good || !strings.Contains(c.State, "stopped half way")) && len(c.Holds) > 0 {
			t.Errorf("%s: %s", c.Name, c.State)
		}
	}
	r.refusesAll(map[string]string{"one more card": r.addCard(), "a renewal": r.renew(), "a lost card": r.lostCard("day-a"), "a lost root card": r.lostRoot("root-b"),
		"the same key for another reason": r.broughtWish("end")}, "The end of your old GPG key stopped half way", "as stolen")

	over := r.over()
	r.wish(r.broughtWish("stolen"))
	r.walkChoosingKeys(func(v View) bool { return over(v) || len(r.faults) > 0 }, folder)
	if f := r.factsNow(); !f.Brought.Ended || f.HalfEnded != nil || len(r.glob("history/*-revoke/record.json")) != 1 {
		t.Errorf("the old key: %+v; faults %v; said %q", f.Brought, r.faults, r.person.said)
	}
	if _, v := r.view(0); stoppedLine(v) != nil {
		t.Errorf("left to do: %+v", v.Left)
	}
}

// What no end of a key made is no end that stopped: the bundle is not read then, as with every other fault of its history. And a
// copy from before the record of an end reads, but not as a bundle in order.
func TestOnlyTheFilesOfAnEndAreReadAsOne(t *testing.T) {
	t.Parallel()
	r, _ := aRoot(t)
	r.newRootCard("root-c")
	read := func(change func(dir string)) (*Facts, error) {
		dir := r.copyOfBundle()
		change(dir)
		return readFacts(t.Context(), Book{}, dir)
	}
	newest := func(dir string) string {
		sets, _ := filepath.Glob(filepath.Join(dir, "trust", "*"))
		return slices.Max(sets)
	}
	plant := func(list func([]byte) []byte) func(string) {
		return func(dir string) {
			to := filepath.Join(dir, "trust", "99-abababab")
			if err := os.CopyFS(to, os.DirFS(newest(dir))); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(to, trustset.RootListFile)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, list(data), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, list := range map[string]func([]byte) []byte{
		"no list":          func([]byte) []byte { return []byte("x") },
		"the list of then": func(data []byte) []byte { return data },
	} {
		if f, err := read(plant(list)); err == nil {
			t.Errorf("%s: it reads, half ended %+v", name, f.HalfEnded)
		}
	}

	r.wish(r.lostRoot("root-a"))
	r.unplug("root-a")
	r.walk(func(View) bool {
		return len(r.glob("history/*-revoke/record.json")) == 1 && r.rootFacts().Ended["root-a"] != ""
	})
	noRecord := func(dir string) {
		found, _ := filepath.Glob(filepath.Join(dir, "history", "*-revoke"))
		if len(found) != 1 {
			t.Fatalf("the records of the end: %q", found)
		}
		if err := os.RemoveAll(found[0]); err != nil {
			t.Fatal(err)
		}
	}
	f, err := read(noRecord)
	if err != nil || f.HalfEnded == nil || f.HalfEnded.Label != "A" || f.rootKey("root-a") == nil {
		t.Fatalf("a copy without the newest record: %+v, %v", f, err)
	}
	if _, state, good := holds([]*Facts{f}, KnownCard{Serial: f.Cards["root-a"].Serial}); good || state == upToDate {
		t.Errorf("the card of the ended key: %s", state)
	}
	// the same files with one changed byte in the signed list, and with a file too many
	if f, err := read(func(dir string) {
		noRecord(dir)
		path := filepath.Join(newest(dir), trustset.RootListFile)
		data, _ := os.ReadFile(path)
		at := strings.Index(string(data), `"label"`)
		if at < 0 {
			at = len(data) / 2
		}
		data[at+2] ^= 1
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}); err == nil {
		t.Errorf("a changed list reads, half ended %+v", f.HalfEnded)
	}
	if f, err := read(func(dir string) {
		noRecord(dir)
		if err := os.WriteFile(filepath.Join(newest(dir), "more.txt"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}); err == nil {
		t.Errorf("a file too many reads, half ended %+v", f.HalfEnded)
	}
}

// A saved plan that waits for the end of another key stops on each try, so its words say that it must be ended.
func TestAPlanThatWaitsForAnotherEndSaysThatItMustBeEnded(t *testing.T) {
	t.Parallel()
	if said := sentence(errOtherKey); !strings.Contains(said, "End that key, then this one.") || !strings.Contains(said, "end this plan first") {
		t.Errorf("it says %q", said)
	}
}
