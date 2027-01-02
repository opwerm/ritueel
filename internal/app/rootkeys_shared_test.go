//go:build linux

package app

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/wanted"
)

// The goals about root keys, for a root on two cards of its own and for a root on the cards of the GPG key, with an end of the
// program in between; and what ritueel.yaml says of a replacement when one of its two keys is gone.

// rootFacts are the facts of the certificate root, whichever bundle of the person it is.
func (r *rig) rootFacts() *Facts {
	r.t.Helper()
	for _, dir := range r.kept().Owners[0].Bundles {
		f, err := readFacts(r.t.Context(), r.kept(), dir)
		if err != nil {
			r.t.Fatal(err)
		}
		if f.Company != nil {
			return f
		}
	}
	r.t.Fatal("there is no certificate root")
	return nil
}

// rootOn is a computer with a certificate root on two cards, the cards of the GPG key for shared, and two new cards.
func rootOn(t *testing.T, shared bool) *rig {
	t.Helper()
	var r *rig
	if shared {
		r = aKeyOnTwoRootCards(t)
		r.rootOnMyCards()
		r.walk(madeRoot)
	} else {
		r, _ = aRoot(t)
	}
	r.newRootCard("root-c")
	r.newRootCard("root-d")
	r.mu.Lock()
	r.states = nil
	r.mu.Unlock()
	return r
}

// rootWishOf is a wish about the root key on a card. A card has another ID in every sitting, so they are made anew.
func (r *rig) rootWishOf(goal, card string) string {
	_, v := r.view(0)
	return `{"goal":"` + goal + `","key":"` + v.Owners[0].ID + `/root-main","card":"` + r.idOf(card) + `","place":"cards"}`
}

func (r *rig) endOf(card string) string {
	return strings.Replace(r.rootWishOf("end", card), `,"place":"cards"`, "", 1)
}

// readsAndRests holds that nothing is left half done: every history is clean, every settings file reads, no attempt is open and
// no ceremony is due.
func (r *rig) readsAndRests() {
	r.t.Helper()
	r.clean()
	book := r.kept()
	if book.Plan != nil {
		r.t.Errorf("a plan is left: %+v", book.Plan)
	}
	for _, dir := range slices.Concat(ownersBundles(book)...) {
		text, err := os.ReadFile(filepath.Join(dir, wanted.SettingsPath))
		if err == nil {
			_, err = wanted.ParseSettings(wanted.SettingsPath, text)
		}
		if err != nil && !os.IsNotExist(err) {
			r.t.Errorf("the settings of %s: %v\n%s", filepath.Base(dir), err, text)
		}
		f, err := readFacts(r.t.Context(), book, dir)
		if err != nil {
			r.t.Errorf("%s: %v", filepath.Base(dir), err)
			continue
		}
		f.now, f.env = r.s.cfg.Now, r.s.env()
		if due, err := dueNow(f); f.HalfEnded != nil || f.Open != "" || err != nil || due != next.Nothing {
			r.t.Errorf("%s: half ended %+v, open %q, due %v, %v", filepath.Base(dir), f.HalfEnded, f.Open, due, err)
		}
	}
}

// goesOn walks to the end of the goal, and stops at a fault in place of trying for ever.
func (r *rig) goesOn() {
	r.t.Helper()
	over, tries := r.over(), 0
	r.walk(func(v View) bool {
		tries++
		r.mu.Lock()
		defer r.mu.Unlock()
		if len(r.faults) > 0 || tries > 2000 {
			r.t.Fatalf("the goal does not go on: %v; said %q", r.faults, r.person.said)
		}
		return over(v)
	})
}

func atTitle(title string) func(View) bool {
	return func(v View) bool {
		g := v.Goal
		return g != nil && g.Open && g.Steps[g.At].base().Title == title && g.Now.Phase != PhaseWork
	}
}

// One new card takes both keys of a lost one. The program ends just before the new root key, so the passphrase is asked for again:
// the bundle of the root has no locked file for these cards, and the one of the key is found.
func TestTheNewRootKeyOnASharedCardAfterARestart(t *testing.T) {
	t.Parallel()
	r := rootOn(t, true)
	r.wish(r.lostRoot("root-a"))
	r.unplug("root-a")
	r.plug("root-b")
	r.walk(atTitle("Make the new root key"))
	r.clockAt(r.clock()) // the program ends and starts again
	r.mu.Lock()
	r.faults = nil // what the end of the program itself reported
	r.mu.Unlock()
	r.goesOn()
	if f := r.rootFacts(); f.rootKey("root-c") == nil || f.rootKey("root-a") != nil {
		t.Errorf("the root keys: %+v; said %q", f.Company.Keys, r.person.said)
	}
	r.readsAndRests()
}

// A root on the cards of the GPG key gets a new root key on a card of its own, in one go.
func TestARootKeyOnASharedCardIsReplaced(t *testing.T) {
	t.Parallel()
	r := rootOn(t, true)
	from := len(r.person.secrets)
	r.wish(r.rootWishOf("replace", "root-a"))
	r.goesOn()
	if f := r.rootFacts(); len(f.Company.Keys) != 3 || f.rootKey("root-c") == nil {
		t.Errorf("the root keys: %+v; said %q", f.Company.Keys, r.person.said)
	}
	// the passphrase is that of another folder than the one that the goal works in, so the question names it
	if asked := r.person.secrets[from:]; len(asked) == 0 || !strings.HasSuffix(asked[0], "It is the passphrase of this folder: "+r.gpgFacts().Dir) {
		t.Errorf("the questions for the passphrase: %q", asked)
	}
	r.readsAndRests()
}

// The goal about a lost card of both keys puts the root cards away twice. In one go, without an end of the program, each card
// has one line of "Left to do" all the same.
func TestALostCardOfBothKeysLeavesOneLineForEachCard(t *testing.T) {
	t.Parallel()
	r := rootOn(t, true)
	// what an earlier goal left: neither line holds when root-a is lost
	r.s.update(func() {
		r.s.left = List[Left]{{Kind: leftCardPlace, Card: "root-a", ApartFrom: "root-b"}, {Kind: leftCardPlace, Card: "root-b", ApartFrom: "root-a"}}
	})
	r.wish(r.lostRoot("root-a"))
	r.unplug("root-a")
	r.plug("root-b")
	r.goesOn()
	_, v := r.view(0)
	var places []Left
	for _, l := range v.Left {
		if l.Kind == leftCardPlace {
			places = append(places, l)
		}
	}
	want := []Left{{Kind: leftCardPlace, Card: "root-b", ApartFrom: "root-c"}, {Kind: leftCardPlace, Card: "root-c", ApartFrom: "root-b"}}
	if !slices.Equal(places, want) {
		t.Errorf("the places that are left to do: %+v", places)
	}
}

// The last answer about a card is the one that counts.
func TestACardThatIsInItsPlaceLeavesNoLine(t *testing.T) {
	t.Parallel()
	l, cards := &Leader{}, []string{"root-b", "root-c"}
	l.putAway(cards, nil)
	l.left = append(l.left, Left{Kind: leftUseCard, Card: "day-a"})
	l.putAway(cards, []string{"root-b"})
	want := []Left{{Kind: leftUseCard, Card: "day-a"}, {Kind: leftCardPlace, Card: "root-c", ApartFrom: "root-b"}}
	if !slices.Equal(l.left, want) {
		t.Errorf("left to do: %+v", l.left)
	}
	if got := withLines(List[Left]{want[1]}, want); len(got) != 2 {
		t.Errorf("a line is said twice: %+v", got)
	}
}

// Without the bundle of the key, the goal says what is missing before the ceremony begins.
func TestASharedRootWithoutTheBundleOfTheKeySaysSo(t *testing.T) {
	t.Parallel()
	r := rootOn(t, true)
	r.stop()
	dir := r.rootFacts().Dir
	r.keeper.mu.Lock()
	r.keeper.book.Owners[0].Bundles = []string{dir}
	r.keeper.mu.Unlock()
	r.start()
	r.wish(r.rootWishOf("replace", "root-a"))
	r.walk(func(View) bool {
		return slices.ContainsFunc(r.saidNow(), func(s string) bool { return strings.Contains(s, "no locked file") })
	})
	if open := r.openAttempt(); open != "" {
		t.Errorf("a ceremony was begun: %s", filepath.Base(open))
	}
}

// A is replaced by C, and the card of C is lost. C replaces nothing any more: A can be replaced again, and the file reads.
func TestALostReplacementCanBeReplaced(t *testing.T) {
	t.Parallel()
	r := rootOn(t, false)
	r.wish(r.rootWishOf("replace", "root-a"))
	r.goesOn()
	r.wish(r.lostRoot("root-c"))
	r.unplug("root-c")
	r.goesOn()
	if _, text := r.settings(); strings.Contains(string(text), "replaces") || strings.Contains(string(text), "overlap_until") {
		t.Errorf("the lost key still replaces another one:\n%s", text)
	}
	if p := r.preview(r.rootWishOf("replace", "root-a")); !p.CanStart {
		t.Fatalf("root-a cannot be replaced again: %q", p.Why)
	}
	r.wish(r.rootWishOf("replace", "root-a"))
	r.goesOn()
	f := r.rootFacts()
	if len(f.Company.Keys) != 3 || f.rootKey("root-d") == nil {
		t.Errorf("the root keys: %+v; said %q", f.Company.Keys, r.person.said)
	}
	_, text := r.settings()
	if n := strings.Count(string(text), "replaces: A"); n != 1 {
		t.Errorf("root-a is replaced %d times:\n%s", n, text)
	}
	r.readsAndRests()
	r.clockAt(r.clock().AddDate(0, 6, 2))
	r.wish(r.endOf("root-a"))
	r.goesOn()
	if f := r.rootFacts(); len(f.Company.Keys) != 2 || f.rootKey("root-a") != nil {
		t.Errorf("after the end of root-a: %+v; said %q", f.Company.Keys, r.person.said)
	}
	r.readsAndRests()
}

// The same file as an older version left it: nothing was tidied after the loss, and the goal still goes.
func TestAnEntryOfALostReplacementDoesNotCount(t *testing.T) {
	t.Parallel()
	r := rootOn(t, false)
	r.wish(r.rootWishOf("replace", "root-a"))
	r.goesOn()
	path, before := r.settings()
	r.wish(r.lostRoot("root-c"))
	r.unplug("root-c")
	r.goesOn()
	// a whole new file, as ritueel writes it: the window can read the folder at this moment
	if err := os.WriteFile(path+".new", before, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
	if why := openReplacement(r.rootFacts(), "root-d"); why != "" {
		t.Fatalf("it says %q", why)
	}
	r.wish(r.rootWishOf("replace", "root-a"))
	r.goesOn()
	if f := r.rootFacts(); f.rootKey("root-d") == nil {
		t.Errorf("the root keys: %+v; said %q", f.Company.Keys, r.person.said)
	}
	r.readsAndRests()
}

func TestAnEntryWithoutItsReplacement(t *testing.T) {
	t.Parallel()
	for entry, want := range map[string][2]string{
		`  - {label: C, card: c, replaces: A, overlap_until: "2027-12-01"}`:                             {`  - {label: C, card: c}`, "A"},
		`  - {label: C, card: c, overlap_until: "2027-12-01", replaces: A}`:                             {`  - {label: C, card: c}`, "A"},
		`  - {label: C, overlap_until: 2027-12-01, card: c, replaces: "A"}`:                             {`  - {label: C, card: c}`, "A"},
		`  - {label: C, replaces: 'A', card: c, overlap_until: 2027-12-01} # mine`:                      {`  - {label: C, card: c} # mine`, "A"},
		`  - {label: C, card: c, retire_reason: "old, replaces: B, or so}", replaces: A}`:               {`  - {label: C, card: c, retire_reason: "old, replaces: B, or so}"}`, "A"},
		`  - {label: C, card: c, retire_reason: 'it''s old, overlap_until: no', retire_on: 2027-12-01}`: {`  - {label: C, card: c, retire_reason: 'it''s old, overlap_until: no', retire_on: 2027-12-01}`, ""},
		`  - {label: C, card: c, retire_reason: it's old, replaces: A}`:                                 {`  - {label: C, card: c, retire_reason: it's old}`, "A"},
		`  - {label: C, card: c, retire_reason: "a \" , replaces: B"}`:                                  {`  - {label: C, card: c, retire_reason: "a \" , replaces: B"}`, ""},
		`  - {label: C, card: c, "replaces": A, 'overlap_until': "2027-12-01"}`:                         {`  - {label: C, card: c}`, "A"},
		`  - {label: C, card: c, "replaces" : "A" , overlap_until: 2027-12-01}`:                         {`  - {label: C, card: c}`, "A"},
		`  - {label: C, card: c}`:             {`  - {label: C, card: c}`, ""},
		`  - {label: C, card: c, replaces: A`: {`  - {label: C, card: c, replaces: A`, ""},
	} {
		rest, replaced := withoutReplaces(entry)
		if rest != want[0] || replaced != want[1] {
			t.Errorf("%s\n gives %s, %q", entry, rest, replaced)
		}
	}
	// the key C ended, however its label is written
	c := &ceremony.CompanyState{Keys: []ceremony.CompanyStateKey{{Label: "A"}, {Label: "B"}}, Revoked: []ceremony.CompanyRevokedKey{{Label: "C"}}}
	for _, label := range []string{`C`, `"C"`, `"C" `, `'C'`, `C `} {
		entries := []string{`  - {label: ` + label + `, card: c, replaces: A, overlap_until: "2027-12-01"}`}
		if want := `  - {label: ` + label + `, card: c}`; !endReplacements(c, entries) || entries[0] != want {
			t.Errorf("the entry of %s is left as %s", label, entries[0])
		}
	}
}

// restartsWith ends the program at each state that stops names anew, and starts the goal again when nothing of it was kept.
func (r *rig) restartsWith(wish func() string, stops func(View) string) (at []string) {
	r.t.Helper()
	r.wish(wish())
	over, seen := r.over(), map[string]bool{}
	for {
		now := ""
		v := r.walk(func(v View) bool {
			r.mu.Lock()
			defer r.mu.Unlock()
			if len(r.faults) > 0 {
				r.t.Fatalf("after an end at %q: %v; said %q", at, r.faults, r.person.said)
			}
			if over(v) {
				return true
			}
			now = ""
			if g := v.Goal; g != nil && g.Open && g.Now.Phase != PhaseWork {
				now = stops(v)
			}
			return now != "" && !seen[now]
		})
		if v.Goal == nil {
			return at
		}
		seen[now], at = true, append(at, now)
		r.stop()
		r.start()
		r.mu.Lock()
		r.faults = nil // what the end of the program itself reported
		r.mu.Unlock()
		if _, again := r.view(0); again.Goal == nil {
			r.wish(wish())
			over = r.over()
		}
	}
}

func stepTitle(v View) string { return v.Goal.Steps[v.Goal.At].base().Title }

// Each goal about a root key, for a root on its own cards and for one on the cards of the GPG key. The program ends and starts
// again at every step, so nothing that an earlier step kept in memory is there: a passphrase, a place, a file. RITUEEL_SLOW_TESTS=1
// ends it in every phase of every step too, and once more with one end alone at each step. Each goal is a test of its own, and the long
// ones are two, so that a run in parts can share them out.

func TestTheGoalsOfRootKeysWithARestartLostOwnCards(t *testing.T) {
	restartAtEveryStep(t, false, "lost", firstHalf)
}

func TestTheGoalsOfRootKeysWithARestartLostOwnCardsSecondHalf(t *testing.T) {
	restartAtEveryStep(t, false, "lost", secondHalf)
}

func TestTheGoalsOfRootKeysWithARestartLostSharedCards(t *testing.T) {
	restartAtEveryStep(t, true, "lost", firstHalf)
}

func TestTheGoalsOfRootKeysWithARestartLostSharedCardsSecondHalf(t *testing.T) {
	restartAtEveryStep(t, true, "lost", secondHalf)
}

func TestTheGoalsOfRootKeysWithARestartReplaceOwnCards(t *testing.T) {
	restartAtEveryStep(t, false, "replace", whole)
}

func TestTheGoalsOfRootKeysWithARestartReplaceSharedCards(t *testing.T) {
	restartAtEveryStep(t, true, "replace", whole)
}

func TestTheGoalsOfRootKeysWithARestartEndOwnCards(t *testing.T) {
	restartAtEveryStep(t, false, "end", whole)
}

func TestTheGoalsOfRootKeysWithARestartEndSharedCards(t *testing.T) {
	restartAtEveryStep(t, true, "end", whole)
}

// The parts of [restartAtEveryStep]. The second half is slow work alone.
const (
	whole = iota
	firstHalf
	secondHalf
)

func restartAtEveryStep(t *testing.T, shared bool, goal string, part int) {
	t.Helper()
	t.Parallel()
	if part == secondHalf && !slow {
		t.Skip("RITUEEL_SLOW_TESTS=1 runs it")
	}
	at := rootGoalWithRestarts(t, shared, goal, stepTitle) // its steps are those that the single ends stop at
	if !slow {
		return
	}
	if part != secondHalf {
		rootGoalWithRestarts(t, shared, goal, func(v View) string { return stepTitle(v) + ": " + string(v.Goal.Now.Phase) })
	}
	switch half := len(at) / 2; part {
	case firstHalf:
		at = at[:half]
	case secondHalf:
		at = at[half:]
	}
	for _, one := range at {
		rootGoalWithRestarts(t, shared, goal, func(v View) string {
			if stepTitle(v) == one {
				return one
			}
			return ""
		})
	}
}

func rootGoalWithRestarts(t *testing.T, shared bool, goal string, stops func(View) string) (at []string) {
	t.Helper()
	r := rootOn(t, shared)
	wish, run, runs := func() string { return r.lostRoot("root-a") }, RunAddRootKey, 1
	want := []string{"root-b", "root-c"}
	switch goal {
	case "lost":
		r.unplug("root-a")
		r.plug("root-b")
	case "replace":
		wish, want = func() string { return r.rootWishOf("replace", "root-a") }, []string{"root-a", "root-b", "root-c"}
	case "end":
		r.wish(r.rootWishOf("replace", "root-a"))
		r.goesOn()
		r.clockAt(r.clock().AddDate(0, 6, 2))
		wish, run = func() string { return r.endOf("root-a") }, RunEndRootKey
	}
	from := len(r.states)
	at = r.restartsWith(wish, stops)
	t.Logf("the program ended at %q", at)
	if len(at) == 0 {
		t.Error("the program never ended")
	}
	f := r.rootFacts()
	var got []string
	for _, k := range f.Company.Keys {
		got = append(got, k.Card)
	}
	if slices.Sort(got); !slices.Equal(got, want) {
		t.Errorf("the root keys are on %q, not on %q; said %q", got, want, r.person.said)
	}
	if n := r.doneRuns(from, run); n != runs {
		t.Errorf("the ceremony %s ran %d times", run, n)
	}
	r.readsAndRests()

	_, v := r.view(0)
	lines := map[string]int{}
	for _, l := range v.Left {
		lines[fmt.Sprint(l)]++
		if l.Kind == leftEndStopped || goal == "lost" && l.Card == "root-a" {
			t.Errorf("left to do, and it is done: %+v", l)
		}
	}
	for line, n := range lines {
		if n > 1 {
			t.Errorf("%d times left to do: %s", n, line)
		}
	}
	for _, c := range v.Cards {
		ended := c.Name == "root-a" && goal != "replace"
		switch root := slices.Contains(c.Holds, "A root key of "+testRoot); {
		case ended && root, slices.Contains(want, c.Name) && !root:
			t.Errorf("the page of %s says %q, %s", c.Name, c.Holds, c.State)
		case ended && goal == "lost" && c.Good, ended && !shared && c.Good, slices.Contains(want, c.Name) && !c.Good:
			t.Errorf("%s: %s", c.Name, c.State)
		}
	}
	// a new start of the program finds nothing more to do
	r.stop()
	r.start()
	if _, v := r.view(0); v.Goal != nil || slices.ContainsFunc(v.Left, func(l Left) bool { return l.Kind == leftEndStopped }) {
		t.Errorf("after a new start: goal %v, left %+v", v.Goal != nil, v.Left)
	}
	if shared {
		for _, dir := range r.kept().Owners[0].Bundles {
			b, err := readFacts(t.Context(), r.kept(), dir)
			if err != nil {
				t.Fatal(err)
			}
			if b.Company == nil && goal != "lost" && (b.Published != "root-a" || b.Standby != "root-b" || len(b.Ended) > 0) {
				t.Errorf("the GPG key changed: published %s, standby %s, ended %v", b.Published, b.Standby, b.Ended)
			}
			if b.Company == nil && goal == "lost" && (b.Published != "root-b" || b.Standby != "root-c") {
				t.Errorf("the GPG key: published %s, standby %s, ended %v", b.Published, b.Standby, b.Ended)
			}
		}
	}
	return at
}

// The reason why a goal refuses an end is for the same key and the same reason only.
func TestOnlyTheSameEndFinishesAnEnd(t *testing.T) {
	t.Parallel()
	f := halfEndedRoot(openpgp.Compromised)
	if why := f.otherEndFirst("A", openpgp.Compromised); why != "" {
		t.Errorf("the same end is refused: %q", why)
	}
	for label, reason := range map[string]openpgp.Reason{"B": openpgp.Compromised, "A": openpgp.Superseded} {
		if f.otherEndFirst(label, reason) == "" {
			t.Errorf("the end of %s as %s goes first", label, reason.Text)
		}
	}
}
