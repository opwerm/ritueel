//go:build linux

package app

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// The end of a plan takes the files of a card back that got nothing from ritueel: after a card that was refused, the person is
// where they were before the plan.

// atCard is the step of the new card with the name, in the phase.
func atCard(name string, phase Phase) func(View) bool {
	return func(v View) bool {
		return at("new-card", phase)(v) && v.Goal.Steps[v.Goal.At].(*NewCardStep).Card == name
	}
}

// endNow ends the plan at a goal that is led, and gives the words from before the end and the state after it.
func (r *rig) endNow() (EndWords, View) {
	r.t.Helper()
	before := r.press(`{"do":"stop"}`, func(v View) bool { return v.Goal != nil && !v.Goal.Open && v.Goal.End != nil })
	after := r.press(`{"do":"end-plan"}`, func(v View) bool { return v.Goal == nil })
	if after.Just == nil || after.Just.Ended == nil || r.kept().Plan != nil {
		r.t.Fatalf("the plan is not ended: %s", asJSON(r.t, after))
	}
	if words := before.Goal.End.Stays; !slices.Equal(after.Just.Ended.Notes, words) {
		r.t.Errorf("before the end the page says %q, after it %q", words, after.Just.Ended.Notes)
	}
	return *before.Goal.End, after
}

// named are the wanted files of the first bundle that name the card.
func (r *rig) named(card string) (out []string) {
	r.t.Helper()
	dir := r.bundle()
	for path, text := range r.tree(filepath.Join(dir, "want")) {
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			r.t.Fatal(err)
		}
		if rel == cardPath(card) || namesCard(card).MatchString(text) {
			out = append(out, rel)
		}
	}
	slices.Sort(out)
	return out
}

// strangeDayCard is a card with a PIN of somebody in its GPG part, which ritueel sees only when the card refuses the PIN of a
// new card.
func (r *rig) strangeDayCard() {
	r.gpgPart("strange", openpgpcardtest.Options{UserPIN: "my-own-pin", AdminPIN: "my-own-admin"})
}

func (r *rig) refusedStrange(step string) {
	r.t.Helper()
	r.walk(atCard(step, PhasePlug))
	r.plug("strange")
	r.walk(func(View) bool { return r.person.read("so it is not new") })
}

// holdsTheWayBack holds what is true after every such end: no file asks for the card, nothing waits, and no word leads to it.
func (r *rig) holdsTheWayBack(words EndWords, card string) {
	r.t.Helper()
	if files := r.named(card); len(files) > 0 {
		r.t.Errorf("these files still name %s: %q", card, files)
	}
	says(r.t, words, card, "got no key", "the PIN that")
	if text := strings.Join(words.Stays, " ") + words.Later; strings.Contains(text, "ritueel apply") {
		r.t.Errorf("the page leads to ritueel apply: %q", text)
	}
	if slices.ContainsFunc(r.kept().Cards, func(k KnownCard) bool { return k.Name == card }) {
		r.t.Errorf("%s is still on the list", card)
	}
}

func TestEndingOneMoreCardAfterARefusedOne(t *testing.T) {
	t.Parallel()
	r := made(t)
	stood := r.tree(filepath.Join(r.bundle(), "want"))
	r.strangeDayCard()
	r.wish(r.addCard())
	r.refusedStrange("day-b")
	if files := r.named("day-b"); len(files) != 3 {
		t.Fatalf("the files that name the card: %q", files)
	}
	words, _ := r.endNow()
	r.holdsTheWayBack(words, "day-b")
	says(t, words, "the PIN that it had before, or the last one that you typed for it")
	if now := r.tree(filepath.Join(r.bundle(), "want")); len(now) != len(stood) {
		t.Errorf("%d wanted files, before the plan %d", len(now), len(stood))
	}
	if due := r.waiting(); due != next.Nothing {
		t.Errorf("the files wait for %v", due)
	}
	if p := r.preview(r.addCard()); !p.CanStart {
		t.Fatalf("no other card can be added: %s", p.Why)
	}
	// the same goal, now with a good card
	r.unplug("strange")
	r.wish(r.addCard())
	r.walk(r.over())
	if !r.holdsKeys("day-b") {
		t.Error("day-b holds no keys")
	}
	r.clean()
}

// The card has the PIN of the person, and nothing else was done: its files go, and the page says which PIN it has.
func TestEndingOneMoreCardWithItsPINSet(t *testing.T) {
	r := made(t)
	r.wish(r.addCard())
	r.endAfterThePIN("day-b")
	words, _ := r.endStopped()
	r.holdsTheWayBack(words, "day-b")
	says(t, words, "day-b got no key. It has the PIN that you chose for it.", "ykman openpgp reset")
	if due := r.waiting(); due != next.Nothing {
		t.Errorf("the files wait for %v", due)
	}
}

// endStopped ends the plan of a goal that is not led.
func (r *rig) endStopped() (EndWords, View) {
	r.t.Helper()
	before := r.wait(func(v View) bool { return v.Goal != nil && !v.Goal.Open && v.Goal.End != nil })
	if err := r.do(`{"do":"end-plan"}`); err != nil {
		r.t.Fatal(err)
	}
	after := r.walk(func(v View) bool { return v.Goal == nil })
	if after.Just == nil || after.Just.Ended == nil || !slices.Equal(after.Just.Ended.Notes, before.Goal.End.Stays) {
		r.t.Errorf("before the end the page says %q, after it %s", before.Goal.End.Stays, asJSON(r.t, after.Just))
	}
	return *before.Goal.End, after
}

// A file was locked for the card, so it can have a secret that only that file holds. Its files stay, and the page says how the
// person takes them out. That way works.
func TestEndingOneMoreCardWithALockedFile(t *testing.T) { // not beside others: it listens to every writer
	r := made(t)
	r.wish(r.addCard())
	stopped := false
	if !r.endWhen(func(v View) bool { return stopped && v.Goal != nil && !v.Goal.Open && v.Goal.End != nil },
		func() bool { return len(r.glob("sealed/cards/day-b-*")) > 0 }, func() { stopped = true }) {
		t.Fatal("the set-up has no write after its locked file")
	}
	words, _ := r.endStopped()
	files := r.named("day-b")
	if len(files) != 3 || r.factsNow().Cards["day-b"].Blank {
		t.Fatalf("the files that name the card: %q", files)
	}
	says(t, words, append([]string{"day-b has no key yet", "ritueel refuses that card", "take this out of the folder of your keys"}, files...)...)
	if r.waiting() == next.Nothing {
		t.Error("nothing waits, so the page says too much")
	}
	// and when another program locked the file just after the end of the plan judged the card
	judged := goneCard{home: &Facts{Dir: r.bundle()}, name: "day-b", serial: openpgpapp.Serial(serials["day-b"])}
	if err := judged.take(t.Context()); !errors.Is(err, errOvertaken) || len(r.named("day-b")) != len(files) {
		t.Errorf("take: %v; the files that name the card: %q", err, r.named("day-b"))
	}
	for _, rel := range files {
		if err := os.Remove(filepath.Join(r.bundle(), rel)); err != nil {
			t.Fatal(err)
		}
	}
	if due := r.waiting(); due != next.Nothing {
		t.Errorf("after the way out the files wait for %v", due)
	}
}

// A file that a person changed is never removed.
func TestEndingAPlanKeepsAFileThatWasChangedByHand(t *testing.T) {
	t.Parallel()
	for name, rel := range map[string]string{"the card": cardPath("day-b"), "a key": delegationDir + "/sign-day-b.yaml"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := made(t)
			r.strangeDayCard()
			r.wish(r.addCard())
			r.refusedStrange("day-b")
			file := filepath.Join(r.bundle(), rel)
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, append([]byte("# mine\n"), data...), 0o600); err != nil {
				t.Fatal(err)
			}
			words, _ := r.endNow()
			if files := r.named("day-b"); len(files) != 3 {
				t.Errorf("the files that name the card: %q", files)
			}
			says(t, words, "take this out of the folder of your keys", rel)
		})
	}
}

func TestEndingTheFirstKeysAfterARefusedDayCard(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.strangeDayCard()
	r.start()
	r.refusedStrange("day-a")
	words, _ := r.endNow()
	r.holdsTheWayBack(words, "day-a")
	says(t, words, "Your main keys are made", "“Add a day-to-day card” makes your day-to-day card")
	if p := r.preview(r.addCard()); !p.CanStart || r.waiting() != next.Nothing {
		t.Errorf("the way that the page names is closed: %s", p.Why)
	}
}

func TestEndingALostCardAfterARefusedNewOne(t *testing.T) {
	t.Parallel()
	r := made(t)
	r.strangeDayCard()
	r.wish(r.lostCard("day-a"))
	r.refusedStrange("day-b")
	words, _ := r.endNow()
	r.holdsTheWayBack(words, "day-b")
	says(t, words, "The keys of day-a are ended.", "Add a day-to-day card")
	if p := r.preview(r.addCard()); !p.CanStart {
		t.Errorf("the way that the page names is closed: %s", p.Why)
	}
}

// The published key was on the lost card, so the first new card is one for day to day. A new key for mail is due whether or not
// there is a new card, and the page says that.
func TestEndingALostPublishedRootCardAfterARefusedNewOne(t *testing.T) {
	t.Parallel()
	r := made(t)
	r.strangeDayCard()
	r.wish(r.lostRoot("root-a"))
	r.unplug("root-a")
	r.plug("root-b")
	r.refusedStrange("day-b")
	words, _ := r.endNow()
	if files := r.named("day-b"); len(files) > 0 {
		t.Errorf("these files still name the card: %q", files)
	}
	says(t, words, "The main key on root-a is ended", "The card that you tried as day-b got no key")
	if text := strings.Join(words.Stays, " "); strings.Contains(text, "ask for keys on it") || strings.Contains(text, "still wait for a step") != (r.waiting() != next.Nothing) {
		t.Errorf("due %v, and the page says %q", r.waiting(), text)
	}
}

// standbyLost leads the loss of the card with the standby key, and root-c is there to take its place.
func standbyLost(t *testing.T) *rig {
	t.Helper()
	r := made(t)
	r.newRootCard("root-c")
	r.wish(r.lostRoot("root-b"))
	r.unplug("root-b")
	r.plug("root-a")
	return r
}

// The new root card has a line in the file of the main keys too, and that goes with its file.
func TestEndingALostStandbyRootCardWithTheNewPINSet(t *testing.T) {
	r := standbyLost(t)
	r.endAfterThePIN("root-c")
	words, _ := r.endStopped()
	r.holdsTheWayBack(words, "root-c")
	says(t, words, "root-c got no key. It has the PIN that you chose for it.", "There is no new standby key yet")
	if due := r.waiting(); due != next.Nothing {
		t.Errorf("the files wait for %v", due)
	}
}

// The new root card is set up, and its files wait for its key: it is not to be emptied.
func TestEndingALostStandbyRootCardWithTheNewOneReady(t *testing.T) {
	t.Parallel()
	r := standbyLost(t)
	r.walk(atStep("Make the new standby key"))
	words, _ := r.endNow()
	if files := r.named("root-c"); len(files) != 2 {
		t.Errorf("the files that name the card: %q", files)
	}
	says(t, words, "root-c has no key yet", "the line with root-c in want/roots/openpgp.yaml")
	if text := strings.Join(words.Stays, " "); strings.Contains(text, "ykman piv reset") {
		t.Errorf("the files wait for a key on root-c, and the page has it emptied: %q", text)
	}
	if !slices.ContainsFunc(r.kept().Cards, func(k KnownCard) bool { return k.Name == "root-c" }) {
		t.Error("root-c is off the list, and the files wait for it")
	}
}

// endAfterThePIN ends the program at the first write of a ceremony after the card got its PIN and its name. A test with it does
// not run beside others.
func (r *rig) endAfterThePIN(card string) {
	r.t.Helper()
	ended := false
	stopped := func(v View) bool { return ended && v.Goal != nil && !v.Goal.Open && v.Goal.End != nil }
	if !r.endWhen(stopped, func() bool {
		return slices.ContainsFunc(r.keeper.book.Cards, func(k KnownCard) bool { return k.Name == card })
	}, func() { ended = true }) {
		r.t.Fatal("the program did not end after the PIN")
	}
}

// endCut ends the plan of a goal that is not led, and ends the program in the middle of it: when only so many files name the card.
// A test with it does not run beside others.
func (r *rig) endCut(card string, left int) {
	r.t.Helper()
	r.wait(func(v View) bool { return v.Goal != nil && !v.Goal.Open && v.Goal.End != nil })
	cut := false
	stop := fsx.OnChange(func() {
		if !cut && len(r.named(card)) == left {
			cut = true
			r.kill()
		}
	})
	defer stop()
	if err := r.do(`{"do":"end-plan"}`); err != nil {
		r.t.Fatal(err)
	}
	r.s.Settle()
	if !cut {
		r.t.Fatalf("the end was not cut with %d files left", left)
	}
	r.walk(func(v View) bool { return v.Goal != nil && !v.Goal.Open && v.Goal.End != nil }) // the program starts again
	if files := r.named(card); len(files) != left || r.kept().Plan == nil {
		r.t.Fatalf("after the cut %q name the card, and the plan is %v", files, r.kept().Plan)
	}
}

// The program ends in the middle of the end of a plan, when some files of the card are gone. The person goes on with the plan: the
// card gets its keys all the same. Or they end it again: the rest goes too.
func TestACutEndOfAPlan(t *testing.T) {
	oneMore := func(t *testing.T) *rig {
		r := made(t)
		r.wish(r.addCard())
		return r
	}
	for name, tc := range map[string]struct {
		set  func(t *testing.T) *rig
		card string
		cuts []int // the files that are left at each cut, one end after the other
		on   bool
	}{
		"a day-to-day card, then on":            {oneMore, "day-b", []int{2, 1}, true},
		"a day-to-day card, then the end again": {oneMore, "day-b", []int{1}, false},
		"a root card, then on":                  {standbyLost, "root-c", []int{1}, true},
	} {
		t.Run(name, func(t *testing.T) {
			r := tc.set(t)
			r.endAfterThePIN(tc.card)
			for _, left := range tc.cuts {
				r.endCut(tc.card, left)
			}
			if tc.on {
				r.walk(r.over())
				if f := r.factsNow(); tc.card == "root-c" && f.Standby != "root-c" {
					t.Errorf("the standby key is on %q", f.Standby)
				} else if tc.card != "root-c" && !r.holdsKeys(tc.card) {
					t.Errorf("%s holds no keys", tc.card)
				}
				r.clean()
			} else {
				words, _ := r.endStopped()
				r.holdsTheWayBack(words, tc.card)
			}
			if due := r.waiting(); due != next.Nothing {
				t.Errorf("the files wait for %v", due)
			}
		})
	}
}

// Another program or a person changes the files of the card after the end of the plan judged them and before it has the lock:
// nothing is removed.
func TestACardThatChangedSinceItWasJudgedIsNotTakenBack(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(t *testing.T, dir string){
		"a key was changed by hand": func(t *testing.T, dir string) {
			file := filepath.Join(dir, filepath.FromSlash(delegationDir), "sign-day-b.yaml")
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, append([]byte("# mine\n"), data...), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"it is another card": func(t *testing.T, dir string) {
			file := filepath.Join(dir, filepath.FromSlash(cardPath("day-b")))
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			text := strings.Replace(string(data), openpgpapp.Serial(serials["strange"]).String(), openpgpapp.Serial(serials["added-c"]).String(), 1)
			if text == string(data) {
				t.Fatalf("the file has another serial number: %s", data)
			}
			if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := made(t)
			r.strangeDayCard()
			r.wish(r.addCard())
			r.refusedStrange("day-b")
			r.press(`{"do":"stop"}`, func(v View) bool { return v.Goal != nil && !v.Goal.Open && v.Goal.End != nil })
			g, ok := r.factsNow().goneCard("day-b")
			if !ok {
				t.Fatal("the files of the card do not go")
			}
			change(t, r.bundle())
			before := r.tree(filepath.Join(r.bundle(), "want"))
			if err := g.take(t.Context()); !errors.Is(err, errOvertaken) || sentence(err) != overtakenWords {
				t.Errorf("take: %v", err)
			}
			if after := r.tree(filepath.Join(r.bundle(), "want")); !maps.Equal(after, before) {
				t.Errorf("the wanted files changed: %s\nbefore %s", asJSON(t, after), asJSON(t, before))
			}
		})
	}
}

// Another program holds the files while the plan is ended: the plan and the files stay, and the next end takes them back.
func TestThePlanStaysWhenItsFilesCannotBeTakenBack(t *testing.T) {
	t.Parallel()
	r := made(t)
	r.strangeDayCard()
	r.wish(r.addCard())
	r.refusedStrange("day-b")
	r.press(`{"do":"stop"}`, func(v View) bool { return v.Goal != nil && !v.Goal.Open && v.Goal.End != nil })
	w, err := next.OpenToWrite(r.bundle())
	if err != nil {
		t.Fatal(err)
	}
	if err := r.do(`{"do":"end-plan"}`); err != nil {
		t.Fatal(err)
	}
	r.s.Settle()
	if files := r.named("day-b"); len(files) != 3 || r.kept().Plan == nil {
		t.Errorf("the files that name the card: %q, the plan: %v", files, r.kept().Plan)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	words, _ := r.endStopped()
	r.holdsTheWayBack(words, "day-b")
}

// A certificate root, a first GPG key and the key of a project that are ended before their keys: the cards that only got a PIN
// go from the files. What a bundle names from its first step on stays as it was.
func TestEndingAGoalBeforeItsKeysTakesTheCardsBack(t *testing.T) {
	for name, tc := range map[string]struct {
		want string
		born bool
	}{"a certificate root": {want: rootWish}, "the key of a project": {want: softwareWish}, "a first key": {born: true}, "a key after an old one": {}} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.born = tc.born
			if tc.want != "" {
				r.want = tc.want
			}
			r.start()
			r.walk(atCard("root-a", PhasePlug))
			before := r.tree(filepath.Join(r.bundle(), "want"))
			r.endAfterThePIN("root-a")
			words, _ := r.endStopped()
			says(t, words, "root-a got no key. It has the PIN that you chose for it.", "ykman piv reset")
			if after := r.tree(filepath.Join(r.bundle(), "want")); asJSON(t, after) != asJSON(t, before) {
				t.Errorf("the wanted files are not those from before the card: %s\nbefore %s", asJSON(t, after), asJSON(t, before))
			}
			r.factsNow()
		})
	}
}

// What the journal does not prove is not taken back.
func TestACardIsBlankOnlyByTheJournal(t *testing.T) {
	t.Parallel()
	r := made(t)
	r.wish(r.addCard())
	r.walk(atStep("Make the keys of day-b")) // ready, with its locked file
	dir := r.bundle()
	blank := func() bool { return r.factsNow().Cards["day-b"].Blank }
	if blank() {
		t.Error("a card that is ready is called blank")
	}
	locked, err := filepath.Glob(filepath.Join(dir, "sealed", "cards", "day-b-*"))
	if err != nil || len(locked) != 1 {
		t.Fatalf("the locked files: %q, %v", locked, err)
	}
	f := &Facts{Dir: dir, Cards: map[string]CardFacts{"other": {Serial: openpgpapp.Serial(serials["day-b"])}}}
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.Close() }()
	if f.blank(fsys); f.Cards["other"].Blank {
		t.Error("a card that was set up under another name is called blank")
	}
	f.Cards = map[string]CardFacts{"new": {Serial: openpgpapp.Serial(serials["strange"])}}
	if f.blank(fsys); !f.Cards["new"].Blank {
		t.Error("a card that no ceremony used is not called blank")
	}
	// a card of a ceremony that makes keys is never blank, also without a locked file
	f.Cards = map[string]CardFacts{"root-x": {Serial: openpgpapp.Serial(serials["root-a"])}}
	if f.blank(fsys); f.Cards["root-x"].Blank {
		t.Error("a card with a main key is called blank")
	}
	plans, err := filepath.Glob(filepath.Join(dir, "history", "*", "plan.json"))
	if err != nil || len(plans) == 0 {
		t.Fatal("no plan", err)
	}
	if err := os.WriteFile(plans[len(plans)-1], []byte("{}"), 0o600); err != nil { // the first one used no card
		t.Fatal(err)
	}
	f.Cards = map[string]CardFacts{"new": {Serial: openpgpapp.Serial(serials["strange"])}}
	if f.blank(fsys); f.Cards["new"].Blank {
		t.Error("a journal that cannot be read proves something")
	}
}
