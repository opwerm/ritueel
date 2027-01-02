//go:build linux

package app

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// The goal about a lost root card, started anew after the published key on it ended. The other main key is the published one then, and the
// day-to-day cards are still to be made.

// lostUntil leads the goal about root-a to the step, and ends the program there.
func (r *rig) lostUntil(title string) {
	r.t.Helper()
	r.unplug("root-a")
	r.plug("root-b")
	r.wish(r.lostRoot("root-a"))
	r.walk(atTitle(title))
	r.again()
}

// wholeAgain holds that the key has two main keys again, and one day-to-day card with all of its keys.
func (r *rig) wholeAgain() {
	r.t.Helper()
	f := r.factsNow()
	if f.Published != "root-b" || f.Standby != "root-c" || f.Ended["root-a"] == "" || !f.Encrypted {
		r.t.Errorf("published %s, standby %s, ended %v, encrypted %v; said %q", f.Published, f.Standby, f.Ended, f.Encrypted, r.person.said)
	}
	if got := f.dayCards(); !slices.Equal(got, []string{"day-b"}) || !f.Cards["day-b"].Loaded {
		r.t.Errorf("the day-to-day cards %q: %+v", got, f.Cards)
	}
	r.readsAndRests()
	if p := r.preview(r.lostRoot("root-a")); p.CanStart {
		r.t.Errorf("there is more to do: %q", rowTitles(p))
	}
}

// listed is the card in the list of cards.
func (r *rig) listed(name string) Card {
	r.t.Helper()
	_, v := r.view(0)
	i := slices.IndexFunc(v.Cards, func(c Card) bool { return c.Name == name })
	if i < 0 {
		r.t.Fatalf("no card %s", name)
	}
	return v.Cards[i]
}

func TestALostPublishedRootCardIsTakenUpAnew(t *testing.T) {
	t.Parallel()
	for title, need := range map[string]string{
		"Make day-b ready":                     "You need one new card. About 5 touches.",
		"Make the keys of day-b":               "You need day-b. About 5 touches.",
		"Make the new key for your mail":       "You need day-b. About 1 touch.",
		"Put the key for your mail on day-b":   "You need day-b. No touch.",
		"Make root-c ready":                    "",
		"the wanted file is not changed there": "You need one new card. About 5 touches.",
	} {
		t.Run(title, func(t *testing.T) {
			t.Parallel()
			r := made(t)
			r.newRootCard("root-c")
			file := filepath.Join(r.factsNow().Dir, filepath.FromSlash(openpgpRootPath))
			old, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			unchanged := title == "the wanted file is not changed there"
			if unchanged {
				title = "Make day-b ready"
			}
			r.lostUntil(title)
			r.endThePlan()
			if unchanged { // the program ended between the record and the file, or the command line ended the key
				r.stop()
				if err := os.WriteFile(file, old, 0o600); err != nil {
					t.Fatal(err)
				}
				r.start()
			}

			if c := r.listed("day-a"); c.Good || c.State == upToDate || !strings.Contains(c.State, "main key over its keys is ended") || len(c.Holds) > 0 {
				t.Errorf("day-a: %+v", c)
			}
			p := r.preview(r.lostRoot("root-a"))
			rows := []string{"New day-to-day cards", "A new root card"}
			if need == "" {
				rows = rows[1:]
			}
			if got := rowTitles(p); !p.CanStart || !slices.Equal(got, rows) || need != "" && !strings.HasPrefix(p.Rows[0].Does, need) || !strings.Contains(p.Lead, "is ended already") {
				t.Errorf("the plan: can %v, %q, %q, rows %+v", p.CanStart, p.Why, p.Lead, p.Rows)
			}
			r.wish(r.lostRoot("root-a"))
			r.goesOn()
			r.wholeAgain()
			if c := r.listed("day-a"); c.Good || !strings.Contains(c.State, "Keep it for the mail") {
				t.Errorf("day-a in the end: %+v", c)
			}
		})
	}
}

// An earlier version asked for the new root card first, and stopped there for ever: the files of the bundle name that card, and the plan
// names no day-to-day card. Both are finished, whether the person ended that plan or not.
func TestAPlanWithoutItsDayCardsIsFinished(t *testing.T) {
	t.Parallel()
	for _, ended := range []bool{false, true} {
		name := "the plan is kept"
		if ended {
			name = "the plan is ended"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := made(t)
			r.newRootCard("root-c")
			r.lostUntil("Make day-b ready")
			r.endThePlan()
			r.stop()
			f := r.factsNow()
			if err := wantStandbyCard(f.Dir, "root-c", openpgpapp.Serial(serials["root-c"]), f, person{name: f.Name, address: f.Address, test: true}); err != nil {
				t.Fatal(err)
			}
			if err := r.keeper.KeepCard(KnownCard{Serial: openpgpapp.Serial(serials["root-c"]), Name: "root-c", Colour: colourOf(RoleRoot, 0), Role: RoleRoot}); err != nil {
				t.Fatal(err)
			}
			if err := r.keeper.KeepPlan(Plan{Goal: lostRootID, Owner: r.kept().Owners[0].Name, Dir: f.Dir, AgreedAt: r.clock(), Roots: []string{"root-a", "root-b", "root-c"}}); err != nil {
				t.Fatal(err)
			}
			r.start()
			if ended {
				r.endThePlan()
				r.wish(r.lostRoot("root-a"))
			}
			r.goesOn()
			r.wholeAgain()
		})
	}
}

// The day-to-day cards of the goal that is taken up: what is made comes first, then what the files ask for, then new cards, until there are
// as many as the key that ended had. Cards of that key and lost cards are never among them.
func TestTheDayCardsAfterAnEndedKey(t *testing.T) {
	t.Parallel()
	f := &Facts{former: map[string]int{"root-a": 2}, Cards: map[string]CardFacts{
		"root-a": {Ready: true}, "root-b": {Ready: true},
		"day-a": {Day: true, Ready: true, Over: true}, "day-b": {Day: true, Ready: true, Over: true, Lost: true},
	}}
	for _, name := range []string{"root-a", "root-b", "day-a", "day-b"} {
		f.Book.Cards = append(f.Book.Cards, KnownCard{Name: name})
	}
	for _, c := range []struct {
		had  int
		more map[string]CardFacts
		want []string
	}{
		{0, nil, []string{"day-c"}},
		{2, nil, []string{"day-c", "day-d"}},
		{9, nil, []string{"day-c", "day-d", "day-e"}},
		{2, map[string]CardFacts{"day-c": {Day: true, Ready: true, Keys: true}}, []string{"day-c", "day-d"}},
		{2, map[string]CardFacts{"day-c": {Day: true, Ready: true}, "day-d": {Day: true, Ready: true, Keys: true}}, []string{"day-d", "day-c"}},
		{1, map[string]CardFacts{"day-c": {Day: true}, "day-d": {Day: true, Lost: true}}, []string{"day-c"}},
	} {
		g := *f
		g.former, g.Cards = map[string]int{"root-a": c.had}, maps.Clone(f.Cards)
		maps.Copy(g.Cards, c.more)
		if got := g.daysAfter("root-a"); !slices.Equal(got, c.want) {
			t.Errorf("had %d, more %v: %q, want %q", c.had, c.more, got, c.want)
		}
	}
}

// With no main key left that signs, the goal says so and does not begin.
func TestALostRootCardWithNoKeyLeftIsRefused(t *testing.T) {
	t.Parallel()
	f := &Facts{Published: "root-a", Ended: map[string]string{"root-a": "B", "root-b": "C"}, Cards: map[string]CardFacts{"root-a": {}, "root-b": {}}}
	for _, card := range []string{"root-a", "root-b"} {
		j := &lostRootJob{card: card, gpg: f, newRoot: "root-c"}
		p, err := j.Preview(f)
		if err != nil {
			t.Fatal(err)
		}
		if p := p.(ChangesPreview); p.CanStart || !strings.Contains(p.Why, "no standby key that could take over") {
			t.Errorf("%s: can %v, %q", card, p.CanStart, p.Why)
		}
	}
}

// The root key ended on a computer whose clock is two hours ahead, and the card is reported as lost on one whose clock is right. The end of
// the program does not lead past the files of the new standby key.
func TestTheEndOfARootKeyOnAFastClock(t *testing.T) {
	t.Parallel()
	move := func(r *rig, by time.Duration) {
		r.mu.Lock()
		now := r.now.Add(by)
		r.mu.Unlock()
		r.clockAt(now)
		r.mu.Lock()
		r.faults = nil // what the end of the program itself reported
		r.mu.Unlock()
	}
	r := rootOn(t, true)
	r.halfEndRoot("root-a", bothReasons[wantStolen])
	move(r, 2*time.Hour)
	r.wish(strings.Replace(r.endOf("root-a"), `"goal":"end"`, `"goal":"stolen"`, 1))
	r.goesOn()
	r.noCards()
	move(r, -2*time.Hour)

	const files = "Save the files that can end a key"
	r.wish(r.lostRoot("root-a"))
	r.walk(atTitle(files))
	r.again()
	var steps []string
	over := r.over()
	r.walk(func(v View) bool {
		if g := v.Goal; g != nil && g.Open && !slices.Contains(steps, stepTitle(v)) {
			steps = append(steps, stepTitle(v))
		}
		return over(v)
	})
	if len(steps) < 2 || steps[0] != files || steps[1] != "Put the root cards away" {
		t.Errorf("the steps after the end of the program: %q", steps)
	}
	if g := r.gpgFacts(); g.Published != "root-b" || g.Standby != "root-c" {
		t.Errorf("the GPG key: published %s, standby %s", g.Published, g.Standby)
	}
	r.readsAndRests()
}

// A copy of the folder is in the list too, or another folder has a card of the same name: each card keeps its own page, and no key is
// counted twice.
func TestThePageOfACardWithFoldersThatAreAlike(t *testing.T) {
	t.Parallel()
	r := made(t)
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	mine := r.s.facts
	sheet := func(when, name string, bundles ...*Facts) CardSheet {
		t.Helper()
		r.s.bundles = bundles
		id := r.s.cards.idOf(mine.Cards[name].Serial)
		v := r.s.changesView()
		i := slices.IndexFunc(v.Cards, func(c CardSheet) bool { return c.ID == id })
		if i < 0 {
			t.Errorf("%s: %s has no page", when, name)
			return CardSheet{}
		}
		return v.Cards[i]
	}
	same := *mine
	if s := sheet("a copy", "root-a", mine, &same); len(s.Keys) != 1 || s.Lost == nil || s.Lost.Keys != 1 {
		t.Errorf("a copy: %s", asJSON(t, s))
	}
	for _, lost := range []bool{false, true} {
		other := *mine
		other.Cards = maps.Clone(mine.Cards)
		c := other.Cards["day-a"]
		c.Serial = openpgpapp.Serial(serials["strange"])
		c.Lost, c.Keys = lost, !lost
		other.Cards["day-a"] = c
		for when, bundles := range map[string][]*Facts{"mine first": {mine, &other}, "the other first": {&other, mine}} {
			if s := sheet(when, "day-a", bundles...); len(s.Keys) != 1 || s.Gone != nil || s.Lost == nil {
				t.Errorf("%s, lost there %v: %s", when, lost, asJSON(t, s))
			}
		}
	}
}
