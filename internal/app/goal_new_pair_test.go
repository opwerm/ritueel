//go:build linux

package app

import (
	"bytes"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/window/question"
)

// What keeps the goal from starting, on the facts of a key that it would take. Most of these states take many goals to
// reach, so they are set here by hand.
func TestWhatKeepsNewMainKeysFromStarting(t *testing.T) {
	t.Parallel()
	r := keysOnCards(t)
	f := r.factsNow()
	f.now = r.clock // the sitting gives the facts their clock
	job := &newPairJob{}
	job.settle(f)
	if why := job.refused(f); why != "" {
		t.Fatalf("refused already: %s", why)
	}
	for name, c := range map[string]struct {
		change func(*Facts)
		want   string
	}{
		"the old key is revoked": {func(f *Facts) { f.Ended = maps.Clone(f.Ended); f.Ended[f.Published] = "B" }, revokedKey},
		"a key for software":     {func(f *Facts) { f.Software = &SoftwareFacts{} }, noCardKey},
		"no key on a card":       {func(f *Facts) { f.Published = "" }, noCardKey},
		"a stopped ceremony":     {func(f *Facts) { f.Open = "history/x" }, unfinished},
		"a stopped end of a key": {func(f *Facts) {
			f.HalfEnded = &ceremony.StoppedRevoke{Label: "A", Reasons: []openpgp.Reason{openpgp.Superseded}}
		}, ""},
		"the keys end too soon": {func(f *Facts) { f.underEnds = []time.Time{f.now().Add(time.Hour)} }, "before that day is over"},
	} {
		g := *f
		// born is what the history holds, not who is published now
		if made := (&newPairJob{pub: "root-c"}); made.born(&g) || !made.born(&Facts{Labels: map[string]string{"D": "root-c"}, Published: "root-d"}) {
			t.Error("born is not read from the history")
		}
		c.change(&g)
		want := c.want
		if want == "" {
			want = g.endFirst()
		}
		if why := job.refused(&g); want == "" || !strings.Contains(why, want) {
			t.Errorf("%s: %q, want %q", name, why, want)
		}
	}
}

// Another card in the place of the card of the old key makes no key.
func TestNewMainKeysTakeNoOtherCardAtTheBirth(t *testing.T) {
	t.Parallel()
	r := keysOnCards(t)
	old := r.factsNow().Published
	r.rootCard("strange", rootcardtest.Options{PIN: "hq4tz9"})
	r.wish(r.newPair())
	r.walk(at(StepEndPlaces, PhaseForm))
	r.unplug(old)
	r.plug("strange")
	r.walk(func(v View) bool {
		g := v.Goal
		return g != nil && g.Open && g.Now.Phase == PhaseCards && slices.Contains(g.Now.Missing, old) && len(g.Now.Extra) > 0
	})
	if f := r.factsNow(); f.Published != old || f.Pair != nil {
		t.Fatalf("a key was made: %q %+v", f.Published, f.Pair)
	}
	r.unplug("strange")
	r.walk(r.over())
	r.clean()
	if f := r.factsNow(); f.Published != "root-c" {
		t.Errorf("the keys: %q; said %q; faults %v", f.Published, r.person.said, r.faults)
	}
}

// A no to the question of the birth makes no key, and the step asks again.
func TestNewMainKeysAreNotMadeAfterANo(t *testing.T) {
	t.Parallel()
	r := keysOnCards(t)
	old := r.factsNow().Published
	r.wish(r.newPair())
	ready := func(v View) bool {
		g := v.Goal
		return g != nil && g.Open && g.Now.Phase == PhaseReady && g.Steps[g.At].base().Title == "Make the two new main keys"
	}
	r.walk(ready)
	noes := 0
	r.person.mu.Lock()
	r.person.instead = func(string) (string, error, bool) {
		noes++
		return "", question.ErrNo, true
	}
	r.person.mu.Unlock()
	_, v := r.view(0)
	r.react(v)
	r.walk(func(v View) bool {
		r.person.mu.Lock()
		defer r.person.mu.Unlock()
		return noes > 0 && ready(v)
	})
	if f := r.factsNow(); f.Published != old || f.Pair != nil {
		t.Fatalf("a key was made: %q %+v", f.Published, f.Pair)
	}
	r.person.mu.Lock()
	r.person.instead = nil
	r.person.mu.Unlock()
	r.walk(r.over())
	r.clean()
	if f := r.factsNow(); f.Published != "root-c" {
		t.Errorf("the keys: %q; said %q; faults %v", f.Published, r.person.said, r.faults)
	}
}

// The end of the plan after the new keys exist keeps them: nothing goes back, and the old pair is still to be ended.
func TestEndingThePlanAfterTheNewMainKeysAreMade(t *testing.T) {
	t.Parallel()
	r := keysOnCards(t)
	old := r.factsNow().Published
	r.wish(r.newPair())
	var born string
	words, v := r.endAt(func(v View) bool {
		g := v.Goal
		here := g != nil && g.Open && g.Steps[g.At].base().Title == "Make the keys of day-b" && g.Now.Phase != PhaseWork
		if here {
			born = r.wantedKeys()
		}
		return here
	})
	f := r.factsNow()
	if f.Published != "root-c" || f.Pair == nil || f.Pair.Card != old || r.wantedKeys() != born {
		t.Fatalf("the keys: %q %+v; the words %s", f.Published, f.Pair, asJSON(t, words))
	}
	if !strings.Contains(asJSON(t, words), "root-c") {
		t.Errorf("the words say nothing of the new key: %s", asJSON(t, words))
	}
	if !slices.ContainsFunc(v.Left, func(l Left) bool { return l.Kind == leftEndReplaced }) {
		t.Errorf("left to do: %+v", v.Left)
	}
	var places []string
	for _, l := range v.Left {
		if l.Kind == leftCardPlace {
			places = append(places, l.Card)
		}
	}
	if len(places) < 3 || !slices.Equal(places[len(places)-3:], []string{"root-c", "root-d", old}) || !strings.Contains(asJSON(t, words), "both of your places") {
		t.Errorf("the places %q and the words %s", places, asJSON(t, words))
	}
	if p := r.preview(r.newPair()); p.CanStart || !strings.Contains(p.Why, "One replacement") {
		t.Errorf("again: %+v", p)
	}
}

// keysOnCards is a computer with a GPG key that had no earlier one, and two new root cards and a day card in the drawer.
func keysOnCards(t *testing.T) *rig {
	t.Helper()
	r := newRig(t)
	r.born = true
	r.start()
	r.walk(finished)
	r.rootCard("root-c", rootcardtest.Options{})
	r.rootCard("root-d", rootcardtest.Options{})
	return r
}

func (r *rig) newPair() string { return `{"goal":"replace","key":"` + r.keyOf() + `","place":"cards"}` }

// wantedKeys is the file of the main keys as it is.
func (r *rig) wantedKeys() string {
	data, err := os.ReadFile(filepath.Join(r.bundle(), openpgpRootPath))
	if err != nil {
		r.t.Fatal(err)
	}
	return string(data)
}

func setUpNewPair(t *testing.T) (*rig, func(View) bool) {
	r := keysOnCards(t)
	r.wish(r.newPair())
	return r, r.over()
}

func TestTheMainKeysAreReplaced(t *testing.T) {
	t.Parallel()
	r := keysOnCards(t)
	before := r.factsNow()
	wish := r.newPair()
	if p := r.preview(wish); !p.CanStart {
		t.Fatalf("the plan is %+v", p)
	}
	r.wish(wish)
	v := r.walk(r.over())
	r.clean()
	if len(r.faults) > 0 {
		t.Errorf("faults: %v", r.faults)
	}
	f := r.factsNow()
	if f.Published != "root-c" || f.Standby != "root-d" || f.Pair == nil || f.Pair.Card != before.Published || !f.Encrypted {
		t.Fatalf("the keys: published %q standby %q pair %+v encrypted %v; said %q", f.Published, f.Standby, f.Pair, f.Encrypted, r.person.said)
	}
	if c := f.Cards["day-b"]; !c.Keys || !c.Loaded {
		t.Errorf("the new day card: %+v", c)
	}
	i := slices.IndexFunc(v.Left, func(l Left) bool { return l.Kind == leftEndReplaced })
	if i < 0 || v.Left[i].Key == "" || v.Left[i].Name == "" || v.Left[i].Day == "" || v.Left[i].Card != before.Published {
		t.Errorf("left to do: %+v", v.Left)
	}
	if said := strings.Join(r.person.said, " "); !strings.Contains(said, "revoke "+f.Pair.Label+" --reason superseded") {
		t.Errorf("it said %q", said)
	}
	// the day card of the old key still works, and the keys page shows it
	if c := f.Cards["day-a"]; !c.Old || c.Keys {
		t.Errorf("the old day card: %+v", c)
	}
	_, now := r.view(0)
	if now.Changes == nil || !slices.ContainsFunc(now.Changes.Keys, func(k KeyFacts) bool { return k.Kind == "day" && slices.Contains(k.Names, "day-a") }) {
		t.Errorf("the keys page: %s", asJSON(t, now.Changes))
	}
	// the list of cards and the report of a lost card say what the cards of the old pair hold
	known := func(name string) KnownCard {
		t.Helper()
		k, ok := f.Book.card(f.Cards[name].Serial)
		if !ok {
			t.Fatalf("no card %s", name)
		}
		return k
	}
	for name, want := range map[string]string{f.Pair.Card: "old published main key", f.oldStandby(): "standby of your old main key", "day-a": "under your old main key"} {
		if lines, _, _ := holds([]*Facts{f}, known(name)); !strings.Contains(strings.Join(lines, " "), want) || !holdsKey([]*Facts{f}, known(name)) {
			t.Errorf("%s holds %q, want %q", name, lines, want)
		}
	}
	if !slices.ContainsFunc(now.Changes.Cards, func(c CardSheet) bool { return c.ID == r.cardOf("day-a") && c.Lost != nil }) {
		t.Errorf("the sheet of the old day card reports no loss: %s", asJSON(t, now.Changes))
	}
	if p := r.preview(`{"goal":"lost-card","card":"` + r.cardOf("day-a") + `"}`); p.CanStart ||
		!strings.Contains(p.Why, "ritueel --dir DIR revoke --card day-a --reason compromised") || !strings.Contains(p.Why, f.Pair.Card) {
		t.Errorf("a lost old day card: %+v", p)
	}
	// the words after the birth name the files by the start of the fingerprints, and the line of "Left to do" stays
	said := strings.Join(r.person.said, " ")
	if !strings.Contains(said, "fingerprint starts with "+strings.ToUpper(f.Prints[f.Pair.Card][:8])) || !strings.Contains(said, "they stay valid") {
		t.Errorf("it said %q", said)
	}
	r.stop()
	r.start()
	if _, again := r.view(0); !slices.ContainsFunc(again.Left, func(l Left) bool { return l.Kind == leftEndReplaced && l.Card == f.Pair.Card }) {
		t.Errorf("left to do after a restart: %+v", again.Left)
	}
	// the public key file that the window saves is the new key
	r.must(`{"do":"publish-open","id":"` + r.keyOf() + `"}`)
	r.must(`{"do":"publish-take","id":"` + r.keyOf() + `","kind":"file"}`)
	took := r.until(func(p PublishFacts) bool { return p.Took != nil })
	data, err := os.ReadFile(filepath.Join(r.documents, took.File))
	if err != nil {
		t.Fatal(err)
	}
	ring, err := pgp.ReadArmoredKeyRing(bytes.NewReader(data))
	if err != nil || len(ring) != 1 {
		t.Fatalf("the file %s: %d keys, %v", took.File, len(ring), err)
	}
	if got := fmt.Sprintf("%X", ring[0].PrimaryKey.Fingerprint); !strings.EqualFold(got, f.Prints[f.Published]) {
		t.Errorf("the file holds %s, and the new key is %s", got, f.Prints[f.Published])
	}
	if len(ring[0].Subkeys) == 0 {
		t.Error("the file holds no key of the new day card")
	}
	// one replacement at a time
	if again := r.preview(r.newPair()); again.CanStart || !strings.Contains(again.Why, "One replacement") {
		t.Errorf("a second time: %+v", again)
	}
}

func TestEveryEndOfTheProgramOfNewMainKeys(t *testing.T) { endsAtEveryWrite(t, setUpNewPair) }

func TestReplacingTheMainKeysGoesOnAfterARestartAtEachStep(t *testing.T) {
	t.Parallel()
	r := keysOnCards(t)
	r.wish(r.newPair())
	titles := r.restarts()
	r.clean()
	if len(titles) < 8 {
		t.Errorf("the program was ended at %q", titles)
	}
	f := r.factsNow()
	if f.Published != "root-c" || f.Pair == nil || !f.Cards["day-b"].Loaded {
		t.Errorf("the keys: published %q; ended at %q; said %q; faults %v", f.Published, titles, r.person.said, r.faults)
	}
}

// The end of the plan before the new keys exist leaves the file of the main keys as it was, and the goal starts again.
func TestEndingThePlanOfNewMainKeys(t *testing.T) {
	t.Parallel()
	for _, at := range []string{"Set up root-c", "Set up root-d", "Choose two places for files", "Make the two new main keys"} {
		t.Run(at, func(t *testing.T) {
			t.Parallel()
			r := keysOnCards(t)
			was := r.wantedKeys()
			r.wish(r.newPair())
			words, _ := r.endAt(func(v View) bool {
				g := v.Goal
				return g != nil && g.Open && g.Steps[g.At].base().Title == at && g.Now.Phase != PhaseWork
			})
			// a card that was set up keeps its files, and the words say so and how to take it out
			if said := asJSON(t, words); strings.HasPrefix(at, "Make") && (!strings.Contains(said, cardPath("root-c")) || !strings.Contains(said, cardPath("root-d"))) {
				t.Errorf("the words say nothing of the set-up cards: %s", said)
			}
			if got := r.wantedKeys(); got != was {
				t.Errorf("the wanted file is %q, and was %q", got, was)
			}
			if p := r.preview(r.newPair()); !p.CanStart {
				t.Errorf("again: %+v", p)
			}
		})
	}
}

// A day that the old key or its keys do not reach, and one that is over, are refused before anything is written.
func TestTheDayOfNewMainKeysIsHeld(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		months int
		want   string
	}{{14, "earlier day."}, {-1, "is a day after today."}} {
		r := keysOnCards(t)
		was := r.wantedKeys()
		r.wish(r.newPair())
		form := at(StepOverlapDay, PhaseForm)
		r.walk(func(v View) bool {
			if strings.Contains(strings.Join(r.person.said, " "), c.want) {
				return true
			}
			if form(v) {
				day := r.clock().AddDate(0, c.months, 0)
				_ = r.do(fmt.Sprintf(`{"do":"overlap-day","day":{"year":%d,"month":%d,"day":%d}}`, day.Year(), day.Month(), day.Day()))
			}
			return false
		})
		if got := r.wantedKeys(); got != was {
			t.Errorf("%d months: the wanted file changed", c.months)
		}
	}
}

// The birth waits for the card of the old key: without it no new key is made.
func TestNewMainKeysWaitForTheCardOfTheOldKey(t *testing.T) {
	t.Parallel()
	r := keysOnCards(t)
	old := r.factsNow().Published
	r.wish(r.newPair())
	r.unplug(old)
	r.walk(func(v View) bool {
		g := v.Goal
		return g != nil && g.Open && g.Now.Phase == PhaseCards && slices.Contains(g.Now.Missing, old)
	})
	if f := r.factsNow(); f.Published != old || f.Pair != nil {
		t.Fatalf("a key was made: %q %+v", f.Published, f.Pair)
	}
	r.walk(r.over())
	r.clean()
	if f := r.factsNow(); f.Published != "root-c" {
		t.Errorf("the keys: %q; said %q; faults %v", f.Published, r.person.said, r.faults)
	}
}

// A person who brought a key along and ended it needs no stick with that key any more.
func TestNewMainKeysAfterTheBroughtKeyEnded(t *testing.T) {
	t.Parallel()
	r := made(t)
	folder := r.keyFolderChoice()
	r.wish(r.broughtWish("stolen"))
	r.walkChoosingKeys(r.over(), folder)
	for _, place := range r.places.folders {
		err := filepath.WalkDir(place.Path, func(p string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() && d.Name() == oldKeyFolderName {
				if err := os.RemoveAll(p); err != nil {
					return err
				}
				return filepath.SkipDir
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	r.rootCard("root-c", rootcardtest.Options{})
	r.rootCard("root-d", rootcardtest.Options{})
	r.person.said = nil
	r.wish(r.newPair())
	r.walk(r.over())
	r.clean()
	if f := r.factsNow(); f.Published != "root-c" || f.Pair == nil {
		t.Errorf("the keys: %q; said %q; faults %v", f.Published, r.person.said, r.faults)
	}
}

// stoppedBeforeTheBirth is a plan with both cards set up, stopped at the choice of the places.
func stoppedBeforeTheBirth(t *testing.T) *rig {
	t.Helper()
	r := keysOnCards(t)
	r.wish(r.newPair())
	r.walk(at(StepEndPlaces, PhaseForm))
	r.stop()
	return r
}

// A day that is over when the plan goes on is asked again, and written, and the keys are made.
func TestNewMainKeysAskADayThatHasPassedAgain(t *testing.T) {
	t.Parallel()
	r := stoppedBeforeTheBirth(t)
	path := filepath.Join(r.bundle(), openpgpRootPath)
	yesterday := r.clock().AddDate(0, 0, -1).Format(time.DateOnly)
	text := entryOverlap.ReplaceAllLiteralString(r.wantedKeys(), "overlap_until: "+quoted(yesterday))
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	r.start()
	asked := false
	over := r.over()
	r.walk(func(v View) bool {
		if g := v.Goal; g != nil && g.Open && g.Steps[g.At].base().Title == "Choose a new last day of the overlap" {
			asked = true
		}
		return over(v)
	})
	r.clean()
	f := r.factsNow()
	if !asked || f.Published != "root-c" || f.Pair == nil || f.Pair.Day.Format(time.DateOnly) <= yesterday {
		t.Errorf("asked %v, published %q, pair %+v; said %q; faults %v", asked, f.Published, f.Pair, r.person.said, r.faults)
	}
}

// A renewal that became due meanwhile is said as that.
func TestNewMainKeysSayThatSomethingElseIsDue(t *testing.T) {
	t.Parallel()
	r := stoppedBeforeTheBirth(t)
	r.mu.Lock()
	r.now = r.now.AddDate(0, 11, 0)
	r.mu.Unlock()
	r.start()
	r.walk(func(View) bool { return strings.Contains(strings.Join(r.person.said, " "), otherDue) })
	if said := strings.Join(r.person.said, " "); strings.Contains(said, "changed them") {
		t.Errorf("it said %q", said)
	}
}

// An end of the program in the middle of "End this plan" and a new try leave a file that goes back to what it was.
func TestTheNewPairIsWrittenOverWhatIsLeftOfIt(t *testing.T) {
	t.Parallel()
	r := keysOnCards(t)
	was := r.wantedKeys()
	f := r.factsNow()
	write := func() {
		t.Helper()
		if err := writePair(f, f.Published, "root-c", "root-d", "2030-01-01"); err != nil {
			t.Fatal(err)
		}
	}
	write()
	first := r.wantedKeys()
	var half []string
	for _, line := range strings.Split(first, "\n") {
		if !isEntry(line) || submatch(entryCard, line) != "root-d" {
			half = append(half, line)
		}
	}
	if err := os.WriteFile(filepath.Join(r.bundle(), openpgpRootPath), []byte(strings.Join(half, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	write()
	if got := r.wantedKeys(); got != first {
		t.Errorf("the file written again:\n%s\nand at first:\n%s", got, first)
	}
	if err := dropPair(f.Dir, "root-c", "root-d"); err != nil {
		t.Fatal(err)
	}
	if got := r.wantedKeys(); got != was {
		t.Errorf("the file is\n%s\nand was\n%s", got, was)
	}
}

// The folder that fits the wish is the one of the goal, also when the owner has a key for software.
func TestNewMainKeysTakeTheFolderOfTheGPGKey(t *testing.T) {
	t.Parallel()
	soft, gpg := &Facts{Dir: "soft", Software: &SoftwareFacts{}}, &Facts{Dir: "gpg", Published: "root-a"}
	s := sight{bundles: []*Facts{soft, gpg}, owner: func(string) string { return "owner-1" }}
	for software, want := range map[bool]*Facts{false: gpg, true: soft} {
		if got, err := (&newPairJob{owner: "owner-1", software: software}).find(s); err != nil || got != want {
			t.Errorf("software %v: %+v, %v", software, got, err)
		}
	}
}

func TestNewMainKeysWaitForTheOldKeyToEnd(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.start()
	r.walk(finished)
	if p := r.preview(r.newPair()); p.CanStart || !strings.Contains(p.Why, "brought along") {
		t.Errorf("the plan is %+v", p)
	}
}
