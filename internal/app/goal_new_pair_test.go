//go:build linux

package app

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
)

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
			r.endAt(func(v View) bool {
				g := v.Goal
				return g != nil && g.Open && g.Steps[g.At].base().Title == at && g.Now.Phase != PhaseWork
			})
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

func TestNewMainKeysWaitForTheOldKeyToEnd(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.start()
	r.walk(finished)
	if p := r.preview(r.newPair()); p.CanStart || !strings.Contains(p.Why, "brought along") {
		t.Errorf("the plan is %+v", p)
	}
}
