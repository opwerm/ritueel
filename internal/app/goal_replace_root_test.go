//go:build linux

package app

import (
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// rootOnCards is a computer with a certificate root on two cards, and one more new root card in the drawer.
func rootOnCards(t *testing.T) (*rig, string) {
	t.Helper()
	r := newRig(t)
	r.want = rootWish
	r.start()
	v := r.walk(finished)
	r.rootCard("root-c", rootcardtest.Options{})
	return r, v.Owners[0].ID + "/root-main"
}

func (r *rig) idOf(name string) string { return r.s.cards.idOf(openpgpapp.Serial(serials[name])) }

func (r *rig) replaceRoot(key string) string {
	return `{"goal":"replace","key":"` + key + `","card":"` + r.idOf("root-a") + `","place":"cards"}`
}

func (r *rig) endRoot(key string) string {
	return `{"goal":"end","key":"` + key + `","card":"` + r.idOf("root-a") + `"}`
}

func TestARootKeyIsReplacedAndEnded(t *testing.T) {
	t.Parallel()
	r, key := rootOnCards(t)
	p := r.preview(r.replaceRoot(key))
	if !p.CanStart || len(p.Rows) != 4 {
		t.Fatalf("the plan is %+v", p)
	}
	for _, want := range []string{"root-c", "Touches: root-c "} {
		if !strings.Contains(asJSON(t, p), want) {
			t.Errorf("the plan says no %q: %s", want, asJSON(t, p))
		}
	}
	from := len(r.states)
	r.wish(r.replaceRoot(key))
	v := r.walk(r.over())
	r.clean()
	if len(r.faults) > 0 {
		t.Errorf("faults: %v", r.faults)
	}
	f := r.factsNow()
	if len(f.Company.Keys) != 3 || f.rootKey("root-c") == nil {
		t.Fatalf("the root keys: %+v; said %q", f.Company.Keys, r.person.said)
	}
	if n := r.doneRuns(from, RunAddRootKey); n != 1 {
		t.Errorf("a key was added %d times", n)
	}
	if !slices.ContainsFunc(v.Left, func(l Left) bool { return l.Kind == leftInstallRoot }) {
		t.Errorf("left to do: %+v", v.Left)
	}
	if said := strings.Join(r.person.said, " "); !strings.Contains(said, "Keep root-a until then.") {
		t.Errorf("it said %q", said)
	}

	// the overlap is not over: the plan of the end says what holds the key, and nothing is asked
	early := r.preview(r.endRoot(key))
	if early.CanStart || !strings.Contains(asJSON(t, early), "overlap-open") {
		t.Errorf("before the day: %+v", early)
	}
	r.stop()
	// after the overlap of six months, and before the yearly renewal is due
	r.mu.Lock()
	r.now = r.now.AddDate(0, 6, 2)
	r.mu.Unlock()
	r.start()
	p = r.preview(r.endRoot(key))
	if !p.CanStart {
		t.Fatalf("after the day: %+v", p)
	}
	r.person.said = nil
	r.wish(r.endRoot(key))
	r.walk(r.over())
	r.clean()
	f = r.factsNow()
	if len(f.Company.Keys) != 2 || f.rootKey("root-a") != nil {
		t.Errorf("the root keys: %+v; said %q", f.Company.Keys, r.person.said)
	}
}

func setUpReplaceRoot(t *testing.T) (*rig, func(View) bool) {
	r, key := rootOnCards(t)
	r.wish(r.replaceRoot(key))
	return r, r.over()
}

func setUpEndRoot(t *testing.T) (*rig, func(View) bool) {
	r, key := rootOnCards(t)
	r.wish(r.replaceRoot(key))
	r.walk(r.over())
	r.stop()
	r.mu.Lock()
	r.now = r.now.AddDate(0, 6, 2)
	r.mu.Unlock()
	r.start()
	r.wish(r.endRoot(key))
	return r, r.over()
}

func TestEveryEndOfTheProgramOfAReplacedRootKey(t *testing.T) {
	endsAtEveryWrite(t, setUpReplaceRoot)
}

func TestEveryEndOfTheProgramOfTheEndOfARootKey(t *testing.T) { endsAtEveryWrite(t, setUpEndRoot) }

func TestReplacingARootKeyGoesOnAfterARestartAtEachStep(t *testing.T) {
	t.Parallel()
	r, key := rootOnCards(t)
	from := len(r.states)
	r.wish(r.replaceRoot(key))
	titles := r.restarts()
	r.clean()
	if len(titles) < 4 {
		t.Errorf("the program was ended at %q", titles)
	}
	f := r.factsNow()
	if len(f.Company.Keys) != 3 || r.doneRuns(from, RunAddRootKey) != 1 {
		t.Errorf("the root keys: %+v; said %q; faults %v", f.Company.Keys, r.person.said, r.faults)
	}
}
