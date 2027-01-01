//go:build linux

package app

import (
	"slices"
	"testing"

	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
)

// BroughtKeyAcrossAnEnd ends the key that was brought along, as stolen, and ends the program on the page that says to
// publish. The next start goes on from what the stored keeper holds, and the line is still left to do.
func BroughtKeyAcrossAnEnd(t *testing.T, stored func() Keeper) {
	t.Helper()
	r := newRig(t)
	r.stored = stored
	r.start()
	r.walk(func(v View) bool {
		return finished(v) && len(v.Owners) == 1 && len(v.Owners[0].Groups) == 1 && !anyPlan(r)
	})
	folder := r.keyFolderChoice()
	r.wish(r.broughtWish(wantStolen))
	ended := false
	r.person.mu.Lock()
	r.person.instead = func(title string) (string, error, bool) {
		if title == "Publish the new files now" && !ended {
			ended = true
			r.end()
			return "", errStopped, true
		}
		return "", nil, false
	}
	r.person.mu.Unlock()
	r.walkChoosingKeys(func(View) bool { return ended }, folder)
	r.stop()
	r.start()
	if !anyPlan(r) {
		t.Fatal("no plan was kept")
	}
	v := r.walk(r.over())
	if f := r.factsNow(); f.Brought == nil || !f.Brought.Ended || !slices.ContainsFunc(v.Left, func(l Left) bool { return l.Kind == leftPublishEnded }) {
		t.Errorf("the old key: %+v; left %+v; said %q", f.Brought, v.Left, r.person.said)
	}
	r.stop()
	r.clean()
}

// RootKeyAcrossAnEnd replaces a certificate root key and then ends the old one, and ends the program at each step of
// both, with the keeper that stored gives at each start. It is for a test of this folder that brings a keeper of another
// package.
func RootKeyAcrossAnEnd(t *testing.T, stored func() Keeper) {
	t.Helper()
	r := newRig(t)
	r.want, r.stored = rootWish, stored
	r.start()
	key := r.walk(finished).Owners[0].ID + "/root-main"
	r.rootCard("root-c", rootcardtest.Options{})

	from := len(r.states)
	r.wish(r.replaceRoot(key))
	titles := r.restarts()
	f := r.factsNow()
	if len(titles) < 4 || len(f.Company.Keys) != 3 || r.doneRuns(from, RunAddRootKey) != 1 {
		t.Fatalf("ended at %q; the root keys: %+v; said %q", titles, f.Company.Keys, r.person.said)
	}

	r.stop()
	r.mu.Lock()
	r.now = r.now.AddDate(0, 6, 2)
	r.mu.Unlock()
	r.start()
	// the end keeps no plan before its places are chosen: after an end of the program there it is asked for again
	r.wish(r.endRoot(key))
	at := func(v View) string {
		if g := v.Goal; g != nil && g.Open && g.Now.Phase != PhaseWork {
			return g.Steps[g.At].base().Title
		}
		return ""
	}
	first := at(r.walk(func(v View) bool { return at(v) != "" }))
	r.stop()
	r.start()
	r.wish(r.endRoot(key))
	second := at(r.walk(func(v View) bool { return at(v) != "" && at(v) != first }))
	r.stop()
	r.start()
	if !anyPlan(r) {
		t.Errorf("no plan was kept at %q", second)
	}
	r.walk(r.over())
	f = r.factsNow()
	if len(f.Company.Keys) != 2 || f.rootKey("root-a") != nil {
		t.Errorf("ended at %q and %q; the root keys: %+v; said %q; faults %v", first, second, f.Company.Keys, r.person.said, r.faults)
	}
	r.stop()
	r.clean()
}
