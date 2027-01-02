//go:build linux

package app

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/requesttest"
	"ritueel.id/ritueel/internal/next"
)

// "End this plan" for each goal: what the page says before it, what is there after it, and what can be done next. The goal of the
// first GPG key is in endplan_test.go.

// endAt walks to the first state that here accepts, stops there, and ends the plan. It gives the words of the stopped plan and the
// state after the end.
func (r *rig) endAt(here func(View) bool) (EndWords, View) {
	r.t.Helper()
	stopped := false
	var words EndWords
	r.walk(func(v View) bool {
		g := v.Goal
		if g == nil {
			return false
		}
		if g.Open && !stopped && here(v) {
			stopped = true
			r.s.lead(errStopped)
		}
		if !g.Open && stopped && g.End != nil {
			words = *g.End
			return true
		}
		return false
	})
	if err := r.do(`{"do":"end-plan"}`); err != nil {
		r.t.Fatal(err)
	}
	after := r.walk(func(v View) bool { return v.Goal == nil })
	if after.Just == nil || after.Just.Ended == nil || r.kept().Plan != nil {
		r.t.Fatalf("the plan is not ended: %s", asJSON(r.t, after))
	}
	if !slices.Equal(after.Just.Ended.Notes, words.Stays) {
		r.t.Errorf("before the end the page says %q, after it %q", words.Stays, after.Just.Ended.Notes)
	}
	return words, after
}

// atStep is a step that waits for the person, with the word in its title.
func atStep(word string) func(View) bool {
	return func(v View) bool {
		g := v.Goal
		return g != nil && strings.Contains(g.Steps[g.At].base().Title, word) && (g.Now.Phase == PhaseForm || g.Now.Ask != nil)
	}
}

// waiting is the ceremony that the files of the first bundle wait for.
func (r *rig) waiting() next.Kind {
	r.t.Helper()
	book := r.kept()
	f, err := readFacts(r.t.Context(), book, book.Owners[0].Bundles[0])
	if err != nil {
		r.t.Fatal(err)
	}
	f.now, f.env = r.s.cfg.Now, r.s.env()
	due, err := dueNow(f)
	if err != nil {
		r.t.Fatal(err)
	}
	return due
}

func says(t *testing.T, words EndWords, all ...string) {
	t.Helper()
	text := strings.Join(words.Stays, " ") + " " + words.Later
	for _, want := range all {
		if !strings.Contains(text, want) {
			t.Errorf("not said: %q in %q", want, text)
		}
	}
}

func kinds(left []Left) (out []string) {
	for _, l := range left {
		out = append(out, strings.TrimSpace(l.Kind+" "+l.Card))
	}
	return out
}

func TestEndingTheFirstKeysAfterTheMainKeys(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.start()
	words, _ := r.endAt(atStep("Make the keys of day-a"))
	says(t, words, "Your main keys are made", "still wait for a step", "ritueel apply", "root-a and root-b in two different places")
	if r.waiting() == next.Nothing {
		t.Error("nothing waits, so the page says too much")
	}
}

func TestEndingTheGoalOfARoot(t *testing.T) {
	t.Parallel()
	t.Run("before its keys", func(t *testing.T) {
		t.Parallel()
		r := newRig(t)
		r.want = rootWish
		r.start()
		words, _ := r.endAt(atStep("Make the two root keys"))
		says(t, words, "No root key is made.", "ykman piv reset")
	})
	t.Run("a root card with a root on it", func(t *testing.T) {
		t.Parallel()
		r := newRig(t)
		r.want = rootWish
		r.start()
		words, after := r.endAt(atStep("Take your root certificate"))
		says(t, words, "Your certificate root is made: root-a and root-b", "does not offer this goal again")
		if len(after.Owners) != 1 || len(after.Owners[0].Groups) != 1 {
			t.Errorf("the root is not on the first page: %s", asJSON(t, after.Owners))
		}
	})
}

func TestEndingASignature(t *testing.T) {
	t.Parallel()
	stopped := func(t *testing.T, at func(View) bool) (*rig, EndWords, View) {
		r, _ := aRoot(t)
		r.files(requesttest.NewPlain(t, "mesh").Files())
		r.sign = &signer{program: "openbao", file: "mesh.csr.pem"}
		r.startSign()
		words, after := r.endAt(at)
		return r, words, after
	}
	t.Run("a request in the bundle that nothing signed", func(t *testing.T) {
		t.Parallel()
		r, words, _ := stopped(t, atStep("Sign the certificate"))
		says(t, words, "Nothing is signed.", "taken out")
		if due := r.waiting(); due != next.Nothing {
			t.Errorf("the files still wait for %v", due)
		}
	})
	// after a new start ritueel does not know which files it wrote, so it removes none and says so
	t.Run("the same, ended after a new start", func(t *testing.T) {
		t.Parallel()
		r, _ := aRoot(t)
		r.files(requesttest.NewPlain(t, "mesh").Files())
		r.sign = &signer{program: "openbao", file: "mesh.csr.pem"}
		r.startSign()
		r.walk(atStep("Sign the certificate"))
		r.stop()
		r.start()
		if err := r.do(`{"do":"end-plan"}`); err != nil {
			t.Fatal(err)
		}
		r.walk(func(v View) bool { return v.Goal == nil })
		if !exists(filepath.Join(r.bundle(), "requests/mesh/mesh.csr.pem")) {
			t.Error("a file that this run did not write is removed")
		}
	})
	t.Run("a signed certificate", func(t *testing.T) {
		t.Parallel()
		_, words, after := stopped(t, atStep("Save the answer"))
		says(t, words, "Your root has signed the certificate of mesh", "requests/mesh")
		if got := kinds(after.Left); !slices.Contains(got, leftCardPlace) {
			t.Errorf("left %q", got)
		}
	})
}

func TestEndingAOneMoreCard(t *testing.T) {
	t.Parallel()
	r := made(t)
	r.wish(r.addCard())
	words, after := r.endAt(atStep("Put the key for your mail"))
	says(t, words, "day-b has its keys", "The key for your mail is not on day-b", "ritueel apply")
	if got := kinds(after.Left); !slices.Contains(got, leftCardPlace+" root-a") || !slices.Contains(got, leftCalendar) {
		t.Errorf("left %q", got)
	}
	if p := r.preview(r.addCard()); p.CanStart {
		t.Error("the window offers one more card while the files wait")
	}
}

func TestEndingALostCard(t *testing.T) {
	t.Parallel()
	r := made(t)
	r.wish(r.lostCard("day-a"))
	words, after := r.endAt(atStep("A new card"))
	says(t, words, "The keys of day-a are ended.", "cannot be taken back", "Add a day-to-day card")
	if got := kinds(after.Left); !slices.Contains(got, leftCardPlace+" root-a") || !slices.Contains(got, leftNoDayCard) {
		t.Errorf("left %q", got)
	}
	if p := r.preview(r.addCard()); !p.CanStart {
		t.Errorf("the way that the page names is closed: %s", p.Why)
	}
}

func TestEndingARenewal(t *testing.T) {
	t.Parallel()
	r := madeAndDue(t)
	r.wish(r.renew())
	words, after := r.endAt(atStep("back in its place"))
	says(t, words, "Your keys have their new last days", "cannot be taken back")
	if got := kinds(after.Left); !slices.Contains(got, leftCardPlace+" root-a") || !slices.Contains(got, leftCalendar) {
		t.Errorf("left %q", got)
	}
}
