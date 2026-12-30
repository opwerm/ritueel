package app

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/window/question"
)

const sharedRootWish = `{"way":"root","place":"cards","days":1,"old":false,"cloudSign":false}`

// aKeyOnTwoRootCards is a rig whose person has main keys on two root cards, and no certificate root.
func aKeyOnTwoRootCards(t *testing.T) *rig {
	t.Helper()
	r := newRig(t)
	r.start()
	r.walk(finished)
	return r
}

// rootOnMyCards starts the goal "a certificate root" on the cards of the key.
func (r *rig) rootOnMyCards() Preview {
	r.t.Helper()
	r.mu.Lock()
	r.states, r.want = nil, sharedRootWish
	r.mu.Unlock()
	p := preview(r.t, r.s, sharedRootWish)
	if !p.Plan.CanStart || !slices.Equal(p.Pair, []string{"root-a", "root-b"}) {
		r.t.Fatalf("the preview %s", asJSON(r.t, p))
	}
	n, _ := r.view(0)
	if err := r.do(`{"do":"start","want":` + sharedRootWish + `}`); err != nil {
		r.t.Fatal(err)
	}
	for {
		var v View
		if n, v = r.view(n); v.Goal != nil {
			return p
		}
	}
}

// tree are the files of a folder with their bytes.
func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		data, err := os.ReadFile(path)
		rel, _ := filepath.Rel(dir, path)
		out[filepath.ToSlash(rel)] = string(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func madeRoot(v View) bool { return finished(v) && v.Just.Made == wayRoot }

// The certificate root on the two root cards that hold the main keys, stopped and gone on with at each step. The bundle of the key gets the two
// requests, their answers and the records of them, and no file of it changes. Then there is no room on the cards for a second root.
func TestTheCertificateRootOnTheCardsOfTheGPGKey(t *testing.T) {
	r := aKeyOnTwoRootCards(t)
	person := r.bundle()
	before := tree(t, person)
	holdView(t, "preview-root-mine", r.rootOnMyCards())
	stopped := map[string]bool{}
	for {
		var at string
		v := r.walk(func(v View) bool {
			if madeRoot(v) {
				return true
			}
			g := v.Goal
			if g == nil || !g.Open || g.Now.Phase == PhaseWork || g.Now.Phase == PhaseRun {
				return false
			}
			at = g.Steps[g.At].base().Kind + " " + string(g.Now.Phase)
			return !stopped[at]
		})
		if madeRoot(v) {
			break
		}
		stopped[at] = true
		r.stop()
		r.start()
	}
	if len(stopped) < 6 {
		t.Errorf("stopped at %v", stopped)
	}
	if len(r.person.said) > 0 {
		t.Errorf("said %q", r.person.said)
	}
	after := tree(t, person)
	for path, data := range before {
		if after[path] != data {
			t.Errorf("the bundle of the key: %s is another one", path)
		}
	}
	for path := range after {
		if _, old := before[path]; !old && !strings.HasPrefix(path, "history/") && !strings.HasPrefix(path, "requests/card-secrets-root-") {
			t.Errorf("the bundle of the key got %s", path)
		}
	}
	r.holdViews(map[string]func(View) bool{
		"root-mine-cards": at("touch", PhaseCards),
		"root-mine-run":   at("touch", PhaseRun, func(n Now) bool { return n.Waits != nil && n.Touched == 7 }),
	})
	owners := r.keeper.book.Owners
	if len(owners) != 1 || len(owners[0].Bundles) != 2 {
		t.Fatalf("the owners %+v", owners)
	}
	r.clean()
	// the page of each card shows both of its keys
	last := r.walk(func(v View) bool {
		return madeRoot(v) && len(v.Owners) == 1 && len(v.Owners[0].Groups) == 2 && !anyPlan(r)
	})
	holdView(t, "root-mine-made", last)
	for _, name := range []string{"root-a", "root-b"} {
		i := slices.IndexFunc(last.Cards, func(c Card) bool { return c.Name == name })
		if i < 0 || !strings.Contains(asJSON(t, last.Cards[i]), "A root key of "+testRoot) || !strings.Contains(asJSON(t, last.Cards[i]), "main key") {
			t.Errorf("the card %s: %s", name, asJSON(t, last.Cards))
		}
	}

	// a second root finds the place on the cards taken: nothing is written and no card is changed
	before = tree(t, person)
	r.rootOnMyCards()
	r.walk(func(v View) bool { return v.Goal != nil && v.Goal.Open && v.Goal.Now.Phase == PhaseMissed })
	if said := strings.Join(r.person.said, "\n"); !strings.Contains(said, "root-a holds a key already") {
		t.Errorf("said %q", said)
	}
	if after := tree(t, person); asJSON(t, after) != asJSON(t, before) {
		t.Errorf("the refusal changed the bundle of the key")
	}
}

// What stands in the way of a root on the cards of the key: a request that somebody else put into the bundle of the key, a "no", and a missed
// touch. After the first two the bundle of the key is as it was, byte for byte.
func TestTheRootOnTheCardsOfTheKeyRemovesOnlyWhatItWrote(t *testing.T) {
	r := aKeyOnTwoRootCards(t)
	person := r.bundle()
	files := func() string {
		out := tree(t, person)
		for path := range out {
			if strings.HasPrefix(path, "history/") {
				delete(out, path)
			}
		}
		return asJSON(t, out)
	}

	request, _ := secretsFiles("root-b")
	if err := writeOwn(person, request, []byte("another one\n")); err != nil {
		t.Fatal(err)
	}
	before := files()
	r.rootOnMyCards()
	r.walk(func(View) bool {
		r.person.mu.Lock()
		defer r.person.mu.Unlock()
		return strings.Contains(strings.Join(r.person.said, "\n"), "another request for the card root-b")
	})
	if files() != before {
		t.Errorf("another request: the bundle of the key changed")
	}
	r.stop()
	if err := os.Remove(filepath.Join(person, filepath.FromSlash(request))); err != nil {
		t.Fatal(err)
	}

	before = files()
	r.start()
	r.person.instead = func(title string) (string, error, bool) {
		if title == "Type your passphrase for ritueel" {
			return "", nil, false
		}
		return "", question.ErrNo, true
	}
	r.walk(func(v View) bool { return v.Goal != nil && v.Goal.Open && v.Goal.Now.Phase == PhaseMissed })
	if files() != before {
		t.Errorf("a no: the bundle of the key changed")
	}

	r.person.mu.Lock()
	r.person.instead = nil
	r.person.mu.Unlock()
	missed := false
	r.on = func(v View) {
		if g := v.Goal; !missed && g != nil && g.Now.Phase == PhaseRun && g.Now.Touched == 6 {
			missed = true
			r.roots[serials["root-a"]].NoTouch()
		}
	}
	r.walk(func(v View) bool { return missed && v.Goal != nil && v.Goal.Now.Phase == PhaseMissed })
	r.roots[serials["root-a"]].Touch()
	r.walk(madeRoot)
	if !slices.Contains(r.person.asked, "Delete the unfinished key") {
		t.Errorf("asked %q", r.person.asked)
	}
}
