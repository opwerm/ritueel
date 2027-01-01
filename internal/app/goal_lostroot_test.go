//go:build linux

package app

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
)

// The goal "a root card is lost or stolen", walked with the made-up cards.

// lostRoot is the wish of the page of the card.
func (r *rig) lostRoot(name string) string {
	return `{"goal":"lost-root","card":"` + r.cardOf(name) + `"}`
}

// newRootCard puts one more root card that nobody named into the kit.
func (r *rig) newRootCard(name string) { r.rootCard(name, rootcardtest.Options{}) }

// endFolder copies the files that can end a key from the first stick to a folder that the person can choose.
func (r *rig) endFolder() string {
	r.t.Helper()
	to := r.computer.at("Documents", "ends")
	if err := os.MkdirAll(to, 0o700); err != nil {
		r.t.Fatal(err)
	}
	err := filepath.WalkDir(r.places.folders[0].Path, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasPrefix(filepath.Base(filepath.Dir(p)), noticeFolderName) {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(to, filepath.Base(p)), data, 0o600)
	})
	if err != nil {
		r.t.Fatal(err)
	}
	return pick("choose-use", r.computer.at("Documents"), "ends")
}

// factsNow are what the bundle of the person holds now.
func (r *rig) factsNow() *Facts {
	r.t.Helper()
	var keeper Keeper = r.keeper
	if r.stored != nil {
		keeper = r.s.cfg.Keeper
	}
	book, err := keeper.Read()
	if err != nil {
		r.t.Fatal(err)
	}
	f, err := readFacts(context.Background(), book, book.Owners[0].Bundles[0])
	if err != nil {
		r.t.Fatal(err)
	}
	return f
}

func TestALostStandbyRootCard(t *testing.T) {
	t.Parallel()
	r := made(t)
	r.newRootCard("root-c")
	r.wish(r.lostRoot("root-b"))
	p := r.preview(r.change)
	if !p.CanStart {
		t.Fatalf("the plan: %+v", p)
	}
	all := asJSON(t, p)
	for _, want := range []string{"standby", "one new card", "older ones too"} {
		if !strings.Contains(all, want) {
			t.Errorf("the plan says no %q: %s", want, all)
		}
	}
	if strings.Contains(all, "day-to-day cards. About") {
		t.Errorf("the day-to-day cards stay: %s", all)
	}
	r.unplug("root-b") // it is lost
	r.plug("root-a")
	v := r.walk(r.over())
	if !slices.ContainsFunc(v.Left, func(l Left) bool { return l.Kind == leftPublishEnded }) {
		t.Errorf("left to do: %+v", v.Left)
	}
	f := r.factsNow()
	if f.Standby != "root-c" || f.Published != "root-a" || f.Ended["root-b"] == "" {
		t.Errorf("published %s, standby %s, ended %v", f.Published, f.Standby, f.Ended)
	}
	if !r.holdsKeys("day-a") {
		t.Errorf("the day-to-day card stays")
	}
	// the touches that the preview says are those of the plan
	planned := 0
	for _, s := range r.states {
		if s.Goal != nil && s.Goal.Open && len(s.Goal.Now.Lines) > 0 {
			if step, ok := s.Goal.Steps[s.Goal.At].(*TouchStep); ok && step.Run == RunMainKeys {
				planned = step.Touches
			}
		}
	}
	if planned != standbyTouches {
		t.Errorf("the plan of the standby key has %d touches, and the preview says %d", planned, standbyTouches)
	}
	r.holdViews(map[string]func(View) bool{"lost-root-end": at("end-key", PhaseForm)})
}

func TestALostRootCardGoesOnAfterARestartAtEachStep(t *testing.T) {
	t.Parallel()
	r := made(t)
	r.newRootCard("root-c")
	r.wish(r.lostRoot("root-b"))
	r.unplug("root-b")
	r.plug("root-a")
	titles := r.restarts()
	if len(titles) < 5 {
		t.Errorf("the program was ended at %q", titles)
	}
	if f := r.factsNow(); f.Standby != "root-c" || f.Ended["root-b"] == "" {
		t.Errorf("standby %s, ended %v", f.Standby, f.Ended)
	}
	r.clean()
}

// A lost root card of a certificate root: its key goes off the list, the files for the machines are saved and named as work
// that is left, and a new card gets a root key, so that the root has two again.
func TestALostCertificateRootCard(t *testing.T) {
	t.Parallel()
	r, _ := aRoot(t)
	r.newRootCard("root-c")
	sheet := func(name string) CardSheet {
		_, v := r.view(0)
		id := r.cardOf(name)
		for _, c := range v.Changes.Cards {
			if c.ID == id {
				return c
			}
		}
		t.Fatalf("no sheet of %s", name)
		return CardSheet{}
	}
	if s := sheet("root-a"); s.Lost == nil || !s.Lost.Root {
		t.Fatalf("the page of the card: %+v", s)
	}
	r.wish(r.lostRoot("root-a"))
	p := r.preview(r.change)
	if !p.CanStart {
		t.Fatalf("the plan: %+v", p)
	}
	r.unplug("root-a") // it is lost
	v := r.walk(r.over())
	if !slices.ContainsFunc(v.Left, func(l Left) bool { return l.Kind == leftPublishEnded }) {
		t.Errorf("left to do: %+v", v.Left)
	}
	if f := r.factsNow(); f.Ended["root-a"] == "" || len(f.Company.Keys) != 2 || f.rootKey("root-b") == nil || f.rootKey("root-c") == nil {
		t.Errorf("ended %v, root keys %+v", f.Ended, f.Company.Keys)
	}
	if s := sheet("root-a"); s.Lost != nil || s.Gone == nil {
		t.Errorf("the page of the lost card: %+v", s)
	}
	// Two good root keys again: either card can be lost.
	if p := r.preview(r.lostRoot("root-b")); !p.CanStart {
		t.Errorf("the second root key cannot be ended: %+v", p)
	}
	r.clean()
}

func TestALostCertificateRootCardGoesOnAfterARestartAtEachStep(t *testing.T) {
	t.Parallel()
	r, _ := aRoot(t)
	r.newRootCard("root-c")
	r.wish(r.lostRoot("root-a"))
	r.unplug("root-a")
	titles := r.restarts()
	if len(titles) < 5 {
		t.Errorf("the program was ended at %q", titles)
	}
	if f := r.factsNow(); f.Ended["root-a"] == "" || len(f.Company.Keys) != 2 || f.rootKey("root-c") == nil {
		t.Errorf("ended %v, root keys %+v", f.Ended, f.Company.Keys)
	}
	r.clean()
}

func TestALostPublishedRootCard(t *testing.T) {
	t.Parallel()
	r := made(t)
	r.newRootCard("root-c")
	r.wish(r.lostRoot("root-a"))
	p := r.preview(r.change)
	all := asJSON(t, p)
	for _, want := range []string{"published main key", "never written again", "new card"} {
		if !strings.Contains(all, want) {
			t.Errorf("the plan says no %q: %s", want, all)
		}
	}
	r.unplug("root-a")
	r.plug("root-b")
	r.walk(r.over())
	f := r.factsNow()
	if f.Published != "root-b" || f.Standby != "root-c" || f.Ended["root-a"] == "" || !f.Cards["day-b"].Keys || !f.Cards["day-b"].Loaded || f.Cards["day-a"].Keys {
		b, _ := json.Marshal(f.Cards)
		t.Errorf("published %s, standby %s, ended %v, cards %s", f.Published, f.Standby, f.Ended, b)
	}
}
