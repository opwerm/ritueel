//go:build linux

package app

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/bundle"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/window"
	"ritueel.id/ritueel/internal/window/question"
)

func TestAnActThatDoesNotBelongHereIsRefused(t *testing.T) {
	r := newRig(t)
	r.start()
	for text, want := range map[string]error{
		`{"do":"dance"}`:               window.ErrMessage,
		`{"do":"stop","card":"x"}`:     window.ErrMessage,
		`{"do":"start"}`:               window.ErrNotNow,
		`{"do":"stop"}`:                window.ErrNotNow,
		`{"do":"continue"}`:            window.ErrNotNow,
		`{"do":"next"}`:                window.ErrNotNow,
		`{"do":"ask","kind":"yes"}`:    window.ErrNotNow,
		`{"do":"publish-open"}`:        window.ErrMessage,
		`{"do":"publish-next"}`:        window.ErrNotNow,
		`{"do":"change-place","at":0}`: window.ErrNotNow,
		`{"do":"old-key-file"}`:        window.ErrNotNow,
		`{"do":"old-key-none"}`:        window.ErrNotNow,
		`{"do":"open-keys"}`:           window.ErrNotNow,
		`{"do":"sign-choose"}`:         window.ErrNotNow,
		`{"do":"link","to":{"page":"guide","slug":"main-keys-on-cards"}}`:                                   window.ErrNotNow,
		`{"do":"link","to":"https://example.org"}`:                                                          window.ErrMessage,
		`{"do":"card-placed","card":"root-a"}`:                                                              window.ErrNotNow,
		`{"do":"start","want":{"way":"gpg","place":"cards","days":0,"old":true,"cloudSign":false}}`:         window.ErrMessage,
		`{"do":"start","want":{"way":"gpg","place":"cards","days":4,"old":true,"cloudSign":false}}`:         window.ErrMessage,
		`{"do":"who","name":"Quokka Tester (TEST ONLY)","address":"quokka@example.org"}`:                    window.ErrNotNow,
		`{"do":"start","want":{"way":"certificate","place":"cards","days":1,"old":true,"cloudSign":false}}`: window.ErrNotNow,
	} {
		if err := r.do(text); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", text, err, want)
		}
	}
	if b, _ := r.keeper.Read(); b.Plan != nil || len(b.Owners) > 0 {
		t.Error("a refused act left something behind")
	}
}

func TestAKeyWithoutAnOldOneHasItsOwnPreview(t *testing.T) {
	r := newRig(t)
	s := r.start()
	m, err := window.NewMessage(`{"way":"gpg","place":"cards","days":2,"old":false,"cloudSign":false}`)
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.Preview(context.Background(), m)
	if err != nil {
		t.Fatal(err)
	}
	if plan := p.(Preview).Plan; !plan.CanStart || plan.Why != "" || len(plan.Rows) != 5 {
		t.Errorf("the plan: %+v", plan)
	}
	holdView(t, "preview-gpg-cards-first", p)
}

func TestAProgramDoesNotStartOnWhatItCannotRead(t *testing.T) {
	r := newRig(t)
	r.keeper.fails = errors.New("the list is damaged")
	if _, err := New(t.Context(), Config{Keeper: r.keeper, Readers: r.readers(), Now: r.clock}); !errors.Is(err, r.keeper.fails) {
		t.Errorf("a list that cannot be read: %v", err)
	}
	r.keeper.fails, r.keeper.book.Plan = nil, &Plan{Goal: "another goal", Dir: r.keeper.dir}
	if _, err := New(t.Context(), Config{Keeper: r.keeper, Readers: r.readers(), Now: r.clock}); err == nil {
		t.Error("a plan of an unknown goal was taken")
	}
	r.keeper.book.Plan = &Plan{Goal: "first-gpg", Dir: r.keeper.dir, Roots: []string{"root-a"}}
	if _, err := New(t.Context(), Config{Keeper: r.keeper, Readers: r.readers(), Now: r.clock}); err == nil {
		t.Error("a plan without its cards was taken")
	}
}

// answers gives other answers than the right ones, each one once.
func (p *person0) answers(other map[string]string) {
	p.instead = func(title string) (string, error, bool) {
		p.mu.Lock()
		defer p.mu.Unlock()
		secret, ok := other[title]
		delete(other, title)
		if secret == "no" {
			return "", question.ErrNo, ok
		}
		return secret, nil, ok
	}
}

// read reports whether the person had to read a sentence with the words.
func (p *person0) read(words string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.ContainsFunc(p.said, func(s string) bool { return strings.Contains(s, words) })
}

func opened(v View) bool {
	return at(StepOldKey, PhaseForm, func(n Now) bool { return n.OldKey != nil && n.OldKey.Opened != nil })(v)
}

func TestAnOldKeyThatIsNotTakenLeavesNothingBehind(t *testing.T) {
	r := newRig(t)
	right := r.places.keys[0]
	noKey := Spot{Name: "holiday.jpg", Path: filepath.Join(r.keeper.dir, "holiday.jpg")}
	if err := os.WriteFile(noKey.Path, []byte("a picture"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.oldKey("Quokka Tester")
	real := r.places.keys[0]
	r.places.keys = nil
	r.start()
	empty := r.walk(at(StepOldKey, PhaseForm))
	if o := empty.Goal.Now.OldKey; !o.NoFile || empty.Goal.Now.Ask != nil {
		t.Errorf("no file is there: %+v", empty.Goal.Now)
	}
	for _, c := range []struct {
		spot Spot
		says string
	}{{noKey, "not an exported secret GPG key"}, {Spot{Name: "gone.gpg", Path: filepath.Join(r.keeper.dir, "gone.gpg")}, "cannot be read"}, {real, "test keys on test cards only"}} {
		r.places.set(c.spot)
		for _, late := range []string{`{"do":"ask","kind":"yes"}`, `{"do":"ask","kind":"new-pin"}`, `{"do":"ask","kind":"old-key","id":"x"}`} {
			if err := r.do(late); !errors.Is(err, window.ErrNotNow) {
				t.Errorf("a press for another question: %v", err)
			}
		}
		r.walk(at(StepOldKey, PhaseForm, func(n Now) bool { return n.OldKey.File == c.spot.Name }))
		r.walk(func(View) bool { return r.person.read(c.says) }) // the walker goes round until then
	}
	if b, _ := r.keeper.Read(); b.Plan != nil || len(b.Owners) > 0 {
		t.Error("a key that was not taken left something behind")
	}

	// a no and a wrong passphrase leave the person where they are
	r.oldKey(testName)
	if r.places.keys[0] != right {
		t.Fatal("the file has another name")
	}
	r.person.answers(map[string]string{"Open your old key": "no"})
	r.walk(opened)
	r.person.answers(map[string]string{"Open your old key": "another-passphrase"})
	if err := r.do(`{"do":"old-key-other"}`); err != nil {
		t.Fatal(err)
	}
	r.walk(at(StepOldKey, PhaseForm, func(n Now) bool { return n.Ask != nil }))
	r.walk(opened)
	if n := r.person.count("Open your old key"); n != 4 {
		t.Errorf("the passphrase was asked %d times", n)
	}

	// nothing was agreed on, so a stop forgets it all
	if err := r.do(`{"do":"stop"}`); err != nil {
		t.Fatal(err)
	}
	r.view(0)
	for _, v := r.view(0); v.Goal != nil; _, v = r.view(0) {
	}
	r.clean()
}

func TestARefusalCostsNothingAndTheGoalGoesOn(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	delete(r.days, serials["strange"])
	r.rootCard("strange", rootcardtest.Options{PIN: "hq4tz9"}) // the card of somebody else
	r.start()
	r.person.answers(map[string]string{
		"Choose the PIN of root-a": "123456",
		"PIN of root-b":            "wrong1",
	})
	saw := map[string]bool{}
	first := func(what string, is bool) bool {
		if !is || saw[what] {
			return false
		}
		saw[what] = true
		return true
	}

	// two new cards at once: the person takes one of them out, and the one that stays is not new
	r.walk(at("new-card", PhasePlug))
	r.plug("root-a")
	r.plug("strange")
	for n, v := r.view(0); v.Goal.Now.FreshSeen != 2; n, v = r.view(n) {
	}
	if _, v := r.view(0); v.Goal.Now.Phase != PhasePlug || v.Goal.Now.Ask != nil {
		t.Errorf("one of two new cards was chosen: %+v", v.Goal.Now)
	}
	r.unplug("root-a")
	for n, _ := r.view(0); !r.person.read("has a PIN already"); n, _ = r.view(n) {
	}

	var held *fsx.Writer
	r.walk(func(v View) bool {
		if v.Goal == nil || !v.Goal.Open {
			return false
		}
		now, step := v.Goal.Now, v.Goal.Steps[v.Goal.At]
		switch {
		case first("known card", now.Phase == PhasePlug && step.base().Title == "Make root-b ready"):
			if !slices.Contains(now.Wrong, "root-a") || now.Ask != nil {
				t.Errorf("root-a stands in the computer: %+v", now)
			}
		case first("another card", now.Phase == PhaseCards && len(now.Extra) > 0):
			if !slices.Equal(now.Extra, []string{""}) || now.Ask != nil {
				t.Errorf("a card that takes no part: %+v", now)
			}
			holdView(t, "run-extra", v)
		case first("second program", now.Phase == PhaseReady && step.base().Title == "Make the two main keys"):
			var err error
			if held, err = next.OpenToWrite(r.s.dir); err != nil {
				t.Fatal(err)
			}
		case now.Phase == PhaseMissed && held != nil:
			if err := held.Close(); err != nil {
				t.Fatal(err)
			}
			held = nil
		case first("missed", now.Phase == PhaseMissed):
			holdView(t, "run-missed", v)
		}
		// A wrong PIN of a root card leaves two tries, and with two no ceremony sends one. The page asks for it once more.
		return r.person.count("Check the PIN of root-b") > 0
	})
	r.stop() // the goal goes on from here, and holds the window while it does
	// the card of somebody else stays plugged in, so the step of root-b says it once more
	want := []string{"has a PIN already", "every new card has", "has a PIN already", "Another ritueel works", "refused the PIN"}
	if len(r.person.said) != len(want) {
		t.Fatalf("the person read %q", r.person.said)
	}
	for i, part := range want {
		if !strings.Contains(r.person.said[i], part) {
			t.Errorf("sentence %d is %q, want %q", i, r.person.said[i], part)
		}
	}
	for _, what := range []string{"known card", "another card", "second program", "missed"} {
		if !saw[what] {
			t.Errorf("the walk did not see: %s", what)
		}
	}
	// Verify is not in the list: without a PIN it reads how many tries are left, and that is how the card is looked at.
	card := r.roots[serials["strange"]]
	if s := card.State(); s.PIN.TriesLeft != s.PIN.Tries || !card.PINIs([]byte("hq4tz9")) {
		t.Errorf("a PIN was sent to the card of somebody else: %+v", s.PIN)
	}
	for _, c := range []rootcardtest.Command{rootcardtest.ChangeReference, rootcardtest.GenerateKey, rootcardtest.PutData,
		rootcardtest.DeleteKey, rootcardtest.SetManagementKey, rootcardtest.Authenticate} {
		if n := card.Received(c); n != 0 {
			t.Errorf("the card of somebody else got %d commands of the kind %v", n, c)
		}
	}
	r.clean()
}

// The app of today makes no real root key: not on a new card, and not in a bundle that another build began.
func TestARealRootCardIsRefused(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.oldKey("Quokka Tester")
	r.real = true
	before := r.roots[serials["root-a"]].Received(rootcardtest.AnyCommand) // the model greets its own card
	r.start()
	r.walk(func(v View) bool { return at("new-card", PhasePlug)(v) })
	r.stop()

	r.real = false
	s := r.start()
	r.walk(func(View) bool { r.person.mu.Lock(); defer r.person.mu.Unlock(); return len(r.person.said) > 0 })
	if said := r.person.said[0]; !strings.Contains(said, realRefused) {
		t.Errorf("the person read %q", said)
	}
	for r.view(0); r.led(); {
	}
	if v := r.last(); v.Goal == nil || v.Goal.Open {
		t.Error("the goal goes on")
	}
	r.plug("root-a")
	r.clean()

	// the gate before a run, for a card file that somebody wrote by hand
	l := &Leader{s: s}
	if err := wantRootCard(s.dir, "root-a", openpgpapp.Serial(serials["root-a"]), 0, l.person(), r.clock()); err != nil {
		t.Fatal(err)
	}
	if err := s.look(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := l.plan(t.Context(), Ceremony{Kind: next.RootCardAdoption, Card: "root-a"}); !errors.Is(err, errRealCard) {
		t.Errorf("the plan for a real root card: %v", err)
	}
	s.cfg.RealRootCards = true
	for name, c := range map[string]Ceremony{"another kind": {Kind: next.MainKeys}, "another card": {Kind: next.RootCardAdoption, Card: "root-b"}} {
		if _, err := l.plan(t.Context(), c); !errors.Is(err, errOtherCeremony) {
			t.Errorf("%s: %v", name, err)
		}
	}
	p, err := l.plan(t.Context(), Ceremony{Kind: next.RootCardAdoption, Card: "root-a"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.bundle.Close() }()
	if _, err := p.opens.only(s.cfg.Readers.Cards).Root(t.Context(), serials["strange"], 2); !errors.Is(err, errOtherCard) {
		t.Errorf("a run opened another card: %v", err)
	}
	if n := r.roots[serials["root-a"]].Received(rootcardtest.AnyCommand); n != before {
		t.Errorf("the real root card got %d commands", n-before)
	}
}

func (r *rig) led() bool {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	return r.s.lead != nil
}

func (r *rig) last() View {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.states[len(r.states)-1]
}

// A day-to-day card with too few tries, or with a PIN of somebody, is not taken, and gets no PIN.
func TestADayCardThatIsNotNewIsNotTaken(t *testing.T) {
	r := newRig(t)
	s := r.start()
	r.plug("day-a")
	r.days[serials["day-a"]].model.SetTries(2, 0, 3)
	c := NewCard{Name: "day-a", Role: RoleDay}
	_, err := (&Leader{s: s}).lookAtNew(t.Context(), c, openpgpapp.Serial(serials["day-a"]), false)
	if err == nil || !strings.Contains(newCardSentence(err), "too few tries") {
		t.Errorf("two tries: %v", err)
	}
	for _, sent := range r.days[serials["day-a"]].model.Log() {
		if sent.INS == 0x20 && sent.Lc > 0 || sent.INS == 0xDA || sent.INS == 0x24 {
			t.Errorf("the card got %s", sent)
		}
	}
}

// A program can end at each step of the making of a bundle. The next one makes the same bundle of what it finds.
func TestAHalfMadeBundleIsMadeAgain(t *testing.T) {
	now := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	p := person{name: testName, address: testAddress, test: true}
	start := func(dir string) {
		t.Helper()
		if err := startBundle(dir, p, strings.Repeat("ab", 20), now); err != nil {
			t.Fatal(err)
		}
	}
	files := func(dir string) map[string]string {
		t.Helper()
		out := map[string]string{}
		err := fs.WalkDir(os.DirFS(dir), ".", func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || fsx.HasTempPrefix(d.Name()) {
				return err
			}
			data, err := os.ReadFile(filepath.Join(dir, path))
			out[path] = string(data)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	whole := filepath.Join(t.TempDir(), "keys")
	start(whole)
	want := files(whole)

	starter, err := bundle.Starter(starterOf(p, now))
	if err != nil {
		t.Fatal(err)
	}
	for cut := range 3 + len(starter) + 1 { // the folder, the two folders in it, the files, and at last a file that got no name yet
		dir := filepath.Join(t.TempDir(), "keys")
		for i, folder := range []string{".", "want", "want/roots"} {
			if i > cut {
				break
			}
			if err := os.Mkdir(filepath.Join(dir, folder), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		for i, f := range starter {
			path := filepath.Join(dir, f.Path)
			if i+2 == cut-1 {
				path = filepath.Join(filepath.Dir(path), fsx.TempPrefix+"abcdefghijk")
			} else if i+2 >= cut {
				break
			}
			if err := os.WriteFile(path, f.Data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if f, err := readFacts(t.Context(), Book{}, dir); err != nil || !f.Started || f.Adopted {
			t.Errorf("cut %d: a half-made bundle: %+v, %v", cut, f, err)
			continue
		}
		start(dir)
		if got := files(dir); !maps.Equal(got, want) {
			t.Errorf("cut %d: the bundle has the files %q, want %q", cut, slices.Sorted(maps.Keys(got)), slices.Sorted(maps.Keys(want)))
		}
		if f, err := readFacts(t.Context(), Book{}, dir); err != nil || f.Name != testName || !f.Test {
			t.Errorf("cut %d: the bundle that was made again: %+v, %v", cut, f, err)
		}
	}
}

func TestASecondCopyIsReadBackAndNeverWritesOver(t *testing.T) {
	from, to := t.TempDir(), t.TempDir()
	if err := copyFiles(from, to); err == nil {
		t.Error("an empty first copy was taken")
	}
	put := func(dir, text string) {
		if err := os.WriteFile(filepath.Join(dir, "end.asc"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put(from, "the file")
	for range 2 { // a second time finds its own copy
		if err := copyFiles(from, to); err != nil {
			t.Fatal(err)
		}
	}
	put(to, "a file of somebody else")
	if err := copyFiles(from, to); err == nil {
		t.Error("another file was written over")
	}
	if got, _ := os.ReadFile(filepath.Join(to, "end.asc")); string(got) != "a file of somebody else" {
		t.Errorf("the file of somebody else is now %q", got)
	}
}
