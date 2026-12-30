//go:build linux

package app

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

const practiseGPG = `{"goal":"practise","way":"gpg"}`

// practiseRig is a rig whose program has a practice list of its own, and whose cards have both of their parts.
func practiseRig(t *testing.T) (*rig, *memory) {
	t.Helper()
	r := newRig(t)
	practice := &memory{dir: t.TempDir()}
	r.practice = practice
	for _, name := range []string{"root-a", "root-b"} {
		r.dayCard(name, openpgpcardtest.Options{})
	}
	for _, name := range []string{"day-a", "day-b", "strange"} {
		r.rootCard(name, rootcardtest.Options{})
	}
	r.change = practiseGPG
	return r, practice
}

// practised holds that a practice was led to its end.
func (r *rig) practised() View {
	r.t.Helper()
	return r.walk(func(v View) bool { return v.Goal == nil && v.Practice != nil })
}

// notTaken asks for a practice and gives what the program says when it does not take a card.
func (r *rig) notTaken() string {
	r.t.Helper()
	r.sent = false
	r.walk(func(View) bool {
		r.person.mu.Lock()
		defer r.person.mu.Unlock()
		return len(r.person.said) > 0
	})
	r.person.mu.Lock()
	defer r.person.mu.Unlock()
	return strings.Join(r.person.said, " ")
}

func TestThePlanOfAPracticeSaysWhatItIs(t *testing.T) {
	t.Parallel()
	r, _ := practiseRig(t)
	r.start()
	for _, way := range []string{"gpg", "root"} {
		p := r.preview(`{"goal":"practise","way":"` + way + `"}`)
		if !p.CanStart || len(p.Rows) != 4 {
			t.Fatalf("%s: the plan of a practice: %s", way, asJSON(t, p))
		}
		for _, words := range []string{"spare cards", "TEST ONLY", "nothing is sent", "Try it"} {
			if !strings.Contains(p.Lead, words) {
				t.Errorf("%s: the lead does not say %q: %s", way, words, p.Lead)
			}
		}
	}
}

func TestAProgramWithoutAPracticeListDoesNotPractise(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.start()
	p := r.preview(practiseGPG)
	if p.CanStart || p.NotBuilt == "" {
		t.Errorf("a program without a practice list offers to practise: %s", asJSON(t, p))
	}
}

func TestAPracticeKeepsItsKeysApartAndLeavesTheRealOnesAlone(t *testing.T) {
	t.Parallel()
	r, practice := practiseRig(t)
	r.real = true // the switch for real root cards is on, and practising stays test-only
	s := r.start()
	v := r.practised()

	book, err := r.keeper.Read()
	if err != nil || len(book.Owners) != 0 || len(book.Cards) != 0 || book.Plan != nil {
		t.Errorf("the real list was touched: %+v, %v", book, err)
	}
	kept, err := practice.Read()
	if err != nil || len(kept.Owners) != 1 || len(kept.Cards) != 3 || kept.Plan != nil {
		t.Fatalf("the practice list: %+v, %v", kept, err)
	}
	f, err := readFacts(t.Context(), kept, kept.Owners[0].Bundles[0])
	if err != nil {
		t.Fatal(err)
	}
	if !f.Test {
		t.Error("the keys of a practice are not marked as test keys")
	}
	for name, c := range f.Cards {
		if strings.HasPrefix(name, "root-") && c.Kind != testCard {
			t.Errorf("%s is marked %q, not as a test card", name, c.Kind)
		}
	}
	if len(v.Owners) != 0 || len(v.Left) != 0 || v.Just != nil {
		t.Errorf("Home shows a practice as keys: owners %s, left %s", asJSON(t, v.Owners), asJSON(t, v.Left))
	}
	if got := strings.Join(v.Practice.Cards, " "); got != "day-a root-a root-b" || len(v.Practice.Folders) != 1 {
		t.Errorf("what practising left: %s", asJSON(t, v.Practice))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.cfg.RealRootCards || s.practising || s.cfg.Keeper != Keeper(r.keeper) {
		t.Error("the program did not come back from practising")
	}
}

func TestAPracticeRefusesACardOfTheRealKeys(t *testing.T) {
	t.Parallel()
	r, _ := practiseRig(t)
	colours := []string{"blue", "red", "green", "white"}
	for i, name := range []string{"root-a", "root-b", "day-a", "day-b"} {
		role := RoleRoot
		if strings.HasPrefix(name, "day-") {
			role = RoleDay
		}
		if err := r.keeper.KeepCard(KnownCard{Serial: openpgpapp.Serial(serials[name]), Name: name, Colour: colours[i], Role: role}); err != nil {
			t.Fatal(err)
		}
	}
	r.start()
	if said := r.notTaken(); !strings.Contains(said, "card in use") {
		t.Errorf("a card of the real keys: said %q", said)
	}
}

func TestAPracticeRefusesACardThatHoldsAKeyAndSaysHowToEmptyIt(t *testing.T) {
	t.Parallel()
	r, _ := practiseRig(t)
	r.start()
	r.practised() // the three cards hold keys now
	for name := range serials {
		r.unplug(name)
	}
	said := r.notTaken()
	for _, words := range []string{"holds a key", "ykman openpgp reset", "ykman piv reset"} {
		if !strings.Contains(said, words) {
			t.Errorf("a card with a key: said %q, without %q", said, words)
		}
	}
}
