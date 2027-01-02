//go:build linux

package app

import (
	"errors"
	"testing"

	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// mark gives the named cards the mark "Never empty this card" in the person's own list.
func (r *rig) mark(names ...string) {
	r.keeper.mu.Lock()
	defer r.keeper.mu.Unlock()
	if r.keeper.book.NeverEmpty == nil {
		r.keeper.book.NeverEmpty = map[openpgpapp.Serial]bool{}
	}
	for _, name := range names {
		r.keeper.book.NeverEmpty[openpgpapp.Serial(serials[name])] = true
	}
}

// A marked card stands in the list with the reason, beside a new one and alone, and no press takes it.
func TestAMarkedCardIsNeverOfferedAsANewOne(t *testing.T) {
	t.Parallel()
	for name, practise := range map[string]bool{"for real keys": false, "for practice": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRig(t)
			if practise {
				r, _ = practiseRig(t)
			}
			r.mark("root-b")
			r.start()
			r.walk(atCard("root-a", PhasePlug))
			r.plug("root-b")
			v := r.wait(picks(1)) // the only card, and it is not taken by itself
			if p := v.Goal.Now.Pick[0]; p.Why != greyMarked || p.ID != idOf(t, v, "root-b") {
				t.Errorf("the marked card alone: %+v", p)
			}
			r.plug("root-a")
			// The new card is taken, or stands beside the marked one. Nobody has to choose between the two.
			v = r.wait(func(v View) bool {
				return v.Goal.Now.Phase == PhaseLook || len(v.Goal.Now.Pick) == 2 && picks(2)(v)
			})
			if v.Goal.Now.Phase == PhaseLook {
				if v.Goal.Now.Fresh != idOf(t, v, "root-a") {
					t.Errorf("another card is taken: %+v", v.Goal.Now)
				}
				r.unwritten("root-b")
				return
			}
			_ = r.do(`{"do":"pick","card":"` + idOf(t, v, "root-b") + `"}`) // the page has no such button
			for _, p := range v.Goal.Now.Pick {
				if marked := p.ID == idOf(t, v, "root-b"); marked != (p.Why == greyMarked) || marked == pickable(p) {
					t.Errorf("the list is %+v", v.Goal.Now.Pick)
				}
			}
			r.take(idOf(t, v, "root-a"))
			r.unwritten("root-b")
		})
	}
}

// The mark can come after the card was offered. Each way to the first PIN of a card, and to the ceremony that sets it up,
// reads it again, and the card gets no command that changes it.
func TestTheMarkIsReadRightBeforeASetUp(t *testing.T) {
	t.Parallel()
	pin := []byte("482915")
	serial := openpgpapp.Serial(serials["root-a"])
	choice := func() *cardChoice {
		return &cardChoice{refused: map[uint32]string{}, unread: map[openpgpapp.Serial]bool{}}
	}
	root, day := NewCard{Name: "root-a", Role: RoleRoot}, NewCard{Name: "day-x", Role: RoleDay}
	for name, try := range map[string]func(l *Leader) error{
		"the first look at a root card": func(l *Leader) error { _, err := l.lookAtNew(t.Context(), root, serial, false); return err },
		"the first look at a day card":  func(l *Leader) error { _, err := l.lookAtNew(t.Context(), day, serial, false); return err },
		"a step that goes on":           func(l *Leader) error { _, err := l.lookAtNew(t.Context(), root, serial, true); return err },
		"a card for practice":           func(l *Leader) error { return l.spare(t.Context(), RoleRoot, serial) },
		"the PIN of a root card":        func(l *Leader) error { return l.setPIN(t.Context(), root, serial, false, pin, nil) },
		"the PIN of a root card again":  func(l *Leader) error { return l.setPIN(t.Context(), root, serial, true, pin, nil) },
		"the PIN of a day card":         func(l *Leader) error { return l.setPIN(t.Context(), day, serial, false, pin, nil) },
		"the PIN of a day card again":   func(l *Leader) error { return l.setPIN(t.Context(), day, serial, true, pin, nil) },
		"the same PIN typed twice":      func(l *Leader) error { return l.setPIN(t.Context(), day, serial, true, pin, pin) },
		"the PIN of a stopped root card": func(l *Leader) error {
			ch := choice()
			if ok, err := l.finishRootPIN(t.Context(), "root-a", serial, ch); ok || err != nil || ch.refused[uint32(serial)] != greyMarked {
				t.Errorf("finishRootPIN: %v, %v, %+v", ok, err, ch)
			}
			return errMarked
		},
		"the ceremony of a card with its PIN": func(l *Leader) error {
			if err := l.keyless(t.Context(), serial, ""); !errors.Is(err, errHalt) {
				t.Errorf("keyless: %v", err)
			}
			return errMarked
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r, _ := practiseRig(t) // its root-a has both parts
			r.start()
			r.plug("root-a")
			r.seated("root-a")
			r.mark("root-a")
			before := r.writes("root-a")
			if err := try(&Leader{s: r.s}); !errors.Is(err, errMarked) || refusedWords(err) != cardMarked+nothingChanged {
				t.Errorf("%v", err)
			}
			if after := r.writes("root-a"); after != before {
				t.Errorf("the card got %d commands that change it or ask for its PIN", after-before)
			}
		})
	}
	// A list that cannot be read is no card without a mark.
	r := newRig(t)
	r.start()
	r.keeper.mu.Lock()
	r.keeper.fails = errors.New("no list")
	r.keeper.mu.Unlock()
	if err := (&Leader{s: r.s}).unmarked(serial); err == nil {
		t.Error("a list that is not read says that no card is marked")
	}
	// Practising has a list of its own, and the mark is in the person's own one.
	own := &memory{book: Book{NeverEmpty: map[openpgpapp.Serial]bool{serial: true}}}
	s := &Sitting{cfg: Config{Keeper: &memory{}}, own: own, practising: true}
	if err := (&Leader{s: s}).unmarked(serial); !errors.Is(err, errMarked) {
		t.Errorf("practising: %v", err)
	}
}

// A marked card is used as before: it signs the renewal.
func TestAMarkedCardSignsAndRenews(t *testing.T) {
	t.Parallel()
	r := madeAndDue(t)
	r.mark("root-a", "root-b", "day-a")
	from := len(r.states)
	r.wish(r.renew())
	r.walk(r.over())
	r.clean()
	if n := r.doneRuns(from, RunRenew); n != 1 {
		t.Errorf("the keys were renewed %d times", n)
	}
}
