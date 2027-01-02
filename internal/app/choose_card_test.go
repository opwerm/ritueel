//go:build linux

package app

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/mgmtcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/usbreader"
	"ritueel.id/ritueel/internal/window"
)

// The choice between several new cards. The rig has model cards; their serial numbers end in the digits that tell them apart.

// pickable is a card of the list that can be picked.
func pickable(p PickCard) bool { return !p.Reading && p.InUse == "" && p.Why == "" }

// picks is the list with n cards, all of them read.
func picks(n int) func(View) bool {
	return func(v View) bool {
		return v.Goal != nil && v.Goal.Now.Phase == PhasePick && len(v.Goal.Now.Pick) == n &&
			!slices.ContainsFunc(v.Goal.Now.Pick, func(p PickCard) bool { return p.Reading })
	}
}

// wait takes states until one is the wanted one, and does nothing of what they ask.
func (r *rig) wait(until func(View) bool) View {
	r.t.Helper()
	var n int64
	for {
		var v View
		if n, v = r.view(n); until(v) {
			return v
		}
	}
}

// choosingRootA is the program at the step of the first card, with the named cards plugged in.
func choosingRootA(t *testing.T, cards ...string) (*rig, View) {
	t.Helper()
	r := newRig(t)
	r.rootCard("strange", rootcardtest.Options{PIN: "hq4tz9"}) // the card of somebody else
	r.start()
	r.walk(at("new-card", PhasePlug))
	for _, name := range cards {
		r.plug(name)
	}
	return r, r.wait(picks(len(cards)))
}

// idOf is the ID of the card of the list whose number ends as that of the named card.
func idOf(t *testing.T, v View, name string) string {
	t.Helper()
	number := openpgpapp.Serial(serials[name]).String()
	for _, c := range v.Cards {
		if c.Plugged && c.Number != "" && strings.HasSuffix(number, c.Number) {
			return c.ID
		}
	}
	t.Fatalf("no plugged card ends as %s: %+v", name, v.Cards)
	return ""
}

// picked is the page of the PIN of the card with the ID, which was picked in a list.
func picked(id string) func(View) bool {
	return func(v View) bool {
		return v.Goal != nil && v.Goal.Now.Phase == PhasePIN && v.Goal.Now.Fresh == id && v.Goal.Now.Chose && v.Goal.Now.Ask != nil
	}
}

// take picks the card with the ID, says nothing of its look, and is at the page of its PIN.
func (r *rig) take(id string) View {
	r.t.Helper()
	r.press(`{"do":"pick","card":"`+id+`"}`, at("new-card", PhaseLook))
	return r.press(lookOf(id, "", ""), picked(id))
}

// stopped is a state in which the card of the step was taken out and nothing is asked of a card.
func stopped(v View) bool {
	return v.Goal != nil && v.Goal.Now.Stop != nil && v.Goal.Now.Stop.Why == StopUnplugged && v.Goal.Now.Ask == nil
}

// unwritten holds that the named cards have no name and no PIN of the person.
func (r *rig) unwritten(names ...string) {
	r.t.Helper()
	if b, _ := r.keeper.Read(); len(b.Cards) != 0 {
		r.t.Errorf("a card got a name: %+v", b.Cards)
	}
	for _, name := range names {
		state, err := r.s.cfg.Readers.RootPIN(r.t.Context(), serials[name])
		if err != nil {
			r.t.Fatal(err)
		}
		got, err := state.Look(r.t.Context())
		_ = state.Close()
		if err != nil || got.PIN.Factory != rootcard.Yes {
			r.t.Errorf("%s was written: %+v, %v", name, got.PIN, err)
		}
	}
}

// swap puts another card into the port of a card.
func (r *rig) swap(out, in string) {
	r.mu.Lock()
	port, tell := r.portOf(out), r.tell
	r.ports[port] = serials[in]
	r.mu.Unlock()
	tell(usbreader.Change{Kind: usbreader.Left, Plug: usbreader.Plug{Port: port}})
	tell(usbreader.Change{Kind: usbreader.Came, Plug: usbreader.Plug{Port: port}})
}

func TestACardIsPickedOfSeveral(t *testing.T) {
	t.Parallel()
	r, v := choosingRootA(t, "root-a", "root-b", "day-a", "day-b", "strange")
	if v.Goal.Now.Ask != nil || r.person.count("Choose the PIN of root-a") != 0 {
		t.Errorf("a card was taken without a pick: %+v", v.Goal.Now)
	}
	holdView(t, "card-pick", v)
	id := idOf(t, v, "root-b")
	if v = r.take(id); v.Goal.Now.Fresh != id {
		t.Errorf("another card: %+v", v.Goal.Now)
	}
	// back to the list, which costs nothing
	r.press(`{"do":"pick","card":""}`, picks(5))
	r.unwritten("root-a", "root-b")
}

func TestACardPulledOutAndPutBackIsMarked(t *testing.T) {
	t.Parallel()
	r, v := choosingRootA(t, "root-a", "root-b")
	id := idOf(t, v, "root-b")
	r.unplug("root-b")
	v = r.wait(picks(1))
	if !v.Goal.Now.Gone {
		t.Errorf("the page does not say that a card is gone: %+v", v.Goal.Now)
	}
	r.plug("root-b")
	v = r.wait(picks(2))
	for _, p := range v.Goal.Now.Pick {
		if p.Back != (p.ID == id) {
			t.Errorf("the mark of the card that was put back: %+v", v.Goal.Now.Pick)
		}
	}
}

func TestAPickedCardThatIsTakenOutStopsTheStep(t *testing.T) {
	t.Parallel()
	for name, out := range map[string]func(r *rig){
		"pulled out":                  func(r *rig) { r.unplug("root-a") },
		"another card in the port":    func(r *rig) { r.swap("root-a", "day-a") },
		"out, and another one comes":  func(r *rig) { r.unplug("root-a"); r.plug("day-b") },
		"out, and the other one goes": func(r *rig) { r.unplug("root-a"); r.unplug("root-b"); r.plug("day-b") },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r, v := choosingRootA(t, "root-a", "root-b")
			id := idOf(t, v, "root-a")
			r.take(id)
			out(r)
			v = r.wait(func(v View) bool {
				return stopped(v) && v.Goal.Now.Phase == PhasePick && !slices.ContainsFunc(v.Goal.Now.Pick, func(p PickCard) bool { return p.Reading || p.ID == id })
			})
			// a late press of the button of the PIN is for nothing
			_ = r.do(pinOf(id))
			if n := r.person.count("Choose the PIN of root-a"); n != 0 {
				t.Errorf("a PIN was asked for another card: %+v", v.Goal.Now)
			}
			r.plug("root-b") // it is there again to be looked at
			r.unwritten("root-b")
		})
	}
}

func TestTheOnlyCardThatIsSwappedIsNotTaken(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.start()
	r.walk(at("new-card", PhasePlug))
	r.plug("root-a")
	v := r.wait(at("new-card", PhaseLook))
	r.press(lookOf(v.Goal.Now.Fresh, "", ""), at("new-card", PhasePIN))
	r.swap("root-a", "root-b")
	r.wait(func(v View) bool { return picks(1)(v) && stopped(v) })
	r.unwritten("root-b")
}

func TestACardTakenOutWhileItsPINIsTypedIsNotWritten(t *testing.T) {
	t.Parallel()
	r, v := choosingRootA(t, "root-a", "root-b")
	id := idOf(t, v, "root-a")
	r.take(id)
	r.person.instead = func(title string) (string, error, bool) {
		if title == "Choose the PIN of root-a" {
			r.swap("root-a", "day-a")
		}
		return "", nil, false
	}
	r.press(pinOf(id), func(v View) bool { return stopped(v) && v.Goal.Now.Phase == PhasePick })
	r.person.instead = nil
	r.plug("root-a")
	r.unwritten("root-a", "root-b")
}

func TestACardThatCannotBeUsedIsGreyed(t *testing.T) {
	t.Parallel()
	r, v := choosingRootA(t, "root-a", "strange")
	id := idOf(t, v, "strange")
	r.press(`{"do":"pick","card":"`+id+`"}`, func(View) bool { return r.person.read("has a PIN already") })
	r.wait(func(v View) bool {
		return picks(2)(v) && slices.ContainsFunc(v.Goal.Now.Pick, func(p PickCard) bool { return p.ID == id && p.Why != "" })
	})
	r.refused(nil, `{"do":"pick","card":"`+id+`"}`) // it is taken as a pick of nothing
	r.wait(picks(2))

	// an old firmware is greyed from what the card says when it is read
	r.mu.Lock()
	r.firmware = map[uint32][3]byte{serials["root-b"]: {5, 4, 3}}
	r.mu.Unlock()
	r.plug("root-b")
	v = r.wait(picks(3))
	old := idOf(t, v, "root-b")
	for _, p := range v.Goal.Now.Pick {
		if p.ID == old && p.Why != greyFirmware {
			t.Errorf("the old card: %+v", p)
		}
	}
}

func TestAStepThatStoppedAsksForItsOwnCardAlone(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.start()
	// The made-up touch is over in a moment, and a walk sees only the newest state: it can miss it and stop at the next card.
	touches := at("new-card", PhaseTouch, func(n Now) bool { return n.Waits != nil })
	var stopped atomic.Bool
	r.mu.Lock()
	r.on = func(v View) { // the sitting is locked here
		if touches(v) && stopped.CompareAndSwap(false, true) {
			r.s.lead(errStopped)
		}
	}
	r.mu.Unlock()
	r.walk(func(v View) bool { return stopped.Load() && v.Goal != nil && !v.Goal.Open })
	if cards := r.kept().Cards; len(cards) != 1 || cards[0].Name != "root-a" {
		t.Fatalf("it did not stop at the first card: %+v", cards)
	}
	r.plug("day-a")
	r.plug("day-b")
	from := len(r.states)
	// the two other cards are new, so the next step has a list of them
	r.walk(func(v View) bool {
		return at("new-card", PhasePick)(v) && v.Goal.Steps[v.Goal.At].(*NewCardStep).Card == "root-b"
	})
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, v := range r.states[from:] {
		if v.Goal != nil && v.Goal.Now.Phase == PhasePick && v.Goal.Steps[v.Goal.At].(*NewCardStep).Card == "root-a" {
			t.Errorf("the step that goes on shows a list: %+v", v.Goal.Now)
		}
	}
}

// passkeysOnly makes the named card answer as a YubiKey Bio for websites does, with the enabled applications.
func (r *rig) passkeysOnly(name string, supported, enabled mgmtapp.Apps) {
	s, e := uint16(supported), uint16(enabled)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.says == nil {
		r.says = map[uint32]*mgmtcardtest.Card{}
	}
	r.says[serials[name]] = mgmtcardtest.New(mgmtcardtest.Options{Serial: serials[name], SupportedUSB: &s, USB: &e, FormFactor: 7, NoNFC: true})
}

func TestAKeyWithoutThePartIsNoNewCard(t *testing.T) {
	t.Parallel()
	const passkeys = mgmtapp.AppU2F | mgmtapp.AppFIDO2
	const all = passkeys | mgmtapp.AppPIV | mgmtapp.AppOpenPGP
	for name, tc := range map[string]struct {
		supported, enabled mgmtapp.Apps
		why                string
	}{
		"passkeys only":    {passkeys, passkeys, "This YubiKey holds passkeys only. It has no place for a root key or a GPG key."},
		"PIV switched off": {all, all &^ mgmtapp.AppPIV, "Its part for a root key (PIV) is switched off."},
		"no PIV":           {all &^ mgmtapp.AppPIV, all &^ mgmtapp.AppPIV, "This card has no place for a root key."},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRig(t)
			r.start()
			r.walk(at("new-card", PhasePlug))
			// alone it is listed with the reason, and cannot be picked
			r.passkeysOnly("day-a", tc.supported, tc.enabled)
			r.plug("day-a")
			v := r.wait(picks(1))
			if p := v.Goal.Now.Pick[0]; p.Why != tc.why {
				t.Errorf("why: %q", p.Why)
			}
			_ = r.do(`{"do":"pick","card":"` + v.Goal.Now.Pick[0].ID + `"}`)
			// beside it, one card that can be used is the one new card
			r.plug("root-a")
			r.wait(at("new-card", PhaseLook))
			r.unwritten("root-a")
		})
	}
}

func TestHowACardLooksIsAskedOnceAndKept(t *testing.T) {
	t.Parallel()
	r, v := choosingRootA(t, "root-a", "root-b")
	id := idOf(t, v, "root-a")
	v = r.press(`{"do":"pick","card":"`+id+`"}`, at("new-card", PhaseLook))
	if v.Goal.Now.Fresh != id || v.Goal.Now.Ask != nil || !v.Goal.Now.Chose {
		t.Errorf("the page of the look: %+v", v.Goal.Now)
	}
	holdView(t, "card-look", v)
	r.unwritten("root-a")
	r.refused(window.ErrNotNow, pinOf(id))
	// back, and again: nothing was said, so it is asked again
	r.press(`{"do":"pick","card":""}`, picks(2))
	r.press(`{"do":"pick","card":"`+id+`"}`, at("new-card", PhaseLook))
	r.press(lookOf(id, "Polka Green", ""), picked(id))
	r.press(`{"do":"pick","card":""}`, picks(2))
	// it is not asked again, and can be changed
	r.press(`{"do":"pick","card":"`+id+`"}`, picked(id))
	r.press(`{"do":"pick","card":""}`, picks(2))
	r.press(`{"do":"pick","card":"`+id+`","change":true}`, at("new-card", PhaseLook))
	r.press(lookOf(id, "", "in the laptop"), picked(id))
	if b, _ := r.keeper.Read(); b.Looks[openpgpapp.Serial(serials["root-a"])] != (Look{Note: "in the laptop"}) {
		t.Errorf("kept: %+v", b.Looks)
	}
	// the card gets its name and keeps its look, which then stands on its card and in no file of the keys
	r.press(`{"do":"pick","card":""}`, picks(2))
	r.press(`{"do":"pick","card":"`+id+`","change":true}`, at("new-card", PhaseLook))
	r.press(lookOf(id, "Polka Green", ""), picked(id))
	v = r.walk(finished)
	if v.Label("root-a") != "root-a (Polka Green)" {
		t.Errorf("the label: %q of %+v", v.Label("root-a"), v.Cards)
	}
	err := filepath.WalkDir(r.keeper.dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		data, err := os.ReadFile(path)
		if bytes.Contains(data, []byte("Polka")) {
			t.Errorf("the look stands in the file %s", d.Name())
		}
		return err
	})
	if err != nil {
		t.Error(err)
	}
	r.clean()
}

func TestTheShapeOfACard(t *testing.T) {
	for want, who := range map[string]mgmtapp.Identity{
		shapeFull: {FormFactor: 3, HasNFC: true},
		shape5C:   {FormFactor: 3, NoNFC: true},
		shapeNano: {FormFactor: 4},
		shapeBio:  {FormFactor: 7},
		"":        {FormFactor: 3},
	} {
		if got := shapeOf(who); got != want {
			t.Errorf("%+v: %q, want %q", who, got, want)
		}
	}
	if len(Looks(shape5C)) != 11 || len(Looks(shapeNano)) != 0 || len(Looks("")) != 17 {
		t.Errorf("%d, %d, %d covers", len(Looks(shape5C)), len(Looks(shapeNano)), len(Looks("")))
	}
}

// Two plugged cards that end in the same digits are told apart by more of them.
func TestCardsWithTheSameLastDigitsShowMore(t *testing.T) {
	seats := []seat{{serial: 12341234}, {serial: 99991234}, {serial: 55556789}, {}}
	for serial, want := range map[openpgpapp.Serial]string{12341234: "41234", 99991234: "91234", 55556789: "6789", 0: ""} {
		if got := lastDigits(serial, seats); got != want {
			t.Errorf("%d: %q, want %q", serial, got, want)
		}
	}
}
