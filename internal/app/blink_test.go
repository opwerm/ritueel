//go:build linux

package app

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"atoom.id/key/usbhid"
	"atoom.id/key/usbhid/ctaphid"
	"atoom.id/key/usbhid/usbhidtest"

	"ritueel.id/ritueel/internal/cardtouch"
	"ritueel.id/ritueel/internal/window"
)

// passkeys are the simulated passkey sides of the cards of a rig, by card.
type passkeys struct {
	r     *rig
	clock *usbhidtest.Clock

	mu   sync.Mutex
	keys map[string]*usbhidtest.Key // by port
	busy map[string]bool
}

// touching gives the rig passkey sides for the cards, before the program starts.
func (r *rig) touching(names ...string) *passkeys {
	p := &passkeys{r: r, clock: usbhidtest.NewClock(), keys: map[string]*usbhidtest.Key{}, busy: map[string]bool{}}
	for _, n := range names {
		p.add(n, usbhidtest.Spec{})
	}
	r.sides = p
	return p
}

func (p *passkeys) add(name string, spec usbhidtest.Spec) {
	spec.Serial = serials[name]
	k := usbhidtest.NewKey(p.clock, spec)
	k.OnFrame(func(int) { time.Sleep(time.Millisecond) }) // its clock is virtual
	p.mu.Lock()
	defer p.mu.Unlock()
	p.keys[p.r.portOf(name)] = k
}

func (p *passkeys) Open(at cardtouch.At) (*usbhid.Device, ctaphid.Clock, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.busy[at.Port] {
		return nil, nil, usbhid.ErrBusyElsewhere
	}
	k := p.keys[at.Port]
	if k == nil {
		return nil, nil, errors.New("no passkey side")
	}
	return k.Device(), p.clock, nil
}

func (p *passkeys) key(name string) *usbhidtest.Key {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.keys[p.r.portOf(name)]
}

// blinking waits until exactly these cards blink.
func (p *passkeys) blinking(names ...string) {
	p.r.t.Helper()
	p.until(func() bool {
		for port, k := range p.keys {
			if k.Waiting() != slices.ContainsFunc(names, func(n string) bool { return p.r.portOf(n) == port }) {
				return false
			}
		}
		return true
	}, "the cards do not blink as "+strings.Join(names, ", "))
}

func (p *passkeys) until(ok func() bool, otherwise string) {
	p.r.t.Helper()
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(time.Millisecond) {
		p.mu.Lock()
		done := ok()
		p.mu.Unlock()
		if done {
			return
		}
		if time.Now().After(end) {
			p.r.t.Fatal(otherwise)
		}
	}
}

// quiet checks that no card blinks, every device is closed and no WINK was sent.
func (p *passkeys) quiet() {
	p.r.t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	for port, k := range p.keys {
		if len(k.Sent()) > 0 && (!k.Closed() || k.Waiting()) {
			p.r.t.Errorf("%s: closed %v, blinks %v", port, k.Closed(), k.Waiting())
		}
		for _, m := range k.Sent() {
			if m.Cmd == 0x08 {
				p.r.t.Errorf("%s got a WINK", port)
			}
		}
	}
}

// opened is how many times the program opened a card over its smart card side.
func (r *rig) openedCards() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.opened)
}

// blinks does an act of the blink and returns the view.
func (r *rig) blinks(text string) View {
	r.t.Helper()
	if err := r.do(text); err != nil {
		r.t.Fatalf("%s: %v", text, err)
	}
	_, v := r.view(0)
	return v
}

func (r *rig) seeBlink(ok func(*BlinkView) bool) View {
	r.t.Helper()
	after := int64(0)
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); {
		var v View
		after, v = r.view(after)
		if ok(v.Blink) {
			return v
		}
	}
	r.t.Fatal("the blink did not get there")
	return View{}
}

func ended(b *BlinkView) bool { return b != nil && !b.On }

// threeNew is a step that waits for one of three new cards.
func threeNew(t *testing.T) (*rig, *passkeys, View) {
	t.Helper()
	r := newRig(t)
	p := r.touching("root-a", "root-b", "day-a")
	r.start()
	r.walk(at("new-card", PhasePlug))
	for _, n := range []string{"root-a", "root-b", "day-a"} {
		r.plug(n)
	}
	return r, p, r.wait(picks(3))
}

func idOfCard(r *rig, name string) string { return r.s.cards.idOf(numberOf(name)) }

func TestATouchPicksTheCardOfTheStep(t *testing.T) {
	r, p, _ := threeNew(t)
	before := r.openedCards()
	r.blinks(`{"do":"blink-pick"}`)
	p.blinking("root-a", "root-b", "day-a")
	r.seeBlink(func(b *BlinkView) bool {
		return b != nil && len(b.Waits) == 3 && slices.Contains(b.Lines, blinkPickWords)
	})
	if n := r.openedCards(); n != before {
		t.Errorf("a card was opened over its smart card side while they blink: %d", n-before)
	}
	writes, secrets := r.writes("root-b"), len(r.person.secrets)
	p.key("root-b").Touch()
	v := r.wait(func(v View) bool { return v.Goal != nil && v.Goal.Now.Fresh != "" })
	if v.Goal.Now.Fresh != idOfCard(r, "root-b") || v.Blink != nil {
		t.Errorf("after the touch: %s", asJSON(t, v.Goal.Now))
	}
	// the touch was a choice and nothing more: no PIN was asked and nothing was written
	if r.writes("root-b") != writes || len(r.person.secrets) != secrets {
		t.Errorf("the touch wrote or asked: %d %v", r.writes("root-b"), r.person.secrets)
	}
	p.quiet()
	r.stop()
}

func TestTheClickEndsTheBlink(t *testing.T) {
	r, p, _ := threeNew(t)
	r.blinks(`{"do":"blink-pick"}`)
	p.blinking("root-a", "root-b", "day-a")
	if v := r.blinks(`{"do":"pick","card":"` + idOfCard(r, "root-a") + `"}`); v.Blink != nil {
		t.Errorf("the blink stayed: %s", asJSON(t, v.Blink))
	}
	p.quiet() // at once: the click waited for the end of the blink
	v := r.wait(func(v View) bool { return v.Goal != nil && v.Goal.Now.Fresh != "" })
	if v.Goal.Now.Fresh != idOfCard(r, "root-a") {
		t.Errorf("after the click: %s", asJSON(t, v.Goal.Now))
	}
	r.stop()
}

func TestAPulledOutCardAndALeftPageEndTheBlink(t *testing.T) {
	r, p, _ := threeNew(t)
	r.blinks(`{"do":"blink-pick"}`)
	p.blinking("root-a", "root-b", "day-a")
	r.unplug("day-a")
	p.blinking()
	v := r.wait(picks(2))
	if v.Blink != nil {
		t.Errorf("the blink stayed: %s", asJSON(t, v.Blink))
	}
	r.blinks(`{"do":"blink-pick"}`)
	p.blinking("root-a", "root-b")
	if v = r.blinks(`{"do":"blink-stop"}`); v.Blink != nil || v.Goal.Now.Phase != PhasePick {
		t.Errorf("after the stop: %s", asJSON(t, v))
	}
	p.blinking()
	p.quiet()
	r.stop()
}

// The window closes and the context of the sitting ends: the blink ends at once, long before its own time.
func TestTheEndOfTheProgramEndsTheBlink(t *testing.T) {
	r, p, _ := threeNew(t)
	r.s.blinkFor = time.Hour
	r.blinks(`{"do":"blink-pick"}`)
	p.blinking("root-a", "root-b", "day-a")
	r.s.mu.Lock()
	run := r.s.blinking
	r.s.mu.Unlock()
	r.end()
	select {
	case <-run.done: // Blink has returned
	case <-time.After(10 * time.Second):
		t.Fatal("the blink goes on after the program ended")
	}
	p.quiet()
	r.stop()
}

// While a plan runs, the page is told that no card of "Your cards" can blink.
func TestNoBlinkWhileAPlanRuns(t *testing.T) {
	r := newRig(t)
	p := r.touching("root-a")
	r.start()
	if _, v := r.view(0); v.NoBlink {
		t.Fatal("told before any plan")
	}
	r.walk(at("new-card", PhasePlug))
	r.plug("root-a")
	if v := r.blinks(`{"do":"blink-all"}`); !v.NoBlink || v.Blink != nil {
		t.Errorf("while the plan runs: %v %s", v.NoBlink, asJSON(t, v.Blink))
	}
	p.quiet()
	r.must(`{"do":"stop"}`)
	r.wait(func(v View) bool { return !v.NoBlink })
	r.stop()
}

func TestABlinkEndsByItselfAndCanBeAskedAgain(t *testing.T) {
	r, p, _ := threeNew(t)
	r.s.blinkFor = 200 * time.Millisecond
	r.blinks(`{"do":"blink-pick"}`)
	v := r.seeBlink(ended)
	if !slices.Contains(v.Blink.Lines, blinkNoTouch) || v.Goal.Now.Phase != PhasePick {
		t.Errorf("after the time: %s", asJSON(t, v.Blink))
	}
	p.quiet()
	r.s.blinkFor = time.Minute
	r.blinks(`{"do":"blink-pick"}`)
	p.blinking("root-a", "root-b", "day-a")
	r.stop()
}

// A card that another program uses, and one that says another serial number, are not offered by touch. The click stays.
func TestBusyAndAnotherSerial(t *testing.T) {
	r, p, _ := threeNew(t)
	p.busy[r.portOf("root-a")] = true
	other := usbhidtest.NewKey(p.clock, usbhidtest.Spec{Serial: 999})
	p.keys[r.portOf("root-b")] = other
	r.blinks(`{"do":"blink-pick"}`)
	v := r.seeBlink(func(b *BlinkView) bool { return b != nil && len(b.Waits) == 1 })
	for _, want := range []string{blinkBusy, blinkKilled, blinkPickCannot} {
		if !slices.Contains(v.Blink.Lines, want) {
			t.Errorf("not said: %s in %v", want, v.Blink.Lines)
		}
	}
	if v.Blink.Waits[0] != idOfCard(r, "day-a") || other.Waiting() {
		t.Errorf("blinks: %v", v.Blink.Waits)
	}
	r.stop()
}

func TestYourCardsBlink(t *testing.T) {
	r := newRig(t)
	p := r.touching("root-a", "day-a")
	r.start()
	r.plug("root-a")
	r.plug("day-a")
	r.wait(func(v View) bool { return len(v.Cards) == 2 && v.Cards[0].Number != "" && v.Cards[1].Number != "" })

	r.blinks(`{"do":"blink-card","card":"` + idOfCard(r, "day-a") + `"}`)
	p.blinking("day-a")
	r.blinks(`{"do":"blink-all"}`)
	p.blinking("root-a", "day-a")
	p.key("root-a").Touch()
	v := r.seeBlink(ended)
	if v.Blink.Found != idOfCard(r, "root-a") || r.openedCards() != 0 {
		t.Errorf("found %s, opened %d: %s", v.Blink.Found, r.openedCards(), asJSON(t, v.Blink))
	}
	p.quiet()
	// a reading of a card ends the blink first
	r.blinks(`{"do":"blink-all"}`)
	p.blinking("root-a", "day-a")
	r.must(`{"do":"card-page","card":"` + idOfCard(r, "day-a") + `"}`)
	p.quiet()
	r.s.goals.Wait()
	// a wish for a card that is not there does nothing, and the act names its card
	if v = r.blinks(`{"do":"blink-card","card":"card-99"}`); v.Blink != nil {
		t.Errorf("blinks: %s", asJSON(t, v.Blink))
	}
	r.refused(window.ErrMessage, `{"do":"blink-all","card":"x"}`)
	r.stop()
}
