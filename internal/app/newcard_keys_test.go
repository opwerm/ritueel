//go:build linux

package app

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// What is on a card is looked at before anything is sent to it, also when a set-up that stopped goes on.

// writes counts the commands that change a card, in both of its parts, and those that send a PIN to its GPG part.
func (r *rig) writes(name string) (n int) {
	r.t.Helper()
	for _, c := range []rootcardtest.Command{rootcardtest.ChangeReference, rootcardtest.SetManagementKey, rootcardtest.Authenticate, rootcardtest.GenerateKey} {
		n += r.roots[serials[name]].Received(c)
	}
	for _, c := range r.days[serials[name]].model.Log() {
		if changesACard(c.INS) || c.INS == 0x20 {
			n++
		}
	}
	return n
}

// hears walks until the person reads the words, and not past the step of a new card or the end of the goal.
func (r *rig) hears(words string) {
	r.t.Helper()
	led, chose := false, false
	r.walk(func(v View) bool {
		if r.person.read(words) || led && v.Goal == nil {
			return true
		}
		led = led || v.Goal != nil
		if v.Goal == nil || !v.Goal.Open {
			return false
		}
		here := v.Goal.Steps[v.Goal.At].base().Kind == "new-card"
		chose = chose || here
		return chose && !here
	})
	if !r.person.read(words) {
		r.person.mu.Lock()
		defer r.person.mu.Unlock()
		r.t.Fatalf("not said: %q; said %q", words, r.person.said)
	}
}

func aGPGKey(r *rig, name string) {
	r.days[serials[name]].model.SetKey(openpgpcardtest.Signature, openpgpcardtest.Key{})
}

func aPIVKey(r *rig, name string) { r.roots[serials[name]].ForeignKey("82", nil) }

func TestAStoppedDayCardThatGotAKeyIsSentNothing(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		use  func(r *rig, name string)
		says string
		err  error
	}{
		"a GPG key": {aGPGKey, cardHoldsGPG, errHoldsGPG},
		"a PIV key": {aPIVKey, cardHoldsKeys, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := stoppedAfterDayPIN(t)
			tc.use(r, "day-b")
			before := r.writes("day-b")
			r.hears(tc.says + nothingChanged)
			// and right before the PIN that the person typed goes to the card
			err := (&Leader{s: r.s}).resumeDayPIN(t.Context(), openpgpapp.Serial(serials["day-b"]), []byte("482915"), nil)
			if err == nil || newCardSentence(err) != tc.says || tc.err != nil && !errors.Is(err, tc.err) {
				t.Errorf("resumeDayPIN: %v", err)
			}
			if after := r.writes("day-b"); after != before {
				t.Errorf("the card got %d commands that change it or ask for its PIN", after-before)
			}
		})
	}
}

// A root card has its PIN, the program ended, and somebody made a GPG key on the card since: no secret of it is changed.
func TestAStoppedRootCardThatGotAKeyIsSentNothing(t *testing.T) {
	for name, want := range map[string]string{"the first step of a GPG key": "", "the adoption for a certificate root": rootWish} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			if want != "" {
				r.want = want
			}
			r.start()
			r.endAfterThePIN("root-a")
			aGPGKey(r, "root-a")
			before := r.writes("root-a")
			r.hears(cardHoldsGPG + nothingChanged)
			if after := r.writes("root-a"); after != before {
				t.Errorf("the card got %d commands that change it", after-before)
			}
			// and right before the typed PIN is checked
			l := &Leader{s: r.s}
			ch := &cardChoice{refused: map[uint32]string{}, unread: map[openpgpapp.Serial]bool{}}
			if ok, err := l.finishRootPIN(t.Context(), "root-a", openpgpapp.Serial(serials["root-a"]), ch); ok || err != nil || !ch.other {
				t.Errorf("finishRootPIN: %v, %v, %+v", ok, err, ch)
			}
			if n := r.person.count("PIN of root-a"); n != 0 {
				t.Errorf("the PIN was asked %d times", n)
			}
		})
	}
}

// For practice a part that the step does not need can have a PIN of an earlier practice. The part of the step is not to be set
// up before: its set-up would fail after it changed the PIN.
func TestAPracticeTakesAUsedPartOnlyWhenItIsNotNeeded(t *testing.T) {
	t.Parallel()
	pivs := map[string]func(r *rig){
		"a PUK": func(r *rig) { r.pivPart("strange", rootcardtest.Options{PUK: "hq4tz9ab"}) },
		"a management key": func(r *rig) {
			r.pivPart("strange", rootcardtest.Options{ManagementKey: slices.Repeat([]byte{7}, 24)})
		},
	}
	for name, use := range pivs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r, _ := practiseRig(t)
			use(r)
			r.start()
			r.walk(atCard("root-a", PhasePlug))
			r.plug("strange")
			r.hears("so it is not empty. " + EmptyACard)
			r.asItWas("strange")
			if r.person.read("Something went wrong") {
				t.Error("the person read that something went wrong")
			}
		})
	}
	for name, tc := range map[string]struct {
		use    func(r *rig)
		role   string
		refuse error
	}{
		"a PUK, as a day card":                 {pivs["a PUK"], RoleDay, nil},
		"a management key, as a day card":      {pivs["a management key"], RoleDay, nil},
		"a spent Admin PIN, as a root card":    {func(r *rig) { r.days[serials["strange"]].model.SetTries(3, 0, 2) }, RoleRoot, nil},
		"a spent Admin PIN, as a day card":     {func(r *rig) { r.days[serials["strange"]].model.SetTries(3, 0, 2) }, RoleDay, errUsedGPG},
		"a PUK and a GPG key, as a root card":  {func(r *rig) { pivs["a PUK"](r); aGPGKey(r, "strange") }, RoleRoot, errHoldsKey},
		"a management key, as a root card too": {pivs["a management key"], RoleRoot, errUsedPIV},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r, _ := practiseRig(t)
			tc.use(r)
			s := r.start()
			r.plug("strange")
			if err := (&Leader{s: s}).spare(t.Context(), tc.role, openpgpapp.Serial(serials["strange"])); !errors.Is(err, tc.refuse) {
				t.Errorf("spare: %v, want %v", err, tc.refuse)
			}
			r.asItWas("strange")
		})
	}
}

// A part that is switched off over USB shows nothing of what it holds. The card is not taken, and the page says the way out.
// Once the part is on again, the card is looked at anew.
func TestACardWithAPartSwitchedOffIsNotTaken(t *testing.T) {
	t.Parallel()
	const all = mgmtapp.AppU2F | mgmtapp.AppFIDO2 | mgmtapp.AppPIV | mgmtapp.AppOpenPGP
	for name, tc := range map[string]struct {
		practise  bool
		thereupon string
	}{
		"for real keys": {false, cardHoldsGPG + nothingChanged},
		"for practice":  {true, "This card holds a key"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRig(t)
			if tc.practise {
				r, _ = practiseRig(t)
			}
			aGPGKey(r, "strange")
			r.passkeysOnly("strange", all, all&^mgmtapp.AppOpenPGP)
			r.start()
			r.walk(atCard("root-a", PhasePlug))
			r.plug("strange")
			r.hears(cardGPGOff + nothingChanged)
			if !strings.Contains(cardGPGOff, "ykman config usb --enable OPENPGP") || !strings.Contains(cardPIVOff, "ykman config usb --enable PIV") {
				t.Error("the page does not say the way out")
			}
			r.unplug("strange")
			r.passkeysOnly("strange", all, all)
			r.plug("strange")
			r.hears(tc.thereupon)
			r.asItWas("strange")
		})
	}
}

// A day-to-day card says only by refusing the PIN of a new card that it has another one. That costs a try, and the page
// says so.
func TestACardWithAPINOfItsOwnIsToldOfTheSpentTry(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		practise bool
		last     string
	}{
		"for real keys": {false, "Take another new card."},
		"for practice":  {true, EmptyACard},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRig(t)
			if tc.practise {
				r, _ = practiseRig(t)
			}
			r.strangeDayCard()
			r.start()
			r.walk(atCard("day-a", PhasePlug))
			r.plug("strange")
			r.hears("counted that as one wrong try: 2 tries are left. The right PIN of the card, typed once in GnuPG, gives it all its tries back. Nothing else was changed on it. " + tc.last)
			if n := r.dayPINTries("strange"); n != 2 {
				t.Errorf("the card has %d tries", n)
			}
		})
	}
}
