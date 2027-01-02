//go:build linux

package app

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
	"ritueel.id/ritueel/internal/smartcard/usbreader"
	"ritueel.id/ritueel/internal/window"
)

// A card that somebody uses is no new card, whichever of its two parts they use. It is refused before anything is written.

// foreign are the ways in which a card is in use, and what the person reads about it.
var foreign = map[string]struct {
	use  func(r *rig, name string)
	says string
}{
	"a key in the PIV part": {func(r *rig, name string) { r.roots[serials[name]].ForeignKey("9a", nil) }, cardHoldsKeys},
	"a GPG key": {func(r *rig, name string) {
		r.days[serials[name]].model.SetKey(openpgpcardtest.Signature, openpgpcardtest.Key{})
	}, cardHoldsGPG},
	"a PUK of its own": {func(r *rig, name string) { r.rootCard(name, rootcardtest.Options{PUK: "hq4tz9ab"}) }, cardUsedPIV},
	"a management key": {func(r *rig, name string) {
		r.rootCard(name, rootcardtest.Options{ManagementKey: slices.Repeat([]byte{7}, 24)})
	}, cardUsedPIV},
	"a reset code for GPG": {func(r *rig, name string) { r.days[serials[name]].model.SetTries(3, 3, 3) }, cardUsedGPG},
	"a spent Admin PIN":    {func(r *rig, name string) { r.days[serials[name]].model.SetTries(3, 0, 2) }, cardUsedGPG},
}

// asItWas holds that no PIN was sent to either part of the card and that nothing was written to it.
func (r *rig) asItWas(name string) {
	r.t.Helper()
	card := r.roots[serials[name]]
	for _, c := range []rootcardtest.Command{rootcardtest.ChangeReference, rootcardtest.SetManagementKey, rootcardtest.Authenticate, rootcardtest.GenerateKey} {
		if n := card.Received(c); n != 0 {
			r.t.Errorf("the PIV part of %s got %d commands of the kind %v", name, n, c)
		}
	}
	for _, c := range r.days[serials[name]].model.Log() {
		if changesACard(c.INS) || c.INS == 0x20 {
			r.t.Errorf("the GPG part of %s got the command %02X", name, c.INS)
		}
	}
}

func TestACardInUseIsNotTakenForEitherRole(t *testing.T) {
	t.Parallel()
	for name, tc := range foreign {
		for _, role := range []string{RoleRoot, RoleDay} {
			t.Run(name+", as a "+role+" card", func(t *testing.T) {
				t.Parallel()
				r := newRig(t)
				tc.use(r, "strange")
				before := r.roots[serials["strange"]].State()
				r.start()
				r.plug("strange")
				l := &Leader{s: r.s}
				c, serial := NewCard{Name: "new", Role: role}, openpgpapp.Serial(serials["strange"])
				_, err := l.lookAtNew(t.Context(), c, serial, false)
				if err == nil || refusedWords(err) != tc.says+nothingChanged || greyWords(err) == "ritueel could not use it." {
					t.Errorf("lookAtNew: %v; %q; %q", err, refusedWords(err), greyWords(err))
				}
				// and once more right before the first write: the card was put to use while the person typed the PIN
				for _, resume := range []bool{false, true} {
					pin := "482915"
					var typed []byte
					if resume { // the same PIN a second time says that the card is new
						typed = []byte(pin)
					}
					if err := l.setPIN(t.Context(), c, serial, resume, []byte(pin), typed); err == nil || newCardSentence(err) != tc.says {
						t.Errorf("setPIN, goes on %v: %v", resume, err)
					}
				}
				if after := r.roots[serials["strange"]].State(); before.PIN != after.PIN || before.PUK != after.PUK || before.ManagementKeyFactory != after.ManagementKeyFactory {
					t.Errorf("the PIV part was changed: %+v, before %+v", after, before)
				}
				for _, sent := range r.days[serials["strange"]].model.Log() {
					if changesACard(sent.INS) {
						t.Errorf("the GPG part got the command %02X", sent.INS)
					}
				}
			})
		}
	}
}

// The day-to-day card of somebody is picked as a root card in a real goal.
func TestAPickedDayCardOfSomebodyIsNotMadeARootCard(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.dayCard("strange", openpgpcardtest.Options{UserPIN: "my-own-pin", AdminPIN: "my-own-admin"})
	r.days[serials["strange"]].model.SetKey(openpgpcardtest.Signature, openpgpcardtest.Key{})
	r.start()
	r.walk(at("new-card", PhasePlug))
	r.plug("strange")
	r.plug("root-b")
	v := r.wait(picks(2))
	id := idOf(t, v, "strange")
	r.press(`{"do":"pick","card":"`+id+`"}`, func(View) bool { return r.person.read(cardHoldsGPG + nothingChanged) })
	r.wait(func(v View) bool {
		return picks(2)(v) && slices.ContainsFunc(v.Goal.Now.Pick, func(p PickCard) bool { return p.ID == id && p.Why == "It holds a key." })
	})
	r.asItWas("strange")
	r.unwritten("root-b")
}

// A part that the card does not have is no reason against it. A part that gives an error, or that is switched off, is never
// called empty: it can hold a key.
func TestThePartThatIsNotNeeded(t *testing.T) {
	t.Parallel()
	const all = mgmtapp.AppU2F | mgmtapp.AppFIDO2 | mgmtapp.AppPIV | mgmtapp.AppOpenPGP
	for name, tc := range map[string]struct {
		supported, enabled mgmtapp.Apps
		role               string
		says               string
	}{
		"no GPG part":            {all &^ mgmtapp.AppOpenPGP, all &^ mgmtapp.AppOpenPGP, RoleRoot, ""},
		"no PIV part":            {all &^ mgmtapp.AppPIV, all &^ mgmtapp.AppPIV, RoleDay, ""},
		"GPG part switched off":  {all, all &^ mgmtapp.AppOpenPGP, RoleRoot, cardGPGOff},
		"PIV part switched off":  {all, all &^ mgmtapp.AppPIV, RoleDay, cardPIVOff},
		"GPG part gives no word": {all, all, RoleRoot, cardUnread},
		"PIV part gives no word": {all, all, RoleDay, cardUnread},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRig(t)
			r.passkeysOnly("strange", tc.supported, tc.enabled)
			if tc.role == RoleRoot { // opening that part is an error
				delete(r.days, serials["strange"])
			} else {
				delete(r.roots, serials["strange"])
			}
			s := r.start()
			r.plug("strange")
			r.seated("strange")
			_, err := (&Leader{s: s}).lookAtNew(t.Context(), NewCard{Name: "new", Role: tc.role}, openpgpapp.Serial(serials["strange"]), false)
			if tc.says == "" && err != nil || tc.says != "" && (err == nil || refusedWords(err) != tc.says+nothingChanged) {
				t.Errorf("lookAtNew: %v", err)
			}
		})
	}
}

// seated waits until the program knows the plugged card.
func (r *rig) seated(name string) {
	r.wait(func(View) bool { return r.s.cards.here(openpgpapp.Serial(serials[name])) })
}

// A card that could not be read to its end is looked at again after it was pulled out and put back.
func TestACardThatCouldNotBeReadGetsAnotherLook(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	part := r.days[serials["root-a"]]
	part.there = false
	r.start()
	r.walk(at("new-card", PhasePlug))
	r.plug("root-a")
	part.there = false
	r.wait(func(View) bool { return r.person.read(cardUnread) })
	r.unplug("root-a")
	r.plug("root-a") // the rig puts the part back in order
	v := r.wait(func(v View) bool {
		return v.Goal.Now.Phase == PhaseLook || v.Goal.Now.Phase == PhasePick && slices.ContainsFunc(v.Goal.Now.Pick, pickable)
	})
	if v.Goal.Now.Phase == PhasePick {
		r.press(`{"do":"pick","card":"`+v.Goal.Now.Pick[0].ID+`"}`, at("new-card", PhaseLook))
	}
	r.unwritten("root-a")
}

// The card is out and back again while the page that asks for that is still open.
func TestACardThatIsBackBeforeThePageIsLeftGetsAnotherLook(t *testing.T) {
	t.Parallel()
	card, other := openpgpapp.Serial(serials["root-a"]), openpgpapp.Serial(serials["root-b"])
	port := func(p int) usbreader.Plug { return usbreader.Plug{Port: strconv.Itoa(p)} }
	tab := newTable(func(p usbreader.Plug) (mgmtapp.Identity, error) {
		if p.Port == "1" {
			return mgmtapp.Identity{Serial: card}, nil
		}
		return mgmtapp.Identity{Serial: other}, nil
	}, func() {})
	in := func(p int) {
		tab.told(usbreader.Change{Kind: usbreader.Came, Plug: port(p)})
		for _, s := range tab.unread() {
			tab.ask(s)
		}
	}
	in(1)
	in(2)
	ch := &cardChoice{refused: map[uint32]string{}, unread: map[openpgpapp.Serial]int{}}
	ch.refuse(tab, card, errUnread)
	ch.refuse(tab, other, errHoldsKey)
	if ch.again(tab); ch.refused[uint32(card)] == "" {
		t.Fatal("a card that stayed is not refused any more")
	}
	for p := 1; p <= 2; p++ {
		tab.told(usbreader.Change{Kind: usbreader.Left, Plug: port(p)})
		in(p)
	}
	if ch.again(tab); ch.refused[uint32(card)] != "" {
		t.Error("the card that is back is still refused")
	}
	if ch.refused[uint32(other)] == "" {
		t.Error("a card that holds a key is not refused any more")
	}
}

// answersWith has the named card give err when it is asked which one it is, until over is set.
func (r *rig) answersWith(name string, err error, over *bool) {
	old := r.s.cards.identify
	r.s.cards.identify = func(p usbreader.Plug) (mgmtapp.Identity, error) {
		id, was := old(p)
		r.mu.Lock()
		defer r.mu.Unlock()
		if was == nil && id.Serial == openpgpapp.Serial(serials[name]) && !*over {
			return mgmtapp.Identity{}, err
		}
		return id, was
	}
}

// One of two new cards does not say which one it is. The other one is not taken by itself: the person may mean the first.
func TestACardThatDoesNotSayWhichItIsCountsAsASecondOne(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		err     error
		reading bool
		why     string
	}{
		"held by another program": {usbreader.ErrBusy, true, busyCard},
		"not for this user yet":   {usbreader.ErrNoPermission, true, busyCard},
		"an error":                {usbreader.ErrNotKnown, false, unreadCard},
		"no answer":               {usbreader.ErrNoAnswer, false, unreadCard},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRig(t)
			r.start()
			r.walk(at("new-card", PhasePlug))
			over := false
			r.answersWith("root-a", tc.err, &over)
			r.plug("root-a")
			r.plug("root-b")
			v := r.wait(func(v View) bool {
				if v.Goal.Now.Phase == PhaseLook || v.Goal.Now.Phase == PhasePIN {
					t.Fatalf("the other card was taken by itself: %+v", v.Goal.Now)
				}
				if v.Goal.Now.Phase != PhasePick || len(v.Goal.Now.Pick) != 2 {
					return false
				}
				// the list can come before both cards were read
				var odd, good int
				for _, p := range v.Goal.Now.Pick {
					if p.Why == tc.why && p.Reading == tc.reading {
						odd++
					} else if pickable(p) {
						good++
					}
				}
				return odd == 1 && good == 1
			})
			r.take(idOf(t, v, "root-b"))
			// a busy card that says at last which it is can be picked too
			if tc.reading {
				r.press(`{"do":"pick","card":""}`, func(v View) bool { return v.Goal.Now.Phase == PhasePick })
				r.mu.Lock()
				over = true
				r.mu.Unlock()
				r.wait(func(v View) bool { return picks(2)(v) && pickable(v.Goal.Now.Pick[0]) && pickable(v.Goal.Now.Pick[1]) })
			}
			r.unwritten("root-a", "root-b")
		})
	}
}

// A key that has no serial number, such as one for websites only, is no second card.
func TestAKeyWithoutASerialNumberIsNoSecondCard(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.start()
	r.walk(at("new-card", PhasePlug))
	over := false
	r.answersWith("strange", mgmtapp.ErrNoSerial, &over)
	r.plug("strange")
	r.plug("root-a")
	r.wait(at("new-card", PhaseLook))
}

// A press on a page that shows another card than the one the step is about now does nothing.
func TestAPressForAnotherCardIsRefused(t *testing.T) {
	t.Parallel()
	r, v := choosingRootA(t, "root-a", "root-b")
	a, b := idOf(t, v, "root-a"), idOf(t, v, "root-b")
	r.take(a) // an old page shows root-a from here on
	r.press(`{"do":"pick","card":""}`, picks(2))
	r.press(`{"do":"pick","card":"`+b+`"}`, at("new-card", PhaseLook))
	r.refused(window.ErrNotNow, lookOf(a, "Red", ""), lookOf("", "Red", ""), `{"do":"look","look":"Red","note":""}`)
	if book, _ := r.keeper.Read(); len(book.Looks) != 0 {
		t.Errorf("the look went to another card: %+v", book.Looks)
	}
	r.press(lookOf(b, "", ""), picked(b))
	r.refused(window.ErrNotNow, pinOf(a), `{"do":"ask","kind":"new-pin"}`)
	r.refused(window.ErrMessage, `{"do":"ask","kind":"begin","card":"`+b+`"}`)
	if n := r.person.count("Choose the PIN of root-a"); n != 0 {
		t.Errorf("the PIN was asked %d times", n)
	}
	r.unwritten("root-a", "root-b")
	// the page that shows the card of now still works
	r.press(pinOf(b), func(View) bool { return r.person.count("Choose the PIN of root-a") > 0 })
}

// The page of the PIN is the yes, so it says which card gets it. The digits stand in a member of their own, which no terminal
// prints, and in no line.
func TestTheQuestionForThePINSaysWhichCard(t *testing.T) {
	t.Parallel()
	r, _ := choosingRootA(t, "root-a", "root-b")
	r.passkeysOnly("day-a", mgmtapp.AppPIV|mgmtapp.AppOpenPGP, mgmtapp.AppPIV|mgmtapp.AppOpenPGP)
	r.plug("day-a")
	v := r.wait(picks(3))
	id := idOf(t, v, "day-a")
	r.press(`{"do":"pick","card":"`+id+`"}`, at("new-card", PhaseLook))
	r.press(lookOf(id, "", "in the laptop"), picked(id))
	r.person.mu.Lock()
	r.person.chosen = nil
	r.person.mu.Unlock()
	r.press(pinOf(id), func(View) bool { return r.person.count("Choose the PIN of root-a") > 0 })
	r.person.mu.Lock()
	defer r.person.mu.Unlock()
	q := r.person.chosen[0]
	if want := "The card that is set up: in the laptop, YubiKey Bio, USB-C, firmware 5.7.4."; len(q.Lines) == 0 || q.Lines[0] != want {
		t.Errorf("the lines: %q", q.Lines)
	}
	if q.Digits != "0303" || strings.Contains(strings.Join(append(q.Lines, q.Title, q.Note, q.Button), " "), "0303") {
		t.Errorf("the digits %q; %+v", q.Digits, q)
	}
}

// What is read for the list and for the look at a card changes no answer about the PIN of a good card.
func TestANewCardPassesTheLook(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.start()
	r.plug("strange")
	for _, role := range []string{RoleRoot, RoleDay} {
		if tries, err := (&Leader{s: r.s}).lookAtNew(t.Context(), NewCard{Name: "new", Role: role}, openpgpapp.Serial(serials["strange"]), false); err != nil || tries != 3 {
			t.Errorf("%s: %d, %v", role, tries, err)
		}
	}
	if s := r.roots[serials["strange"]].State(); !s.PIN.Factory || s.PIN.TriesLeft != 3 {
		t.Errorf("the card: %+v", s)
	}
	r.asItWas("strange")
}
