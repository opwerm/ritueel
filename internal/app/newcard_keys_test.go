//go:build linux

package app

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// What is on a card is looked at before anything is sent to it, also when a set-up that stopped goes on.

// writes counts the commands that change a card or carry a secret of it, in both of its parts. A Verify of the PIV part is not
// among them: it is also how the count of the tries is read.
func (r *rig) writes(name string) (n int) {
	r.t.Helper()
	for _, c := range []rootcardtest.Command{rootcardtest.ChangeReference, rootcardtest.ResetRetryCounter, rootcardtest.SetManagementKey,
		rootcardtest.Authenticate, rootcardtest.GenerateKey, rootcardtest.PutData, rootcardtest.DeleteKey} {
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

// gotAKeyWhileItWasOut gives the card its key while it is out and the program runs, plugs it in and has the person try again. The
// card gets no command that changes it and none with a PIN or a key of it, and the person reads why.
func (r *rig) gotAKeyWhileItWasOut(name string, use func(r *rig, name string), says string) {
	r.t.Helper()
	r.wait(func(v View) bool { return v.Goal != nil && v.Goal.Open && v.Goal.Now.Phase == PhaseMissed })
	r.unplug(name)
	use(r, name)
	before := r.writes(name)
	defer func() { // also when the words do not come
		if after := r.writes(name); after != before {
			r.t.Errorf("after “Try again” the card got %d commands with a secret or a change", after-before)
		}
	}()
	r.plug(name)
	r.hears(says + nothingChanged + " Then go on with this plan: it asks for a card again.")
}

// The set-up of a day-to-day card stops because the card was pulled out. It gets a key, and the person presses “Try again”.
func TestADayCardThatGotAKeyBeforeTryAgainIsSentNothing(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		use  func(r *rig, name string)
		says string
	}{"a GPG key": {aGPGKey, cardHoldsGPG}, "a PIV key": {aPIVKey, cardHoldsKeys}} {
		for at, ins := range map[string]byte{"at its PIN": 0x20, "at the change of its Admin PIN": 0x24} {
			t.Run(name+", pulled out "+at, func(t *testing.T) {
				t.Parallel()
				r := made(t)
				r.wish(r.addCard())
				var pulled atomic.Bool
				day := r.days[serials["day-b"]]
				day.before = func(sent byte) { // of the set-up: its file is locked before the first change
					if sent == ins && !pulled.Load() && len(r.glob("sealed/cards/day-b-*")) > 0 {
						day.there = false
						pulled.Store(true)
					}
				}
				r.walk(func(View) bool { return pulled.Load() })
				r.gotAKeyWhileItWasOut("day-b", tc.use, tc.says)
			})
		}
	}
}

// The same for a root card, which is pulled out before its touch or before it gets its management key.
func TestARootCardThatGotAKeyBeforeTryAgainIsSentNothing(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		use  func(r *rig, name string)
		says string
		pull func(r *rig)
	}{
		"a GPG key, pulled out before its touch": {aGPGKey, cardHoldsGPG, func(r *rig) {
			r.roots[serials["root-a"]].PullAfter(rootcardtest.Point{Command: rootcardtest.SetManagementKey}) // the next command needs the touch
			r.walk(at("new-card", PhaseMissed))
		}},
		"a GPG key, pulled out before its management key": {aGPGKey, cardHoldsGPG, beforeItsManagementKey},
		"a PIV key, pulled out before its management key": {aPIVKey, cardHoldsKeys, beforeItsManagementKey},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRig(t)
			r.start()
			tc.pull(r)
			r.gotAKeyWhileItWasOut("root-a", tc.use, tc.says)
		})
	}
}

// A run opens its card again after it asked the person something. Each time the card is looked at right before that, and a card
// that got a key is not opened for the run.
func TestACardThatIsReadiedIsLookedAtEachTimeItIsOpened(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		use  func(r *rig, name string)
		says string
	}{"a GPG key": {aGPGKey, cardHoldsGPG}, "a PIV key": {aPIVKey, cardHoldsKeys}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRig(t)
			s := r.start()
			opened := 0
			ways := (&Leader{s: s}).keylessOnly(next.Cards{
				Day: func(context.Context, openpgpapp.Serial) (daycard.Session, error) { opened++; return nil, nil },
				Root: func(context.Context, uint32, int) (ceremony.RootCard, error) {
					opened++
					return nil, nil
				},
			})
			serial := serials["root-a"]
			r.plug("root-a")
			both := func() (day, root error) {
				_, day = ways.Day(t.Context(), openpgpapp.Serial(serial))
				_, root = ways.Root(t.Context(), serial, 2)
				return day, root
			}
			if day, root := both(); day != nil || root != nil || opened != 2 {
				t.Fatalf("an empty card: %v, %v, opened %d times", day, root, opened)
			}
			r.unplug("root-a")
			tc.use(r, "root-a")
			r.plug("root-a")
			if day, root := both(); day == nil || root == nil || opened != 2 || sentence(day) != tc.says || sentence(root) != tc.says {
				t.Errorf("a card with a key: %v, %v, opened %d times", day, root, opened)
			}
		})
	}
}

// The set-up of a root card goes on, and asks the person something before it opens the card once more. The card gets a key just then.
func TestARootCardThatGotAKeyDuringAQuestionIsSentNothing(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.start()
	beforeItsManagementKey(r)
	r.unplug("root-a")
	var before atomic.Int64
	var once sync.Once
	r.person.mu.Lock()
	r.person.instead = func(title string) (string, error, bool) {
		if title == "Make the root card root-a ready" {
			once.Do(func() {
				r.unplug("root-a")
				aGPGKey(r, "root-a")
				r.plug("root-a")
				before.Store(int64(r.writes("root-a")))
			})
		}
		return "", nil, false
	}
	r.person.mu.Unlock()
	r.plug("root-a")
	r.walk(func(v View) bool {
		return before.Load() > 0 && v.Goal != nil && (v.Goal.Now.Phase == PhaseMissed || v.Goal.Steps[v.Goal.At].base().Kind != "new-card")
	})
	if got := int64(r.writes("root-a")) - before.Load(); got != 0 {
		t.Errorf("the card got %d commands with a secret or a change", got)
	}
	r.hears(cardHoldsGPG + nothingChanged)
}

func beforeItsManagementKey(r *rig) {
	r.roots[serials["root-a"]].PullBefore(rootcardtest.Point{Command: rootcardtest.SetManagementKey})
	r.walk(at("new-card", PhaseMissed))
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

// The card goes on after a restart, and gets a GPG key while the page that asks for its PIN is open: the typed PIN is not sent.
func TestARootCardThatGetsAKeyWhileItsPINIsAskedIsSentNothing(t *testing.T) {
	r := newRig(t)
	r.start()
	r.endAfterThePIN("root-a")
	card := r.roots[serials["root-a"]]
	l := &Leader{s: r.s}
	verifies := func() int { return card.Received(rootcardtest.Verify) }
	n := verifies()
	if err := l.noKeys(t.Context(), RoleRoot, openpgpapp.Serial(serials["root-a"])); err != nil {
		t.Fatal(err)
	}
	look := verifies() - n // the Verify commands of one look, which carry no PIN
	var writes, atAnswer int
	tries := r.rootTriesNow()
	r.person.instead = func(title string) (string, error, bool) {
		if title != "PIN of root-a" {
			return "", nil, false
		}
		aGPGKey(r, "root-a")
		writes, atAnswer = r.writes("root-a"), verifies()
		return wrongPIN, nil, true // a PIN that reaches the card costs a try, so it is seen
	}
	ch := &cardChoice{refused: map[uint32]string{}, unread: map[openpgpapp.Serial]bool{}}
	if ok, err := l.finishRootPIN(t.Context(), "root-a", openpgpapp.Serial(serials["root-a"]), ch); ok || err != nil || !ch.other {
		t.Errorf("finishRootPIN: %v, %v, %+v", ok, err, ch)
	}
	if got := verifies() - atAnswer; got != look {
		t.Errorf("the card got %d Verify commands after the answer, and a look has %d", got, look)
	}
	if got := r.rootTriesNow(); got != tries {
		t.Errorf("the PIN reached the card: %d tries left, before %d", got, tries)
	}
	if after := r.writes("root-a"); after != writes {
		t.Errorf("the card got %d commands that change it", after-writes)
	}
	if n := r.person.count("Check the PIN of root-a"); n != 1 || !r.person.read(cardHoldsGPG+nothingChanged) {
		t.Errorf("the PIN was asked %d times; said %q", n, r.person.said)
	}
}
