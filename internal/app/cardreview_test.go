//go:build linux

package app

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// What the first safety review of the card page found, each held by a test.

func numberOf(name string) openpgpapp.Serial { return openpgpapp.Serial(serials[name]) }

func TestAChangeOfACardThatCannotBeOpenedSaysThatNothingWasSent(t *testing.T) {
	t.Parallel()
	r, piv := pivRig(t, rootcardtest.Options{PIN: ownPIN, PUK: ownPUK})
	r.act(actCardPage)
	open := r.s.cfg.Readers.HandPIV
	r.s.cfg.Readers.HandPIV = func(ctx context.Context, serial uint32, job rootcard.Job) (ceremony.HandPINCard, error) {
		if job == rootcard.JobChangePIN || job == rootcard.JobChangePUK {
			return nil, errors.New("another program has the card")
		}
		return open(ctx, serial, job)
	}
	for _, pin := range []string{pinPIV, pinPUK} {
		r.person.values = []string{ownPIN, "24681357", "24681357"}
		if pin == pinPUK {
			r.person.values[0] = ownPUK
		}
		p := r.act(actCardPIN, pinActOf(pin, true)...)
		if p.Said == nil || p.Said.Words != saidFailed+" "+saidNothing {
			t.Fatalf("%s: %s", pin, asJSON(t, p.Said))
		}
	}
	if !piv.PINIs([]byte(ownPIN)) || !piv.PUKIs([]byte(ownPUK)) {
		t.Fatal("something was changed")
	}
}

func TestWhatTheLastActSaidStaysWhenTheCardIsReadAgain(t *testing.T) {
	t.Parallel()
	r := newCardRig(t, nil)
	r.act(actCardPage)
	r.person.pin = wrongValue
	first := r.act(actCardPIN, pinActOf(pinGPG, false)...)
	wants(t, first, "Wrong.")
	if again := r.act(actCardPage); again.Said == nil || again.Said.Words != first.Said.Words {
		t.Fatalf("%s", asJSON(t, again.Said))
	}
	if p := r.act(actCardMark); p.Said != nil {
		t.Fatalf("%s", asJSON(t, p.Said))
	}
}

func TestAnEndThatIsNotGoodIsAWarning(t *testing.T) {
	t.Parallel()
	r := newCardRig(t, nil)
	r.act(actCardPage)
	warns := func(p CardPage) bool { return p.Said != nil && p.Said.Warn }
	if p := r.act(actCardPIN, pinActOf(pinGPG, false)...); warns(p) {
		t.Fatalf("%s", asJSON(t, p.Said))
	}
	r.person.pin = wrongValue
	if p := r.act(actCardPIN, pinActOf(pinGPG, false)...); !warns(p) {
		t.Fatalf("%s", asJSON(t, p.Said))
	}
}

func TestAnEmptyOldAdminPINIsSentOnlyWithMoreThanTwoTries(t *testing.T) {
	t.Parallel()
	const line = "Leave it empty only for a card that still has the factory Admin PIN. On another card that costs one try."
	r := newCardRig(t, nil)
	model := r.days[r.serial].model
	r.act(actCardPage)
	r.person.values = []string{"", "86420975", "86420975"}
	wants(t, r.act(actCardPIN, pinActOf(pinAdmin, true)...), saidChanged)
	if !slices.Contains(r.person.lines[0], line) {
		t.Errorf("%q", r.person.lines[0])
	}

	model.SetTries(3, 0, 2)
	sent := gpgSent(model)
	r.act(actCardPage)
	r.person.values = []string{"", "75319864", "75319864"}
	wants(t, r.act(actCardPIN, pinActOf(pinAdmin, true)...), saidFewForEmpty)
	if _, _, admin := model.Tries(); admin != 2 || gpgSent(model) != sent {
		t.Fatalf("%d tries, %d commands with a PIN", admin, gpgSent(model)-sent)
	}
}

// A window that says yes without what the person typed gives no yes to an emptying.
func TestAnEmptyingNeedsWhatWasTyped(t *testing.T) {
	t.Parallel()
	r := newCardRig(t, filled)
	r.act(actCardPage)
	r.act(actCardEmpty)
	r.person.silent = true
	p := r.act(actCardEmptyYes)
	if r.days[r.serial].model.Public(openpgpcardtest.Signature) == nil {
		t.Fatalf("emptied: %s", asJSON(t, p.Said))
	}
}

// The window is closed after the yes: the emptying goes on to its end, and its words are kept for the terminal.
func TestAnEmptyingThatOutlivesTheWindowKeepsItsWords(t *testing.T) {
	t.Parallel()
	r := newCardRig(t, filled)
	r.wire = func(tr openpgpapp.Transport) openpgpapp.Transport { return atTheEnd{tr, r.end} }
	r.act(actCardPage)
	r.act(actCardEmpty)
	if err := r.do(`{"do":"card-empty-yes","card":"` + r.id + `"}`); err != nil {
		t.Fatal(err)
	}
	r.s.Settle()
	if r.s.Emptying() || r.s.LateWords() == "" || r.days[r.serial].model.Public(openpgpcardtest.Signature) != nil {
		t.Fatalf("%q", r.s.LateWords())
	}
}

// atTheEnd closes the program at the command that ends the GPG part.
type atTheEnd struct {
	openpgpapp.Transport
	end context.CancelFunc
}

func (a atTheEnd) Transmit(command []byte, budget time.Duration) ([]byte, error) {
	if len(command) > 1 && command[1] == 0xE6 {
		a.end()
	}
	return a.Transport.Transmit(command, budget)
}

// A card that the person named, that no folder has and that has no role, is offered as a new card, and its name goes. A
// marked one is not: ritueel never takes a marked card as a new one (record 0042).
func TestACardThatThePersonNamedCanBecomeANewCard(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.rootCard("strange", rootcardtest.Options{PIN: "hq4tz9"})
	named := numberOf("root-b")
	if err := r.keeper.KeepCard(KnownCard{Serial: named, Name: "travel", Role: RoleNew}); err != nil {
		t.Fatal(err)
	}
	if err := r.keeper.KeepLook(named, Look{Name: "red"}); err != nil {
		t.Fatal(err)
	}
	if err := r.keeper.KeepCard(KnownCard{Serial: numberOf("day-a"), Name: "kept", Role: RoleNew}); err != nil {
		t.Fatal(err)
	}
	if err := r.keeper.KeepNeverEmpty(numberOf("day-a"), true, "", ""); err != nil {
		t.Fatal(err)
	}
	r.start()
	r.walk(at("new-card", PhasePlug))
	for _, name := range []string{"root-a", "root-b", "day-a"} {
		r.plug(name)
	}
	v := r.wait(picks(3))
	of := func(name string) PickCard {
		id := idOf(t, v, name)
		return v.Goal.Now.Pick[slices.IndexFunc(v.Goal.Now.Pick, func(p PickCard) bool { return p.ID == id })]
	}
	if p := of("root-b"); !pickable(p) {
		t.Fatalf("%+v", p)
	}
	if p := of("day-a"); p.Why != greyMarked {
		t.Fatalf("%+v", p)
	}
	id := idOf(t, v, "root-b")
	r.press(`{"do":"pick","card":"`+id+`"}`, picked(id))
	r.walk(func(View) bool {
		b, err := r.keeper.Read()
		k, ok := b.card(named)
		return err == nil && ok && k.Name == "root-a"
	})
	b, err := r.keeper.Read()
	if err != nil || b.Looks[named].Name != "red" || slices.ContainsFunc(b.Cards, func(c KnownCard) bool { return c.Name == "travel" }) {
		t.Fatalf("%+v %v", b, err)
	}
}
