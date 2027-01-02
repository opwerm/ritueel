//go:build linux || darwin

package cardreset_test

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"ritueel.id/ritueel/internal/cardreset"
	"ritueel.id/ritueel/internal/cardview"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/fsx"
	evidencepiv "ritueel.id/ritueel/internal/handoff/evidence/piv"
	"ritueel.id/ritueel/internal/owners"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
	"ritueel.id/ritueel/internal/pivread"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/mgmtcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
	"ritueel.id/ritueel/internal/wanted"
)

var gpgPlaces = []openpgpcardtest.Slot{openpgpcardtest.Signature, openpgpcardtest.Decryption, openpgpcardtest.Authentication}

func TestACardIsEmptied(t *testing.T) {
	c := plain(mine).threeKeys()
	w := newWorld(t, c)
	p := w.look().Page()
	if p.Card != blue || len(p.Lines) != 3 || p.Unknown != 3 || p.SecondLine != "delete 3 unknown keys" || len(p.CardFiles) != 0 ||
		p.State != "No PIN is blocked; the keys work with the user PIN." || !strings.Contains(p.Deletes, "for ever") {
		t.Errorf("the page is %+v", p)
	}
	if len(c.acts(0)) != 0 {
		t.Errorf("the question sent %v", c.acts(0))
	}
	r, err := w.empty(w.yes())
	must(t, err)
	if r.Outcome != cardreset.OutcomeEmpty || c.truth() != daycard.PartEmpty || !strings.Contains(r.Words, "is empty") {
		t.Errorf("%+v, the card is %q", r, c.truth())
	}
	// The normal yes: a part that holds no key.
	p = w.look().Page()
	if p.SecondLine != "" || p.Unknown != 0 || len(p.Lines) != 0 {
		t.Errorf("the page of an empty part is %+v", p)
	}
	// A card whose certificate of the maker is another one after the reset is emptied, and says so.
	c = plain(mine).threeKeys()
	w = newWorld(t, c)
	d := w.doubles()
	open := d.OpenGPG
	d.OpenGPG = func(port string, serial uint32) (mgmtapp.Info, daycard.ResetSession, error) {
		info, s, err := open(port, serial)
		return info, &otherMaker{ResetSession: s}, err
	}
	q, err := cardreset.Look(t.Context(), cardreset.ForTest(t, w.bare(), d))
	must(t, err)
	y, err := answer(q, blue, "delete 3 unknown keys")
	must(t, err)
	r, err = w.empty(y)
	w.refusedFor("another certificate", err, cardreset.ReasonMakerKey)
	if r.Outcome != cardreset.OutcomeEmpty {
		t.Errorf("%+v", r)
	}
}

// otherMaker shows another certificate of the maker after the reset.
type otherMaker struct {
	daycard.ResetSession
	renewed bool
}

func (o *otherMaker) Renew() error { o.renewed = true; return o.ResetSession.Renew() }

func (o *otherMaker) FactoryCertificate() ([]byte, error) {
	if o.renewed {
		return []byte{1}, nil
	}
	return o.ResetSession.FactoryCertificate()
}

// Rule 1 of the card page. Every key is shown, whatever place it is in, and the name alone deletes no unknown one.
func TestAResetNamesEveryKeyAndAnUnknownOneNeedsTheSecondAnswer(t *testing.T) {
	// A key that the records call ended, beside a key that no record knows.
	b := person(t, "1111111")
	ended := ownKey(t, b)
	wrong := func(t *testing.T, q *cardreset.Question, name, second string, want error) {
		t.Helper()
		if y, err := answer(q, name, second); y != nil || !errors.Is(err, want) {
			t.Errorf("%q and %q: %v, want %v", name, second, err, want)
		}
		if n, err := q.Name(name); (n == nil) != errors.Is(want, cardreset.ErrName) || (err != nil) != errors.Is(want, cardreset.ErrName) {
			t.Errorf("%q as the name: %v", name, err)
		}
	}
	for i, slot := range gpgPlaces {
		t.Run(fmt.Sprintf("GPG %d", i), func(t *testing.T) {
			c := plain(mine).gpgKey(slot)
			lines := 1
			if slot != openpgpcardtest.Signature {
				c.p384(ended)
				lines = 2
			}
			w := newWorld(t, c)
			w.owner("Ada", b.Dir)
			q := w.look()
			p := q.Page()
			if len(p.Lines) != lines || p.Lines[0].Answer != cardview.UnknownKey || p.Unknown != 1 || p.SecondLine != "delete 1 unknown key" {
				t.Fatalf("the page is %+v", p)
			}
			if lines == 2 && (p.Lines[1].Answer != cardview.KnownKey || p.Lines[1].Place == p.Lines[0].Place) {
				t.Errorf("the known key is %+v", p.Lines[1])
			}
			for _, n := range []string{"", "Blue-card", "blue-card ", " blue-card", "blue", "yes", "delete 1 unknown key", fmt.Sprint(mine)} {
				wrong(t, q, n, p.SecondLine, cardreset.ErrName)
			}
			for _, s := range []string{"", "delete 1 unknown key ", "Delete 1 unknown key", "delete 2 unknown keys", "delete", blue} {
				wrong(t, q, blue, s, cardreset.ErrSecondLine)
			}
			if len(c.acts(0)) != 0 {
				t.Fatalf("a wrong answer sent %v", c.acts(0))
			}
			y, err := answer(q, blue, p.SecondLine)
			must(t, err)
			r, err := w.empty(y)
			must(t, err)
			if r.Outcome != cardreset.OutcomeEmpty || c.truth() != daycard.PartEmpty {
				t.Errorf("%+v, the card is %q", r, c.truth())
			}
		})
	}
	// An unknown key in the PIV part stays and is judged apart. A reading that leaves out a PIV place, or gives one twice,
	// is no reading.
	for i, id := range evidencepiv.Slots() {
		c := plain(mine).pivKey(id, spki(t, newKey(t)))
		w := newWorld(t, c)
		if p := w.look().Page(); p.Unknown != 0 || p.SecondLine != "" || len(p.Lines) != 0 || !strings.Contains(p.Deletes, "PIV part and the passkeys stay") {
			t.Errorf("%s: the page is %+v", id, p)
		}
		all := c.piv
		c.piv = slices.Delete(slices.Clone(all), i, i+1)
		w.notLooked("without "+id, w.options(), cardview.ReasonNotReadable)
		c.piv = append(slices.Clone(all), all[i])
		w.notLooked("twice "+id, w.options(), cardview.ReasonNotReadable)
	}
	// The normal yes takes no second line.
	w := newWorld(t, plain(mine))
	wrong(t, w.look(), blue, "delete 1 unknown key", cardreset.ErrSecondLine)
}

// ownKey gives the folder a signing key that ended, and returns its public half.
func ownKey(t *testing.T, b *severaltest.Bundle) *ecdsa.PublicKey {
	t.Helper()
	at := severaltest.Born.AddDate(0, 0, 10)
	fp := b.BindCard("B", "sign", "day", severaltest.Card{Name: "old-day", Serial: "4444444"}, true, at)
	key := parseKey(t, b.LastSubkey())
	b.Revoke("B", at.AddDate(0, 0, 1), fp)
	return key
}

// person is a folder with a key from before, and the keys B and C that were made on two root cards.
func person(t *testing.T, cardOfB string) *severaltest.Bundle {
	t.Helper()
	b := severaltest.New(t)
	b.Attested = true
	b.EditRoot = func(r *files.RootJSON) {
		r.StoreRef = &files.StoreRef{Serial: map[string]string{"B": cardOfB, "C": "2222222"}[r.Label], Row: 2}
	}
	b.Adopt()
	b.Birth()
	return b
}

func TestTheResetStopsWhenTheCardChangedSinceTheYes(t *testing.T) {
	changed := cardreset.ReasonChanged
	type step struct {
		change func(t *testing.T, w *world, c *model)
		want   []string
	}
	for name, s := range map[string]step{
		"nothing": {func(*testing.T, *world, *model) {}, nil},
		"another card of the same model": {func(_ *testing.T, w *world, _ *model) { w.ports["1-1"] = plain(second).threeKeys() },
			[]string{changed, cardview.ReasonNotReadable}},
		"the card is out": {func(_ *testing.T, w *world, _ *model) { w.ports["1-1"] = nil }, []string{changed, cardview.ReasonNotReadable}},
		"one key more":    {func(_ *testing.T, _ *world, c *model) { c.gpgKey(openpgpcardtest.Authentication) }, []string{changed}},
		"another key with the same record": {func(_ *testing.T, _ *world, c *model) { c.gpgKey(openpgpcardtest.Signature) },
			[]string{changed}},
		"a key in the PIV part": {func(t *testing.T, _ *world, c *model) { c.pivKey("9a", spki(t, newKey(t))) }, []string{changed}},
		"a PIV place that is not seen now": {func(_ *testing.T, _ *world, c *model) { c.piv = c.piv[1:] },
			[]string{changed, cardview.ReasonNotReadable}},
		"a try of a PIN":         {func(_ *testing.T, _ *world, c *model) { c.SetTries(2, 0, 3) }, []string{changed}},
		"the part went off":      {func(_ *testing.T, _ *world, c *model) { c.switchedOff() }, []string{changed}},
		"another name":           {func(t *testing.T, w *world, _ *model) { must(t, w.list.SetCard(fmt.Sprint(mine), "red", "")); w.save() }, []string{changed}},
		"the mark is set":        {func(_ *testing.T, w *world, _ *model) { w.mark() }, []string{changed, cardreset.ReasonNeverEmpty}},
		"the mark is not read":   {func(_ *testing.T, w *world, _ *model) { w.never = cardview.Unknown }, []string{changed, cardview.ReasonRecords}},
		"the list is broken":     {func(t *testing.T, w *world, _ *model) { must(t, os.WriteFile(w.store.ListPath(), []byte("{"), 0o600)) }, []string{changed, cardview.ReasonRecords}},
		"a folder more":          {func(t *testing.T, w *world, _ *model) { w.owner("Bob", t.TempDir()) }, []string{changed}},
		"a note in a folder":     {func(t *testing.T, w *world, _ *model) { cardOf(t, w, fmt.Sprint(mine)) }, []string{changed}},
		"it is a server card":    {func(t *testing.T, w *world, _ *model) { serverCard(t, w) }, []string{changed, cardview.ReasonNotReset}},
		"a folder that is gone":  {func(t *testing.T, w *world, _ *model) { must(t, os.RemoveAll(ada(w))) }, []string{cardview.ReasonFolder}},
		"a folder that is empty": {func(t *testing.T, w *world, _ *model) { must(t, os.Remove(filepath.Join(ada(w), "ritueel.yaml"))) }, []string{changed, cardview.ReasonFolder}},
	} {
		t.Run(name, func(t *testing.T) {
			c := plain(mine).gpgKey(openpgpcardtest.Signature)
			w := newWorld(t, c)
			b := severaltest.New(t)
			b.Adopt()
			w.owner("Ada", b.Dir)
			y := w.yes()
			s.change(t, w, c)
			if s.want == nil {
				_, err := w.empty(y)
				must(t, err)
				return
			}
			keys := c.Public(openpgpcardtest.Signature)
			r := w.notEmptied(name, y, s.want...)
			if r.Words != "Nothing was deleted." || len(r.CardFiles) != 0 || c.Public(openpgpcardtest.Signature) != keys {
				t.Errorf("%+v", r)
			}
			// A yes that met a change is used: it does not count when everything is as before.
			w.notEmptied("the same yes", y, cardreset.ReasonChanged)
		})
	}
}

func ada(w *world) string { return w.list.Owner("Ada").Bundles[0] }

func cardOf(t *testing.T, w *world, serial string) {
	t.Helper()
	put(t, ada(w), "want/cards/daily.yaml", []byte("version: 1\nserial: \""+serial+"\"\nkind: day-to-day\napplications: [openpgp]\n"))
}

func serverCard(t *testing.T, w *world) {
	t.Helper()
	put(t, ada(w), "want/cards/server.yaml", fmt.Appendf(nil, "version: 1\nserial: \"%d\"\nkind: server\napplications: [openpgp]\n", mine))
}

// A change that arrives while the card is read at the act, after its PIV part was read: the claim holds the card, and the
// folders are read after it.
func TestAChangeDuringTheSecondReading(t *testing.T) {
	c := plain(mine).threeKeys()
	w := newWorld(t, c)
	b := severaltest.New(t)
	b.Adopt()
	w.owner("Ada", b.Dir)
	y := w.yes()
	w.atPIV = func() {
		if _, err := fsx.OpenLocked(b.Dir); !errors.Is(err, fsx.ErrInUse) {
			t.Errorf("the folder is not locked while the card is read: %v", err)
		}
		cardOf(t, w, fmt.Sprint(mine))
	}
	w.notEmptied("a card file that is new", y, cardreset.ReasonChanged)
	// The locks are given back.
	l, err := fsx.OpenLocked(b.Dir)
	must(t, err)
	must(t, l.Close())
}

func TestOnlyThePluggedCardWithTheSerialIsReset(t *testing.T) {
	other := cardreset.ReasonChanged
	for _, n := range []int{2, 3} {
		cards := []*model{plain(mine).threeKeys(), plain(second).threeKeys(), plain(third).threeKeys()}[:n]
		// Every card at the chosen port in turn, at the question and at the act.
		for atLook := range n {
			for atAct := range n {
				for _, c := range cards {
					c.threeKeys()
				}
				w := newWorld(t, cards...)
				turn := func(by int) {
					for i := range cards {
						w.ports[fmt.Sprintf("1-%d", i+1)] = cards[(i+by)%n]
					}
				}
				turn(atLook)
				if atLook != 0 {
					w.notLooked("another card at the port", w.options(), cardview.ReasonNotReadable)
					continue
				}
				y := w.yes()
				turn(atAct)
				if atAct != 0 {
					w.notEmptied("swapped after the yes", y, other, cardview.ReasonNotReadable)
					continue
				}
				from := w.logs()
				_, err := w.empty(y)
				must(t, err)
				if cards[0].truth() != daycard.PartEmpty {
					t.Errorf("the card is %q", cards[0].truth())
				}
				delete(from, cards[0])
				w.untouched("the other cards", from)
			}
		}
	}
	// Two things that say different serial numbers are not one card.
	c := plain(mine)
	w := newWorld(t, c)
	d := w.doubles()
	d.ReadPIV = func(context.Context, uint32) (pivread.Reading, error) { return pivread.ForTest(t, second, c.piv), nil }
	w.notLooked("PIV of another card", cardreset.ForTest(t, w.bare(), d), cardview.ReasonNotReadable)
}

// The card is taken out before, and after, every command of the act, the reads included. Every time the next question says
// where the card stands, asks for a new yes, and can finish the work.
func TestACutResetIsSeenAndCanOnlyBeFinished(t *testing.T) {
	var mu sync.Mutex
	found := map[daycard.PartState]int{}
	for name, o := range map[string]openpgpcardtest.Options{
		"a card that says it is off": {}, "a card that only answers so": {OffAnswer: 0x9000}, "a card that refuses the selection": {OffAnswer: 0x6985},
	} {
		for _, delivered := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, delivered %v", name, delivered), func(t *testing.T) {
				t.Parallel()
				for n, done := 0, false; !done; n++ {
					if n > 200 {
						t.Fatal("the work does not end")
					}
					c := newModel(mine, o, mgmtcardtest.Options{}).threeKeys()
					b := newSetUps(t)
					b.setUp("daily", mine, 1)
					w := newWorld(t, c)
					w.owner("Ada", b.dir)
					y := w.yes()
					w.wire = func(_ *model, tr *openpgpcardtest.Transport) openpgpapp.Transport {
						if delivered {
							tr.UnplugAnswerAfter(n)
						} else {
							tr.UnplugAfter(n)
						}
						return tr
					}
					from := len(c.Log())
					r, err := w.empty(y)
					w.wire = nil
					after, sent := c.truth(), len(c.acts(from)) != 0
					if err == nil {
						if r.Outcome != cardreset.OutcomeEmpty || after != daycard.PartEmpty {
							t.Errorf("cut %d: %+v, the card is %q", n, r, after)
						}
						done = true
						continue
					}
					mu.Lock()
					found[after]++
					mu.Unlock()
					// The result never says more than what was seen.
					switch {
					case r.Outcome == cardreset.OutcomeEmpty || strings.Contains(r.Words, "is empty"):
						t.Errorf("cut %d: %+v", n, r)
					case sent && r.Outcome == cardreset.OutcomeNothingSent, sent && strings.Contains(r.Words+err.Error(), "Nothing was deleted"):
						t.Errorf("cut %d: the card got %v, and the result is %+v, %v", n, c.acts(from), r, err)
					}
					if sent && b.generation("daily") != 2 {
						t.Errorf("cut %d: the card was changed and the generation is %d", n, b.generation("daily"))
					}
					w.notEmptied("the yes a second time", y, cardreset.ReasonChanged)

					// The next run, with no note of the first one.
					q := w.look()
					p := q.Page()
					// A card that only answers so is not said to have lost its keys.
					doubt := after == daycard.PartOff && o.OffAnswer != 0
					if want := map[daycard.PartState]string{
						daycard.PartWorking: "the keys work with the user PIN", daycard.PartAdminBlocked: "the keys still work with the user PIN",
						daycard.PartBothBlocked: "the keys can never be used again", daycard.PartOff: "its keys are gone", daycard.PartEmpty: "holds no key",
					}[after]; doubt == strings.Contains(p.State, want) || doubt != strings.Contains(p.State, "could not read") {
						t.Fatalf("cut %d: the card is %q, and the page says %q", n, after, p.State)
					}
					gone := after == daycard.PartOff || after == daycard.PartEmpty
					if gone != (p.SecondLine == "") || gone != (len(p.Lines) == 0) || (after == daycard.PartOff && !doubt) != strings.Contains(p.Deletes, "Only the last step is left") ||
						doubt != strings.Contains(p.Deletes, "This deletes nothing.") || doubt != (p.Act == "Switch the GPG part on again.") {
						t.Errorf("cut %d: the card is %q, and the page is %+v", n, after, p)
					}
					// A number that the cut left too high is named while the Admin PIN can still be the one of before.
					if left := b.generation("daily") == 2 && (after == daycard.PartWorking || after == daycard.PartEmpty); left != strings.Contains(strings.Join(p.Notes, " "), "write 1 there again") {
						t.Errorf("cut %d: the generation is %d, the card is %q, and the notes are %q", n, b.generation("daily"), after, p.Notes)
					}
					if yes, err := answer(q, "", ""); yes != nil || err == nil {
						t.Errorf("cut %d: the next run needs no yes", n)
					}
					want := cardreset.OutcomeEmpty
					if doubt {
						want = cardreset.OutcomeSwitchedOn
					}
					if r, err = w.empty(w.yes()); err != nil || r.Outcome != want || c.truth() != daycard.PartEmpty || !strings.Contains(r.Words, "no place holds a key") {
						t.Fatalf("cut %d: the next run stops: %v, %+v", n, err, r)
					}
					if b.generation("daily") != 2 {
						t.Errorf("cut %d: the generation is %d after the second run", n, b.generation("daily"))
					}
				}
			})
		}
	}
	t.Cleanup(func() { // after the parallel tests
		for _, s := range []daycard.PartState{daycard.PartWorking, daycard.PartAdminBlocked, daycard.PartBothBlocked, daycard.PartOff, daycard.PartEmpty} {
			if found[s] == 0 {
				t.Errorf("no cut left the state %q, so the test shows nothing about it", s)
			}
		}
	})
}

// A card that answers as if it is switched off, and does not say so itself: nobody calls its keys gone, nobody is asked to
// delete them, and the act sends the one command that switches on. It is in operation all the time here.
func TestAPartThatIsNotReadIsNeverCalledEmpty(t *testing.T) {
	const on = "00440000 Lc 0: 9000"
	for _, selection := range []bool{false, true} {
		c := plain(mine).threeKeys()
		b := newSetUps(t)
		b.setUp("daily", mine, 1)
		w := newWorld(t, c)
		w.owner("Ada", b.dir)
		w.pins = new(daycard.PINMemory)
		activated := func() bool { return slices.Contains(c.acts(0), on) }
		var until func() bool
		w.wire = func(_ *model, tr *openpgpcardtest.Transport) openpgpapp.Transport {
			return &refusesFirstRead{Transport: tr, selection: selection, until: until}
		}
		page := func() {
			t.Helper()
			q := w.look()
			p := q.Page()
			if p.Act != "Switch the GPG part on again." || !strings.HasPrefix(p.Deletes, "This deletes nothing. ritueel could not read whether keys are there.") ||
				!strings.Contains(p.State, "could not read") || strings.Contains(p.State, "gone") ||
				len(p.Lines) != 0 || p.Unknown != 0 || p.Summary != "" || len(p.Notes) != 0 || p.SecondLine != "" || len(p.CardFiles) != 0 {
				t.Errorf("the page is %+v", p)
			}
			if y, err := answer(q, blue, "delete 3 unknown keys"); y != nil || !errors.Is(err, cardreset.ErrSecondLine) {
				t.Errorf("a yes to a deletion is taken: %v", err)
			}
		}
		// It goes on answering so.
		page()
		triesPIN(t, w.pins, c)
		c.SetTries(3, 0, 3)
		r, err := w.empty(w.yes())
		w.refusedFor("a part that stays so", err, cardview.ReasonNotReadable)
		if r.Outcome != cardreset.OutcomeUnfinished || !strings.Contains(r.Words, "deleted nothing") || !strings.Contains(r.Words, "could not read") ||
			c.truth() != daycard.PartWorking || b.generation("daily") != 1 || len(r.CardFiles) != 0 {
			t.Errorf("%+v, the card is %q, the generation is %d", r, c.truth(), b.generation("daily"))
		}
		if sent := c.acts(0); len(sent) != 2 || sent[1] != on { // the first is the PIN of triesPIN
			t.Errorf("the card got %v", sent)
		}
		// After the command it shows its keys: they are there, and nobody says that something was deleted.
		n := len(c.Log())
		until = func() bool { return slices.Contains(c.acts(n), on) }
		r, err = w.empty(w.yes())
		must(t, err)
		if r.Outcome != cardreset.OutcomeSwitchedOn || !strings.Contains(r.Words, "deleted nothing") || !strings.Contains(r.Words, "the keys work with the user PIN") ||
			strings.Contains(r.Words, "no place holds a key") || !slices.Equal(c.acts(n), []string{on}) || c.truth() != daycard.PartWorking {
			t.Errorf("%+v, the card is %q and got %v", r, c.truth(), c.acts(n))
		}
		if triesPIN(t, w.pins, c) {
			t.Error("the memory of refused PINs was cleared, and the part was not empty")
		}
		if !activated() || b.generation("daily") != 1 {
			t.Errorf("the generation is %d", b.generation("daily"))
		}
	}
	// A record places a key in use on the card: that refusal stays on this road.
	b := person(t, fmt.Sprint(mine))
	b.BindCard("B", "sign", "day", severaltest.Card{Name: "day", Serial: fmt.Sprint(mine)}, true, severaltest.Born.AddDate(0, 0, 10))
	root, ok := b.Signer("B").Public().(*ecdsa.PublicKey)
	if !ok {
		t.Fatal("the key B is of another kind")
	}
	w := newWorld(t, plain(mine).threeKeys().pivKey("83", spki(t, root)))
	w.owner("Ada", b.Dir)
	w.wire = func(_ *model, tr *openpgpcardtest.Transport) openpgpapp.Transport {
		return &refusesFirstRead{Transport: tr}
	}
	w.notLooked("a key in use", w.options(), cardview.ReasonInUse, cardview.ReasonKeyGone)
}

// A part that was emptied with another tool and not switched on again: to switch it on raises no number, so the words say that
// a folder still has the Admin PIN of before.
func TestTheSwitchingOnSaysWhichFolderSendsAnOldPIN(t *testing.T) {
	c := newModel(mine, openpgpcardtest.Options{OffAnswer: 0x6985}, mgmtcardtest.Options{}).threeKeys().switchedOff()
	b := newSetUps(t)
	b.setUp("daily", mine, 1)
	w := newWorld(t, c)
	w.owner("Ada", b.dir)
	r, err := w.empty(w.yes())
	must(t, err)
	if r.Outcome != cardreset.OutcomeSwitchedOn || b.generation("daily") != 1 || len(r.CardFiles) != 0 ||
		!strings.Contains(r.Words, "The next ceremony for Ada would send the Admin PIN of before") {
		t.Errorf("%+v, the generation is %d", r, b.generation("daily"))
	}
	// The next page says it too, because the answer of the act can be lost.
	const old = "If this part was emptied with another tool, the next ceremony for Ada would send the Admin PIN of before. Empty it here once more: then that ceremony asks first."
	if p := w.look().Page(); !slices.Contains(p.Notes, old) || len(p.CardFiles) != 1 {
		t.Errorf("the page is %+v", p)
	}
	r, err = w.empty(w.yes())
	must(t, err)
	if r.Outcome != cardreset.OutcomeEmpty || b.generation("daily") != 2 {
		t.Errorf("%+v, the generation is %d", r, b.generation("daily"))
	}
	if p := w.look().Page(); slices.Contains(p.Notes, old) {
		t.Errorf("the number went up, and the page is %+v", p)
	}
	// A part that holds a key was not emptied last, and a folder that set no Admin PIN sends none.
	b = newSetUps(t)
	b.setUp("daily", mine, 1)
	w = newWorld(t, plain(mine).threeKeys())
	w.owner("Ada", b.dir)
	if p := w.look().Page(); len(p.Notes) != 0 {
		t.Errorf("the page of a part with keys is %+v", p)
	}
	w = newWorld(t, plain(mine))
	w.owner("Ada", t.TempDir())
	if p := w.look().Page(); len(p.Notes) != 0 {
		t.Errorf("the page with no set-up is %+v", p)
	}
}

// A number that is higher than that of every locked Admin PIN has three causes, and the card cannot say which one it was. To
// write the old number back after a whole emptying costs a try, so the words advise it only to a person who is sure.
func TestTheNoteOfAHigherNumberNamesEveryCause(t *testing.T) {
	// Emptied to the end, and somebody made a key since.
	c := plain(mine).threeKeys()
	b := newSetUps(t)
	b.setUp("daily", mine, 1)
	w := newWorld(t, c)
	w.owner("Ada", b.dir)
	_, err := w.empty(w.yes())
	must(t, err)
	note := func(what string) {
		t.Helper()
		notes := w.look().Page().Notes
		if len(notes) != 1 || !strings.HasPrefix(notes[0], "want/cards/daily.yaml in the folder "+b.dir+" of Ada asks for a new Admin PIN: it says admin_pin_generation: 2,") ||
			!strings.HasSuffix(notes[0], " has the number 1. You wrote that, or this card was emptied since, or an emptying was cut before it began. "+
				"Leave it as it is when you are not sure: the next ceremony asks which Admin PIN the card has. Only when no emptying was done, write 1 there again.") {
			t.Errorf("%s: the notes are %q", what, notes)
		}
	}
	note("after the emptying")
	c.gpgKey(openpgpcardtest.Signature)
	note("with a key that was made since")

	// A card that is set up and waits for its first key. The run dies after the number went up.
	c = plain(mine)
	b = newSetUps(t)
	b.setUp("daily", mine, 1)
	w = newWorld(t, c)
	w.owner("Ada", b.dir)
	b.cardFile("daily", mine, wanted.CardDayToDay, "admin_pin_generation: 2\n")
	note("a card with no key")
}

// What comes after the last comparison of everything else, and before the first command, stops the act too: the lists have no
// lock. The card files get their old number again.
func TestAChangeAfterTheCardFilesWereRaised(t *testing.T) {
	// The card holds a key that no folder on the list knows, until the folder of Bob comes.
	used := person(t, fmt.Sprint(mine))
	used.BindCard("B", "sign", "day", severaltest.Card{Name: "day", Serial: fmt.Sprint(mine)}, true, severaltest.Born.AddDate(0, 0, 10))
	key := parseKey(t, used.LastSubkey())
	for name, change := range map[string]func(t *testing.T, w *world){
		"a folder that names the key as in use": func(_ *testing.T, w *world) { w.owner("Bob", used.Dir) },
		"the mark is set":                       func(_ *testing.T, w *world) { w.mark() },
		"the mark is not read":                  func(_ *testing.T, w *world) { w.never = cardview.Unknown },
		"another name":                          func(t *testing.T, w *world) { must(t, w.list.SetCard(fmt.Sprint(mine), "red", "")); w.save() },
		"the list is broken":                    func(t *testing.T, w *world) { must(t, os.WriteFile(w.store.ListPath(), []byte("{"), 0o600)) },
	} {
		b := newSetUps(t)
		b.setUp("daily", mine, 1)
		old := b.text("daily")
		c := plain(mine).p384(key)
		w := newWorld(t, c)
		w.owner("Ada", b.dir)
		y := w.yes()
		w.atFacts = func(n int) {
			if n == 2 {
				if b.generation("daily") != 2 {
					t.Errorf("%s: the last reading is not after the raise", name)
				}
				change(t, w)
			}
		}
		r := w.notEmptied(name, y, cardreset.ReasonChanged)
		if w.facts != 2 || b.text("daily") != old || r.Words != "Nothing was deleted." || len(r.CardFiles) != 0 {
			t.Errorf("%s: %d readings, %+v, the file is %q", name, w.facts, r, b.text("daily"))
		}
	}
}

// The generation in the card file is higher before the card gets its first command that changes it, and it never goes up twice.
func TestTheAdminPINGenerationIsRaisedBeforeTheReset(t *testing.T) {
	c := plain(mine).threeKeys()
	ada, bob, none := newSetUps(t), newSetUps(t), newSetUps(t)
	ada.setUp("daily", mine, 1)
	ada.setUp("other", second, 1)
	bob.setUp("spare", mine, 3)
	none.cardFile("new", mine, wanted.CardDayToDay, "")
	old := ada.text("daily")
	w := newWorld(t, c)
	w.owner("Ada", ada.dir)
	w.owner("Bob", bob.dir)
	w.owner("Example", none.dir)
	w.pins = new(daycard.PINMemory)
	want := []cardreset.CardFile{{Owner: "Ada", Folder: ada.dir, Card: "daily"}, {Owner: "Bob", Folder: bob.dir, Card: "spare"}}
	before3 := tree(t, none.dir)
	y := w.yes()
	if p := w.look().Page(); !slices.Equal(p.CardFiles, want) {
		t.Errorf("the page names %+v", p.CardFiles)
	}
	if ada.text("daily") != old {
		t.Error("the question changed a card file")
	}

	// The first command that changes the card does not arrive. The file is changed already, and the folder is clean.
	commands := 0
	w.wire = func(_ *model, tr *openpgpcardtest.Transport) openpgpapp.Transport {
		return &before{Transport: tr, f: func(b []byte) {
			if writes(b) {
				commands++
				if a, b := ada.generation("daily"), bob.generation("spare"); a != 2 || b != 4 {
					t.Errorf("a command that changes the card is sent, and the generations are %d and %d", a, b)
				}
				tr.UnplugAfter(0)
			}
		}}
	}
	r, err := w.empty(y)
	w.refusedFor("a cut at the first command", err, cardreset.ReasonUnfinished)
	if commands == 0 || !slices.Equal(r.CardFiles, want) || !strings.Contains(r.Words, "Ada, Bob asks which Admin PIN") {
		t.Errorf("%d commands, %+v", commands, r)
	}
	if got := ada.text("daily"); got != strings.Replace(old, "admin_pin_generation: 1", "admin_pin_generation: 2", 1) {
		t.Errorf("the card file is %q", got)
	}
	if ada.generation("other") != 1 || tree(t, none.dir) != before3 {
		t.Error("another card file was changed")
	}
	for _, dir := range []string{ada.dir, bob.dir} {
		if entries, err := os.ReadDir(filepath.Join(dir, "want/cards")); err != nil || len(entries) > 2 {
			t.Errorf("a file is left behind: %v, %v", entries, err)
		}
	}

	// The next run finds the higher number and leaves it.
	w.wire = nil
	if p := w.look().Page(); len(p.CardFiles) != 0 {
		t.Errorf("the next run raises again: %+v", p.CardFiles)
	}
	r, err = w.empty(w.yes())
	must(t, err)
	if ada.generation("daily") != 2 || bob.generation("spare") != 4 || len(r.CardFiles) != 0 {
		t.Errorf("the generations are %d and %d, %+v", ada.generation("daily"), bob.generation("spare"), r)
	}
}

// The card files that do not change, and the ones that cannot be changed.
func TestTheCardFilesThatStay(t *testing.T) {
	for name, tc := range map[string]struct {
		build  func(b *setUps)
		raised bool
		want   int64
	}{
		"a number that a person raised": {func(b *setUps) { b.cardFile("daily", mine, wanted.CardDayToDay, "admin_pin_generation: 7\n") }, false, 7},
		"no number in the file":         {func(b *setUps) { b.cardFile("daily", mine, wanted.CardDayToDay, "") }, true, 2},
		"a number that is too low": {func(b *setUps) {
			b.setUp("daily", mine, 5)
			b.cardFile("daily", mine, wanted.CardDayToDay, "admin_pin_generation: 1\n")
		}, true, 6},
		"no new line at the end":      {func(b *setUps) { b.cardFile("daily", mine, wanted.CardDayToDay, "decryption_touch: on") }, true, 2},
		"a comment behind the number": {func(b *setUps) { b.cardFile("daily", mine, wanted.CardDayToDay, "admin_pin_generation: 1 # mine\n") }, true, 2},
	} {
		t.Run(name, func(t *testing.T) {
			b := newSetUps(t)
			b.setUp("daily", mine, 1)
			tc.build(b)
			w := newWorld(t, plain(mine).threeKeys())
			w.owner("Ada", b.dir)
			r, err := w.empty(w.yes())
			must(t, err)
			if b.generation("daily") != tc.want || (len(r.CardFiles) == 1) != tc.raised || !strings.Contains(b.text("daily"), "# my own words") {
				t.Errorf("the generation is %d, %+v, the file is %q", b.generation("daily"), r, b.text("daily"))
			}
		})
	}
	// The folder of a company has a card file of the card and no locked PIN. With a locked file of the card that no record
	// explains, it is not known what the next ceremony sends.
	for _, sealed := range []bool{false, true} {
		dir := company(t)
		(&setUps{t: t, dir: dir}).cardFile("daily", mine, wanted.CardDayToDay, "")
		w := newWorld(t, plain(mine).threeKeys())
		w.owner("Example", dir)
		old := tree(t, dir)
		if sealed {
			put(t, dir, files.SealedCardPath("daily", strings.Repeat("a", 64)), []byte("sealed"))
			if _, err := cardreset.Look(t.Context(), w.options()); err == nil {
				t.Error("a locked file that no record explains is passed over")
			}
			continue
		}
		r, err := w.empty(w.yes())
		must(t, err)
		if len(r.CardFiles) != 0 || tree(t, dir) != old {
			t.Errorf("the folder of a company was changed: %+v", r)
		}
	}
	// A file that cannot be written: nothing is sent.
	b := newSetUps(t)
	b.setUp("daily", mine, 1)
	w := newWorld(t, plain(mine).threeKeys())
	w.owner("Ada", b.dir)
	y := w.yes()
	cards := filepath.Join(b.dir, "want/cards")
	must(t, os.Chmod(cards, 0o500))
	t.Cleanup(func() { _ = os.Chmod(cards, 0o700) })
	if r := w.notEmptied("a folder that cannot be written", y, cardview.ReasonRecords); b.generation("daily") != 1 || r.Words != "Nothing was deleted." {
		t.Errorf("the generation is %d, %+v", b.generation("daily"), r)
	}
}

// The context ends after the card file was changed: nothing is sent, and the file gets its old number again. When that fails,
// the words name the file and the old number.
func TestAStopBeforeTheFirstCommand(t *testing.T) {
	b, second := newSetUps(t), newSetUps(t)
	b.setUp("daily", mine, 1)
	second.setUp("spare", mine, 3)
	old := b.text("daily") + second.text("spare")
	c := plain(mine).threeKeys()
	w := newWorld(t, c)
	w.owner("Ada", b.dir)
	w.owner("Bob", second.dir)
	y := w.yes()
	ctx, cancel := context.WithCancel(t.Context())
	w.atFacts = func(n int) {
		if n == 2 {
			if b.generation("daily") != 2 || second.generation("spare") != 4 {
				t.Error("the card files were not raised, so the test shows nothing")
			}
			cancel()
		}
	}
	from := len(c.Log())
	r, err := y.Do(ctx)
	if !errors.Is(err, context.Canceled) || r.Outcome != cardreset.OutcomeNothingSent || len(c.acts(from)) != 0 ||
		r.Words != "Nothing was deleted." || len(r.CardFiles) != 0 || b.text("daily")+second.text("spare") != old {
		t.Errorf("%v, %+v, sent %v, the file is %q", err, r, c.acts(from), b.text("daily"))
	}
	// Ended before all.
	w.atFacts = nil
	y = w.yes()
	if r, err := y.Do(ctx); !errors.Is(err, context.Canceled) || r.Outcome != cardreset.OutcomeNothingSent {
		t.Errorf("%v, %+v", err, r)
	}

	// The part itself refuses before its first command, because the card changed after the last reading of the folders.
	w.atFacts = func(n int) {
		if n == 2 {
			c.SetKey(openpgpcardtest.Decryption, openpgpcardtest.Key{Fingerprint: [20]byte{77}, Created: made})
		}
	}
	r = w.notEmptied("another key at the last moment", w.yes(), cardreset.ReasonChanged)
	if w.facts != 2 || r.Words != "Nothing was deleted." || len(r.CardFiles) != 0 || b.text("daily")+second.text("spare") != old {
		t.Errorf("%+v, the file is %q", r, b.text("daily"))
	}
	w.atFacts = nil

	// The second file cannot be written: the first one gets its old number again.
	y = w.yes()
	locked := filepath.Join(second.dir, "want/cards")
	must(t, os.Chmod(locked, 0o500))
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	r = w.notEmptied("the second file", y, cardview.ReasonRecords)
	if r.Words != "Nothing was deleted." || len(r.CardFiles) != 0 || b.text("daily")+second.text("spare") != old {
		t.Errorf("%+v, the file is %q", r, b.text("daily"))
	}
	must(t, os.Chmod(locked, 0o700))

	// The old number cannot be written back into one of the two.
	y = w.yes()
	w.atFacts = func(n int) {
		if n == 2 {
			must(t, os.Chmod(locked, 0o500))
			w.never = cardview.Yes
		}
	}
	r = w.notEmptied("the way back", y, cardreset.ReasonChanged)
	if want := []cardreset.CardFile{{Owner: "Bob", Folder: second.dir, Card: "spare"}}; !slices.Equal(r.CardFiles, want) ||
		!strings.Contains(r.Words, "want/cards/spare.yaml in the folder "+second.dir+" of Bob") || !strings.Contains(r.Words, "Write 3 there again") ||
		strings.Contains(r.Words, "daily") || b.generation("daily") != 1 || second.generation("spare") != 4 {
		t.Errorf("%+v, the generations are %d and %d", r, b.generation("daily"), second.generation("spare"))
	}
	// The next question names it too, as after a crash at that moment, and no number goes up a second time.
	must(t, os.Chmod(locked, 0o700))
	w.atFacts, w.never = nil, cardview.No
	p := w.look().Page()
	notes := strings.Join(p.Notes, "\n")
	if !strings.Contains(notes, "want/cards/spare.yaml in the folder "+second.dir+" of Bob") || !strings.Contains(notes, "write 3 there again") || len(p.CardFiles) != 1 {
		t.Errorf("the page is %+v", p)
	}
	if q, err := cardreset.Look(ctx, w.options()); q != nil || !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
}

// The context ends at any command that changes the card: the work goes on to its end, because a card with one blocked PIN is
// the worst one.
func TestAStopAfterTheFirstCommandIsNotHeeded(t *testing.T) {
	for at := 1; at <= 8; at++ {
		c := plain(mine).threeKeys()
		w := newWorld(t, c)
		y := w.yes()
		ctx, cancel := context.WithCancel(t.Context())
		n := 0
		w.wire = func(_ *model, tr *openpgpcardtest.Transport) openpgpapp.Transport {
			return &before{Transport: tr, f: func(b []byte) {
				if writes(b) {
					if n++; n == at {
						cancel()
					}
				}
			}}
		}
		r, err := y.Do(ctx)
		if err != nil || ctx.Err() == nil || r.Outcome != cardreset.OutcomeEmpty || c.truth() != daycard.PartEmpty {
			t.Errorf("an end at command %d: %v, %+v, the card is %q", at, err, r, c.truth())
		}
		cancel()
	}
}

// What the run remembers of refused PINs is dropped for this card, and only when the part was seen empty.
func TestTheMemoryOfPINsIsClearedAfterTheReset(t *testing.T) {
	c := plain(mine).threeKeys()
	w := newWorld(t, c)
	w.pins = new(daycard.PINMemory)
	refusedPIN := func() bool { return !triesPIN(t, w.pins, c) }
	if refusedPIN() {
		t.Fatal("the first try was not sent")
	}
	if !refusedPIN() {
		t.Fatal("the memory does not remember, so the test shows nothing")
	}
	y := w.yes()
	c.gpgKey(openpgpcardtest.Signature)
	w.notEmptied("a change", y, cardreset.ReasonChanged)
	if !refusedPIN() {
		t.Error("the memory was cleared, and nothing was deleted")
	}
	_, err := w.empty(w.yes())
	must(t, err)
	if refusedPIN() {
		t.Error("a PIN that the reset may have made right is still refused")
	}
}

// practise makes the folder one of the practice of Ada.
func practise(t *testing.T, w *world, dir string) {
	t.Helper()
	practice, err := owners.OpenPractice(w.home, "")
	must(t, err)
	list := &owners.List{}
	_, err = list.AddOwner("Ada")
	must(t, err)
	must(t, list.AddBundle("Ada", dir))
	must(t, practice.Save(list))
}

func TestTheLocks(t *testing.T) {
	changeFree := func(t *testing.T) (*world, *model, []string) {
		c := plain(mine).threeKeys()
		w := newWorld(t, c)
		dirs := []string{t.TempDir(), t.TempDir(), t.TempDir()}
		w.owner("Ada", dirs[0], dirs[1])
		practise(t, w, dirs[2])
		put(t, dirs[2], "ritueel.yaml", []byte(settled))
		return w, c, dirs
	}
	// Somebody works in one of the folders, one of the practice too.
	for i := range 3 {
		w, c, dirs := changeFree(t)
		y := w.yes()
		held, err := fsx.OpenLocked(dirs[i])
		must(t, err)
		n, readings := len(c.Log()), w.readings
		w.notEmptied("a folder in use", y, cardreset.ReasonInUse)
		if len(c.Log()) != n || w.readings != readings {
			t.Error("the card was read, and a folder is in use")
		}
		must(t, held.Close())
		for _, dir := range dirs { // no lock stays
			l, err := fsx.OpenLocked(dir)
			must(t, err)
			must(t, l.Close())
		}
	}
	// A folder that is missing, at the question and at the act.
	w, c, dirs := changeFree(t)
	y := w.yes()
	must(t, os.RemoveAll(dirs[1]))
	n := len(c.Log())
	w.notEmptied("a folder that is gone", y, cardview.ReasonFolder)
	if len(c.Log()) != n {
		t.Error("the card was read, and a folder is gone")
	}
	w.notLooked("a folder that is gone", w.options(), cardview.ReasonRecords, cardview.ReasonFolder)

	// All are held until the last command.
	w, _, dirs = changeFree(t)
	y = w.yes()
	checked := 0
	w.wire = func(_ *model, tr *openpgpcardtest.Transport) openpgpapp.Transport {
		return &before{Transport: tr, f: func([]byte) {
			for _, dir := range dirs {
				if l, err := fsx.OpenLocked(dir); err == nil {
					_ = l.Close()
					t.Error("a folder is not locked")
				}
			}
			checked++
		}}
	}
	_, err := w.empty(y)
	must(t, err)
	if checked < 20 {
		t.Errorf("only %d commands were seen", checked)
	}

	// One folder under two paths is one lock and one change of its card file.
	b := newSetUps(t)
	b.setUp("daily", mine, 1)
	link := filepath.Join(t.TempDir(), "link")
	must(t, os.Symlink(filepath.Dir(b.dir), link))
	w = newWorld(t, plain(mine).threeKeys())
	w.owner("Ada", b.dir)
	practise(t, w, filepath.Join(link, filepath.Base(b.dir)))
	if p := w.look().Page(); len(p.CardFiles) != 2 {
		t.Errorf("the folder is not read under both paths: %+v", p.CardFiles)
	}
	_, err = w.empty(w.yes())
	must(t, err)
	if b.generation("daily") != 2 {
		t.Errorf("the generation is %d", b.generation("daily"))
	}
}

// Every refusal of the question names its way out, and the card gets no command that changes it.
func TestEveryRefusalNamesItsWayOut(t *testing.T) {
	type o = openpgpcardtest.Options
	type m = mgmtcardtest.Options
	noGPG := mgmtcardtest.Supported &^ uint16(mgmtapp.AppOpenPGP)
	for name, tc := range map[string]struct {
		card    *model
		change  func(t *testing.T, w *world, o *cardreset.Options)
		reasons []string
	}{
		"the PIV part":          {change: func(_ *testing.T, _ *world, o *cardreset.Options) { o.Part = cardview.PartPIV }, reasons: []string{cardreset.ReasonNotBuilt}},
		"the passkeys":          {change: func(_ *testing.T, _ *world, o *cardreset.Options) { o.Part = cardview.PartPasskeys }, reasons: []string{cardreset.ReasonNotBuilt}},
		"no part":               {change: func(_ *testing.T, _ *world, o *cardreset.Options) { o.Part = 0 }, reasons: []string{cardreset.ReasonNotBuilt}},
		"marked as never":       {change: func(_ *testing.T, w *world, _ *cardreset.Options) { w.mark() }, reasons: []string{cardreset.ReasonNeverEmpty}},
		"the mark is not known": {change: func(_ *testing.T, w *world, _ *cardreset.Options) { w.never = cardview.Unknown }, reasons: []string{cardview.ReasonRecords}},
		"no serial number":      {change: func(_ *testing.T, _ *world, o *cardreset.Options) { o.Serial = cardreset.Serial{} }, reasons: []string{cardview.ReasonNotReadable}},
		"PIV is not read":       {change: pivError(errors.New("busy")), reasons: []string{cardview.ReasonNotReadable}},
		"PIV says too old":      {change: pivError(pivread.ErrOldCard), reasons: []string{cardview.ReasonTooOld}},
		"PIV finds no card":     {change: pivError(pivread.ErrNoCard), reasons: []string{cardview.ReasonNotReadable}},
		"PIV gives nothing":     {change: pivError(nil), reasons: []string{cardview.ReasonNotReadable}},
		"no name": {change: func(t *testing.T, w *world, _ *cardreset.Options) {
			w.list.Cards = nil
			w.save()
		}, reasons: []string{cardreset.ReasonNoName}},
		"no list": {change: func(t *testing.T, w *world, _ *cardreset.Options) {
			must(t, os.Remove(w.store.ListPath()))
		}, reasons: []string{cardview.ReasonRecords}},
		"the GPG part is off for USB": {card: newModel(mine, o{}, m{USB: &noGPG}), reasons: []string{cardview.ReasonNotReadable}},
		"firmware 5.7.3":              {card: newModel(mine, o{Firmware: [3]byte{5, 7, 3}}, m{}), reasons: []string{cardview.ReasonTooOld}},
		"a lock on the settings":      {card: newModel(mine, o{}, m{Locked: true}), reasons: []string{cardview.ReasonResetBlock}},
		"FIPS":                        {card: newModel(mine, o{}, m{FIPSCapable: 8}), reasons: []string{cardview.ReasonResetBlock}},
		"the reset is blocked":        {card: newModel(mine, o{}, m{ResetBlocked: uint16(mgmtapp.AppOpenPGP)}), reasons: []string{cardview.ReasonResetBlock}},
		"another reset is blocked":    {card: newModel(mine, o{}, m{ResetBlocked: 1}), reasons: []string{cardview.ReasonResetBlock}},
		"it does not say FIPS":        {card: newModel(mine, o{}, m{Without: []byte{0x14}}), reasons: []string{cardview.ReasonNotReadable}},
		"it does not say its form":    {card: newModel(mine, o{}, m{Without: []byte{0x04}}), reasons: []string{cardview.ReasonNotReadable}},
		"it cannot be switched off":   {card: newModel(mine, o{NoLifeCycle: true}, m{}), reasons: []string{cardview.ReasonNotReadable}},
		"a server card": {change: func(t *testing.T, w *world, _ *cardreset.Options) {
			w.owner("Ada", t.TempDir())
			serverCard(t, w)
		}, reasons: []string{cardview.ReasonNotReset}},
		"a broken card file": {change: func(t *testing.T, w *world, _ *cardreset.Options) {
			w.owner("Ada", t.TempDir())
			put(t, ada(w), "want/cards/x.yaml", fmt.Appendf(nil, "serial: \"%d\"\nnonsense: %d\n", mine, mine))
		}, reasons: []string{cardview.ReasonRecords, cardview.ReasonFolder}},
	} {
		t.Run(name, func(t *testing.T) {
			c := tc.card
			if c == nil {
				c = plain(mine)
			}
			w := newWorld(t, c.threeKeys())
			o := w.options()
			if tc.change != nil {
				tc.change(t, w, &o)
			}
			w.notLooked(name, o, tc.reasons...)
		})
	}
	// A key in use, in either part. A card of the Bio series.
	b := person(t, fmt.Sprint(mine))
	at := severaltest.Born.AddDate(0, 0, 10)
	b.BindCard("B", "sign", "day", severaltest.Card{Name: "day", Serial: fmt.Sprint(mine)}, true, at)
	bound := parseKey(t, b.LastSubkey())
	root, ok := b.Signer("B").Public().(*ecdsa.PublicKey)
	if !ok {
		t.Fatal("the key B is of another kind")
	}
	for name, tc := range map[string]struct {
		card    *model
		reasons []string
	}{
		"a signing key in use":              {plain(mine).p384(bound), []string{cardview.ReasonInUse, cardview.ReasonKeyGone}},
		"a root key in use in the PIV part": {plain(mine).pivKey("83", spki(t, root)), []string{cardview.ReasonInUse, cardview.ReasonKeyGone}},
		"both":                              {plain(mine).p384(bound).pivKey("83", spki(t, root)), []string{cardview.ReasonInUse}},
		"none of the two":                   {plain(mine), []string{cardview.ReasonKeyGone}},
	} {
		w := newWorld(t, tc.card)
		w.owner("Ada", b.Dir)
		w.notLooked(name, w.options(), tc.reasons...)
	}
	for form, want := range map[byte]string{6: cardview.ReasonResetBlock, 7: cardview.ReasonResetBlock, 8: cardview.ReasonNotReadable} {
		w := newWorld(t, plain(mine))
		d := w.doubles()
		open := d.OpenGPG
		d.OpenGPG = func(port string, serial uint32) (mgmtapp.Info, daycard.ResetSession, error) {
			info, s, err := open(port, serial)
			info.FormFactor = form
			return info, s, err
		}
		w.notLooked(fmt.Sprintf("the form factor %d", form), cardreset.ForTest(t, w.bare(), d), want)
	}
	// A yes that nobody gave.
	w := newWorld(t, plain(mine))
	for _, y := range []*cardreset.Yes{nil, {}} {
		w.notEmptied("no yes", y, cardreset.ReasonChanged)
	}
}

// The mark of a real file list.json stops the card, with a name and without one, in the list of the person and in that of
// the practice. The mark is said before all else, and says where it is taken away. Without it the card is emptied.
func TestTheMarkInTheListStopsTheEmptying(t *testing.T) {
	serial := strconv.Itoa(mine)
	c := plain(mine).threeKeys()
	w := newWorld(t, c)
	entry := func(more string) {
		t.Helper()
		must(t, os.WriteFile(w.store.ListPath(), []byte(`{"cards":[{`+more+`"serial":"`+serial+`"}],"owners":[],"version":1}`+"\n"), 0o600))
	}
	entry(`"name":"blue-card","never_empty":true,`)
	w.notLooked("a card with a name", w.options(), cardreset.ReasonNeverEmpty)
	_, err := cardreset.Look(t.Context(), w.options())
	if !strings.Contains(err.Error(), "If the mark is wrong, take it away on the page of this card: type its name there, or its role when it has no name.") {
		t.Errorf("%v", err)
	}
	entry(`"never_empty":true,`)
	w.notLooked("a card without a name", w.options(), cardreset.ReasonNeverEmpty)
	entry(`"name":"blue-card","never_empty":false,`)
	w.notLooked("a list that ritueel did not write", w.options(), cardview.ReasonRecords)

	// The practice has a list of its own, and the card is the same one.
	entry(`"name":"blue-card",`)
	practice, err := owners.OpenPractice(w.home, "")
	must(t, err)
	must(t, practice.MarkNeverEmpty(serial))
	w.notLooked("a mark of the practice", w.options(), cardreset.ReasonNeverEmpty)
	must(t, practice.UnmarkNeverEmpty(serial, "test", "test"))

	// It comes first, also beside a folder that cannot be read.
	gone := filepath.Join(t.TempDir(), "gone")
	w.list, err = w.store.Read()
	must(t, err)
	w.owner("Ada", gone)
	w.mark()
	w.notLooked("beside another refusal", w.options(), cardreset.ReasonNeverEmpty, cardview.ReasonRecords, cardview.ReasonFolder)
	w.list, err = w.store.Read()
	must(t, err)
	w.list.RemoveBundle(gone)
	w.save()

	must(t, w.store.UnmarkNeverEmpty(serial, blue, ""))
	if r, err := w.empty(w.yes()); err != nil || r.Outcome != cardreset.OutcomeEmpty {
		t.Errorf("without the mark: %+v, %v", r, err)
	}
}

func pivError(err error) func(*testing.T, *world, *cardreset.Options) {
	return func(t *testing.T, w *world, o *cardreset.Options) {
		d := w.doubles()
		d.ReadPIV = func(context.Context, uint32) (pivread.Reading, error) {
			if err == nil {
				return pivread.Reading{}, nil
			}
			return pivread.Reading{}, fmt.Errorf("the card %d: %w", mine, err)
		}
		*o = cardreset.ForTest(t, w.bare(), d)
	}
}

// Nothing differs when nothing changed: a yes is not lost to the order in which something was read.
func TestTheSameCardGivesTheSameQuestion(t *testing.T) {
	b := person(t, "1111111")
	old := ownKey(t, b)
	s := newSetUps(t)
	s.setUp("daily", mine, 1)
	s.setUp("other", second, 1)
	w := newWorld(t, plain(mine).threeKeys().p384(old).pivKey("9a", spki(t, newKey(t))))
	w.owner("Ada", b.Dir, s.dir)
	w.owner("Bob", t.TempDir())
	for range 30 {
		y := w.yes()
		w.never = cardview.No
		ctx, cancel := context.WithCancel(t.Context())
		w.wire = func(_ *model, tr *openpgpcardtest.Transport) openpgpapp.Transport {
			return &before{Transport: tr, f: func(b []byte) {
				if writes(b) {
					tr.UnplugAfter(0)
				}
			}}
		}
		_, err := y.Do(ctx)
		cancel()
		w.wire = nil
		w.refusedFor("cut at the first command", err, cardreset.ReasonUnfinished) // and never card-changed
	}
}

func TestNothingPrintsASerialNumber(t *testing.T) {
	c := plain(mine).threeKeys()
	w := newWorld(t, c)
	w.pins = new(daycard.PINMemory)
	triesPIN(t, w.pins, c) // so that the memory names the card
	o := w.options()
	q := w.look()
	n, err := q.Name(blue)
	must(t, err)
	y, err := n.Yes(q.Page(), q.Page().SecondLine)
	must(t, err)
	serial, piv := cardreset.SerialOf(mine), pivread.ForTest(t, mine, plain(mine).piv)
	// The caller keeps them in members of its own that are not exported: there fmt calls no method of them.
	inside := struct {
		o cardreset.Options
		p *cardreset.Options
		q *cardreset.Question
		d cardreset.Question
		n *cardreset.Named
		y *cardreset.Yes
		s cardreset.Serial
		r pivread.Reading
		m map[string]cardreset.Options
	}{o, &o, q, *q, n, y, serial, piv, map[string]cardreset.Options{"card": o}}
	for _, v := range []any{o, &o, q, *q, n, *n, y, q.Page(), serial, &serial, piv, &piv, inside, &inside} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%d", "%x", "%X", "%q"} {
			w.quiet(strings.ToLower(fmt.Sprintf(verb, v)))
		}
	}
	for _, v := range []any{o, *q, q, y, serial, piv} { // and no address or digest either
		if text := fmt.Sprintf("%+v", v); !strings.HasSuffix(text, "(not shown)") {
			t.Errorf("a %T prints %q", v, text)
		}
	}
	// What the caller gets is a copy.
	p := q.Page()
	p.Lines[0].Text, p.SecondLine = "changed", ""
	if q.Page().Lines[0].Text == "changed" || q.Page().SecondLine == "" {
		t.Error("the page can be changed from outside")
	}
}

// A test binary reaches no card of the machine.
func TestTheRealCardsAreNotOpenedByATest(t *testing.T) {
	w := newWorld(t, plain(mine))
	d := w.doubles()
	d.OpenGPG = nil
	w.notLooked("the GPG parts of this computer", cardreset.ForTest(t, w.bare(), d), cardview.ReasonNotReadable)
	d = w.doubles()
	d.ReadPIV = nil
	w.notLooked("the PIV parts of this computer", cardreset.ForTest(t, w.bare(), d), cardview.ReasonNotReadable)
	w.notLooked("the options of a program", w.bare(), cardview.ReasonNotReadable)
}

// The second step takes the page back that the person read, and no other one.
func TestAYesIsForThePageThatWasShown(t *testing.T) {
	b := newSetUps(t)
	b.setUp("daily", mine, 1)
	w := newWorld(t, plain(mine).threeKeys())
	w.owner("Ada", b.dir)
	q, other := w.look(), w.look()
	n, err := q.Name(blue)
	must(t, err)
	line := q.Page().SecondLine
	for name, change := range map[string]func(p *cardreset.Page){
		"no page":                         func(p *cardreset.Page) { *p = cardreset.Page{} },
		"the page of an earlier question": func(p *cardreset.Page) { *p = other.Page() },
		"a page made by hand": func(p *cardreset.Page) {
			*p = cardreset.Page{Card: p.Card, Act: p.Act, State: p.State, Unknown: p.Unknown, Lines: p.Lines, Summary: p.Summary,
				Deletes: p.Deletes, Notes: p.Notes, CardFiles: p.CardFiles, SecondLine: p.SecondLine}
		},
		"a line less":      func(p *cardreset.Page) { p.Lines = p.Lines[1:] },
		"another text":     func(p *cardreset.Page) { p.Lines[0].Text = "changed" },
		"no card file":     func(p *cardreset.Page) { p.CardFiles = nil },
		"no second answer": func(p *cardreset.Page) { p.SecondLine = "" },
		"another number":   func(p *cardreset.Page) { p.Unknown-- },
	} {
		p := q.Page()
		change(&p)
		for _, second := range []string{line, p.SecondLine} {
			if y, err := n.Yes(p, second); y != nil || !errors.Is(err, cardreset.ErrPage) {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
	// A question whose name nobody typed takes no page.
	for _, n := range []*cardreset.Named{nil, {}} {
		if y, err := n.Yes(q.Page(), line); y != nil || !errors.Is(err, cardreset.ErrName) {
			t.Error(err)
		}
	}
	if y, err := n.Yes(q.Page(), line); y == nil || err != nil {
		t.Errorf("the page as it was: %v", err)
	}
}

// Whatever a page holds is in its text: a member that is added and not shown fails here.
func TestTheTextOfAPageLeavesNothingOut(t *testing.T) {
	var page cardreset.Page
	var want []string
	fill(t, reflect.ValueOf(&page).Elem(), "Page", &want)
	if len(want) < 15 {
		t.Fatalf("only %d members were filled, so the test shows nothing", len(want))
	}
	var all strings.Builder
	for _, l := range page.Text() {
		all.WriteString(l.Text + "\n")
	}
	for _, v := range want {
		if !strings.Contains(all.String(), v) {
			t.Errorf("the text leaves out %s:\n%s", v, all.String())
		}
	}
	// What the lines of a real page carry beside their text: the place is in the text, and the answer makes the line stand out.
	w := newWorld(t, plain(mine).threeKeys())
	p := w.look().Page()
	if len(p.Lines) != 3 || p.Unknown != 3 {
		t.Fatalf("%+v", p)
	}
	text := p.Text()
	for _, l := range p.Lines {
		if !strings.Contains(l.Text, l.Place) || l.Answer != cardview.UnknownKey || !slices.Contains(text, cardreset.TextLine{Text: l.Text, Warning: true}) {
			t.Errorf("the line %+v is not in the text as a warning", l)
		}
	}
	if last := text[len(text)-2:]; !strings.HasSuffix(last[0].Text, p.Card) || !strings.HasSuffix(last[1].Text, p.SecondLine) {
		t.Errorf("the page ends with %+v", last)
	}
}

// fill gives every exported member of a value one of its own, and adds it to want. The place and the answer of a line have a
// check of their own: [cardview.Line] says both in its text.
func fill(t *testing.T, v reflect.Value, name string, want *[]string) {
	t.Helper()
	switch v.Kind() {
	case reflect.Struct:
		for i := range v.NumField() {
			f := v.Type().Field(i)
			if !f.IsExported() || v.Type() == reflect.TypeFor[cardview.Line]() && (f.Name == "Place" || f.Name == "Answer") {
				continue
			}
			fill(t, v.Field(i), name+"-"+f.Name, want)
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 2, 2))
		for i := range 2 {
			fill(t, v.Index(i), fmt.Sprintf("%s-%d", name, i), want)
		}
	case reflect.String:
		v.SetString("<" + name + ">")
		*want = append(*want, v.String())
	case reflect.Int, reflect.Int64:
		v.SetInt(int64(70001 + len(*want)))
		*want = append(*want, strconv.FormatInt(v.Int(), 10))
	default:
		t.Fatalf("%s is a %s: say here how the text shows it", name, v.Kind())
	}
}
