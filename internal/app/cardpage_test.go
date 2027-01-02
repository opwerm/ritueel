//go:build linux

package app

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/cardreset"
	"ritueel.id/ritueel/internal/cardview"
	"ritueel.id/ritueel/internal/daycard"
	evidencepiv "ritueel.id/ritueel/internal/handoff/evidence/piv"
	"ritueel.id/ritueel/internal/owners"
	"ritueel.id/ritueel/internal/pivread"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/mgmtcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
	"ritueel.id/ritueel/internal/window"
	"ritueel.id/ritueel/internal/window/question"
)

// typing is the person on the page of a card: it keeps the yeses that were asked, and types pin into each field for a
// secret. no says which yes is refused, by its number from 1.
type typing struct {
	*person0
	pin     string
	no      int
	shown   []question.Plan
	secrets int
}

func (p *typing) Confirm(ctx context.Context, q question.Plan) error {
	p.shown = append(p.shown, q)
	if err := p.person0.Confirm(ctx, q); err != nil {
		return err
	}
	if len(p.shown) == p.no {
		return question.ErrNo
	}
	return nil
}

func (p *typing) Secret(ctx context.Context, q question.Secret) ([]byte, error) {
	p.secrets++
	p.can(q.Title, func(ctx context.Context) error { _, err := p.desk.Secret(ctx, q); return err })
	return []byte(p.pin), nil
}

// cardRig is a program with one named day-to-day card plugged in, which can be emptied.
type cardRig struct {
	*rig
	person *typing
	id     string
	serial uint32
	store  *owners.Store
	// wire changes the way to the GPG part of the card that is read for an emptying.
	wire func(openpgpapp.Transport) openpgpapp.Transport
}

func newCardRig(t *testing.T, prepare func(c *openpgpcardtest.Card)) *cardRig {
	t.Helper()
	r := &cardRig{rig: newRig(t), serial: serials["day-a"]}
	with := mgmtcardtest.Options{Serial: r.serial, Firmware: [3]byte{5, 8, 0}, SaysAll: true, FormFactor: 3}
	r.dayCard("day-a", openpgpcardtest.Options{UserPIN: "582047", Resettable: true, Firmware: [3]byte{5, 8, 0}, Beside: mgmtcardtest.New(with)})
	model := r.days[r.serial].model
	if prepare != nil {
		prepare(model)
	}
	r.says = map[uint32]*mgmtcardtest.Card{r.serial: mgmtcardtest.New(with)}

	r.home = t.TempDir()
	store, err := owners.Open(r.home, "")
	if err != nil {
		t.Fatal(err)
	}
	list := &owners.List{}
	if err := list.SetCard(strconv.Itoa(int(r.serial)), "day-a", ""); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(list); err != nil {
		t.Fatal(err)
	}
	r.store = store
	if err := r.keeper.KeepCard(KnownCard{Name: "day-a", Serial: openpgpapp.Serial(r.serial)}); err != nil {
		t.Fatal(err)
	}
	r.cardOptions = func(o cardreset.Options) cardreset.Options {
		return cardreset.ForTest(t, o, cardreset.Doubles{
			ReadPIV: func(_ context.Context, serial uint32) (pivread.Reading, error) {
				var places []cardview.Place
				for _, id := range evidencepiv.Slots() {
					places = append(places, cardview.Place{ID: id, Presence: cardview.PlaceNoKey})
				}
				return pivread.ForTest(t, serial, places), nil
			},
			OpenGPG: func(_ string, serial uint32) (mgmtapp.Info, daycard.ResetSession, error) {
				var tr openpgpapp.Transport = model.Transport()
				if r.wire != nil {
					tr = r.wire(tr)
				}
				info, s, err := mgmtapp.OpenForReset(tr, openpgpapp.Serial(serial), openpgpapp.Options{})
				if err != nil {
					return info, nil, err
				}
				return info, s, nil
			},
		})
	}
	r.start()
	r.person = &typing{person0: r.rig.person, pin: "582047"}
	r.s.cfg.Window = r.person
	r.plug("day-a")
	v := r.wait(func(v View) bool {
		return slices.ContainsFunc(v.Cards, func(c Card) bool { return c.Name == "day-a" && c.Plugged })
	})
	r.id = v.Cards[slices.IndexFunc(v.Cards, func(c Card) bool { return c.Name == "day-a" })].ID
	return r
}

// act does an act of the page of the card and returns the page as it is when the act is over.
func (r *cardRig) act(word string, more ...string) CardPage {
	r.t.Helper()
	text := `{"do":"` + word + `","card":"` + r.id + `"` + strings.Join(more, "") + `}`
	if err := r.do(text); err != nil {
		r.t.Fatalf("%s: %v", text, err)
	}
	r.s.goals.Wait()
	deadline := time.Now().Add(time.Minute)
	for {
		_, v := r.view(0)
		if p := v.CardPage; p != nil && p.Busy == "" {
			return *p
		}
		if time.Now().After(deadline) {
			r.t.Fatal("the page stays busy")
		}
		time.Sleep(time.Millisecond)
	}
}

func pinRow(t *testing.T, p CardPage, pin string) CardPINRow {
	t.Helper()
	i := slices.IndexFunc(p.PINs, func(r CardPINRow) bool { return r.PIN == pin })
	if i < 0 {
		t.Fatalf("no row of %s: %+v", pin, p)
	}
	return p.PINs[i]
}

func offers(p CardPage, act string) bool {
	return slices.ContainsFunc(p.Parts, func(part CardPart) bool { return part.Act == act })
}

// noPINOut holds that no state of the program and no fault holds a value that was typed.
func (r *cardRig) noPINOut(values ...string) {
	r.t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	out := asJSON(r.t, r.states)
	for _, err := range r.faults {
		out += err.Error()
	}
	for _, v := range values {
		if strings.Contains(out, v) {
			r.t.Errorf("a value that was typed is in what the program gave out")
		}
	}
}

func filled(c *openpgpcardtest.Card) {
	c.SetKey(openpgpcardtest.Signature, openpgpcardtest.Key{Fingerprint: [20]byte{1, 9}, Created: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)})
}

func TestTheCardPageShowsTheCardAndTakesNoOtherAct(t *testing.T) {
	t.Parallel()
	r := newCardRig(t, filled)
	r.refused(window.ErrNotNow, `{"do":"card-page","card":"another"}`, `{"do":"card-empty","card":"`+r.id+`"}`,
		`{"do":"card-empty-yes","card":"`+r.id+`"}`)
	r.refused(window.ErrMessage, `{"do":"card-page","card":"`+r.id+`","name":"x"}`, `{"do":"card-empty","card":"`+r.id+`","yes":true}`)
	p := r.act(actCardPage)
	if p.Name != "day-a" || p.Number == "" || len(p.Parts) != 3 || p.Marked || !p.Markable || !offers(p, "empty") {
		t.Fatalf("%s", asJSON(t, p))
	}
	if row := pinRow(t, p, pinGPG); !row.Test || !row.Change {
		t.Errorf("%+v", row)
	}
	if about := asJSON(t, p.About); strings.Contains(about, strconv.Itoa(int(r.serial))) {
		t.Errorf("the whole serial number is on the page: %s", about)
	}
	r.refused(window.ErrNotNow, `{"do":"card-unmark","card":"`+r.id+`"}`, `{"do":"card-gpg-on","card":"`+r.id+`"}`,
		`{"do":"card-empty-yes","card":"`+r.id+`"}`, `{"do":"card-pin","card":"`+r.id+`","pin":"management","change":false}`)
}

func TestTheGPGPartIsEmptiedOnlyAfterTheTypedWords(t *testing.T) {
	t.Parallel()
	r := newCardRig(t, filled)
	model := r.days[r.serial].model
	r.act(actCardPage)

	p := r.act(actCardEmpty)
	if p.AskAct != "empty" || len(p.Ask) == 0 || !slices.ContainsFunc(p.Ask, func(l CardLine) bool { return l.Warn }) {
		t.Fatalf("%s", asJSON(t, p))
	}
	// the name is not typed, then the second line is not: nothing is deleted
	for _, no := range []int{1, 2} {
		r.person.shown, r.person.no = nil, no
		p = r.act(actCardEmptyYes)
		if p.Said == nil || p.Said.Words != nothingDeleted || model.Public(openpgpcardtest.Signature) == nil {
			t.Fatalf("no %d: %s", no, asJSON(t, p))
		}
		if len(r.person.shown) != no {
			t.Fatalf("no %d: %d questions", no, len(r.person.shown))
		}
		r.refused(window.ErrNotNow, `{"do":"card-empty-yes","card":"`+r.id+`"}`)
		r.act(actCardEmpty)
	}
	if first, second := r.person.shown[0], r.person.shown[1]; first.Name != "day-a" || !strings.HasPrefix(second.Name, "delete ") || !first.Destroys || !second.Destroys {
		t.Errorf("%q and %q", first.Name, second.Name)
	}

	r.person.shown, r.person.no = nil, 0
	p = r.act(actCardEmptyYes)
	if p.Said == nil || p.Said.Words == nothingDeleted || model.Public(openpgpcardtest.Signature) != nil {
		t.Fatalf("%s", asJSON(t, p))
	}
}

// broken is a card that stops answering at the command that ends its GPG part.
type broken struct{ openpgpapp.Transport }

func (b broken) Transmit(command []byte, budget time.Duration) ([]byte, error) {
	if len(command) > 1 && command[1] == 0xE6 {
		return nil, errors.New("the card does not answer")
	}
	return b.Transport.Transmit(command, budget)
}

func TestAnEmptyingThatBreaksStillSaysItsWords(t *testing.T) {
	t.Parallel()
	r := newCardRig(t, filled)
	r.wire = func(tr openpgpapp.Transport) openpgpapp.Transport { return broken{tr} }
	r.act(actCardPage)
	r.act(actCardEmpty)
	p := r.act(actCardEmptyYes)
	if p.Said == nil || p.Said.Words == "" || p.Said.Words == nothingDeleted || len(p.Said.Why) == 0 {
		t.Fatalf("%s", asJSON(t, p))
	}
}

func TestTheMarkIsSetAtOnceAndTakenAwayOnlyWithAYes(t *testing.T) {
	t.Parallel()
	r := newCardRig(t, filled)
	r.act(actCardPage)
	p := r.act(actCardMark)
	if !p.Marked || len(r.person.shown) != 0 {
		t.Fatalf("%s", asJSON(t, p))
	}
	r.refused(window.ErrNotNow, `{"do":"card-mark","card":"`+r.id+`"}`)
	r.person.no = 1
	if p = r.act(actCardUnmark); !p.Marked || p.Said == nil || p.Said.Words != "The mark stays." {
		t.Fatalf("%s", asJSON(t, p))
	}
	if p = r.act(actCardUnmark); p.Marked || r.person.shown[1].Name != "day-a" {
		t.Fatalf("%s", asJSON(t, p))
	}
}

func TestAMarkedCardIsNotEmptied(t *testing.T) {
	t.Parallel()
	r := newCardRig(t, filled)
	if err := r.store.MarkNeverEmpty(strconv.Itoa(int(r.serial))); err != nil {
		t.Fatal(err)
	}
	if p := r.act(actCardPage); !p.Marked || offers(p, "empty") {
		t.Fatalf("%s", asJSON(t, p))
	}
	r.refused(window.ErrNotNow, `{"do":"card-empty","card":"`+r.id+`"}`)
}

func TestAPINIsTestedAndNeverGivenOut(t *testing.T) {
	t.Parallel()
	r := newCardRig(t, nil)
	r.act(actCardPage)
	test := []string{`,"pin":"gpg"`, `,"change":false`}
	if p := r.act(actCardPIN, test...); p.Said == nil || p.Said.Words != saidRight {
		t.Fatalf("%s", asJSON(t, p))
	}
	r.person.pin = "739184"
	if p := r.act(actCardPIN, test...); p.Said == nil || !strings.HasPrefix(p.Said.Words, "Wrong. 2 tries left.") {
		t.Fatalf("%s", asJSON(t, p))
	}
	asked := r.person.secrets
	if p := r.act(actCardPIN, test...); p.Said == nil || p.Said.Words != saidBefore || asked+1 != r.person.secrets {
		t.Fatalf("%s", asJSON(t, p))
	}
	r.noPINOut("582047", "739184")
}

func TestNothingIsAskedWithOneTryLeft(t *testing.T) {
	t.Parallel()
	r := newCardRig(t, func(c *openpgpcardtest.Card) { c.SetTries(1, 0, 3) })
	p := r.act(actCardPage)
	if row := pinRow(t, p, pinGPG); row.Test || row.Change || !strings.Contains(row.Text, "One try left.") {
		t.Fatalf("%+v", row)
	}
	r.refused(window.ErrNotNow, `{"do":"card-pin","card":"`+r.id+`","pin":"gpg","change":false}`,
		`{"do":"card-pin","card":"`+r.id+`","pin":"gpg","change":true}`)
	if r.person.secrets != 0 {
		t.Errorf("a PIN was asked for")
	}
}
