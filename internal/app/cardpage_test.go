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
	"ritueel.id/ritueel/internal/guide"
	evidencepiv "ritueel.id/ritueel/internal/handoff/evidence/piv"
	"ritueel.id/ritueel/internal/owners"
	"ritueel.id/ritueel/internal/pivread"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/mgmtcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
	"ritueel.id/ritueel/internal/window"
	"ritueel.id/ritueel/internal/window/question"
)

// typing is the person on the page of a card: it keeps the yeses that were asked, and types pin into each field for a
// secret, or the values one after the other while there are any. no says which yes is refused, and wrong which yes gets a
// wrong word, by its number from 1. during runs while a secret is asked.
type typing struct {
	*person0
	pin     string
	values  []string
	no      int
	wrong   int
	shown   []question.Plan
	secrets int
	during  func()
	// lines are those of each secret that was asked. silent is a window that says yes without what was typed.
	lines  [][]string
	silent bool
}

func (p *typing) Confirm(ctx context.Context, q question.Plan) error {
	p.shown = append(p.shown, q)
	if err := p.person0.Confirm(ctx, q); err != nil {
		return err
	}
	if len(p.shown) == p.no {
		return question.ErrNo
	}
	if len(p.shown) == p.wrong {
		return question.ErrWrongName
	}
	if q.Typed != nil && !p.silent {
		q.Typed(q.Name)
	}
	return nil
}

func (p *typing) Secret(ctx context.Context, q question.Secret) ([]byte, error) {
	p.secrets++
	p.lines = append(p.lines, q.Lines)
	p.can(q.Title, func(ctx context.Context) error { _, err := p.desk.Secret(ctx, q); return err })
	if p.during != nil {
		p.during()
	}
	if len(p.values) > 0 {
		v := p.values[0]
		p.values = p.values[1:]
		return []byte(v), nil
	}
	return []byte(p.pin), nil
}

// namingKeeper is the memory keeper that writes a name into the list that the page of a card reads, too.
type namingKeeper struct {
	*memory
	store *owners.Store
}

func (k namingKeeper) NameCard(serial openpgpapp.Serial, name string) error {
	if err := k.memory.NameCard(serial, name); err != nil {
		return err
	}
	list, err := k.store.Read()
	if err != nil {
		return err
	}
	if err := list.SetCard(strconv.Itoa(int(serial)), name, ""); err != nil {
		return err
	}
	return k.store.Save(list)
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
	return newCardRigNamed(t, "day-a", prepare)
}

// newCardRigNamed is [newCardRig] with the name of the card in the list; "" is a card that the list does not have. set
// changes the GPG part of the card before it is made.
func newCardRigNamed(t *testing.T, name string, prepare func(c *openpgpcardtest.Card), set ...func(o *openpgpcardtest.Options)) *cardRig {
	t.Helper()
	r := &cardRig{rig: newRig(t), serial: serials["day-a"]}
	with := mgmtcardtest.Options{Serial: r.serial, Firmware: [3]byte{5, 8, 0}, SaysAll: true, FormFactor: 3}
	o := openpgpcardtest.Options{UserPIN: "582047", Resettable: true, Firmware: [3]byte{5, 8, 0}, Beside: mgmtcardtest.New(with)}
	for _, change := range set {
		change(&o)
	}
	r.dayCard("day-a", o)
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
	if name != "" {
		if err := list.SetCard(strconv.Itoa(int(r.serial)), name, ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Save(list); err != nil {
		t.Fatal(err)
	}
	r.store = store
	if name != "" {
		if err := r.keeper.KeepCard(KnownCard{Name: name, Serial: openpgpapp.Serial(r.serial)}); err != nil {
			t.Fatal(err)
		}
	}
	r.stored = func() Keeper { return namingKeeper{r.keeper, store} }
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
		return slices.ContainsFunc(v.Cards, func(c Card) bool { return c.Name == name && c.Plugged && c.Number != "" })
	})
	r.id = v.Cards[slices.IndexFunc(v.Cards, func(c Card) bool { return c.Name == name && c.Plugged })].ID
	return r
}

// gpgSent counts the commands that carry a PIN to the GPG part: VERIFY, CHANGE REFERENCE DATA and RESET RETRY COUNTER.
func gpgSent(c *openpgpcardtest.Card) (n int) {
	for _, x := range c.Log() {
		if x.Lc > 0 && (x.INS == 0x20 || x.INS == 0x24 || x.INS == 0x2C) {
			n++
		}
	}
	return n
}

// pivCounts are the commands of the PIV part that can carry a PIN or a PUK. A reading of the counter of the PIN is a
// VERIFY too.
func pivCounts(c *rootcardtest.Card) (verify, change int) {
	return c.Received(rootcardtest.Verify), c.Received(rootcardtest.ChangeReference)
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
	if n := gpgSent(r.days[r.serial].model); n != 0 {
		t.Errorf("%d commands with a PIN", n)
	}
}

// The values of a card whose PIN and PUK are its own, and a wrong one.
const (
	ownPIN, ownPUK = "581349", "90817263"
	wrongValue     = "739184"
)

// pivRig is a card rig whose PIV part is made with o, and that part.
func pivRig(t *testing.T, o rootcardtest.Options) (*cardRig, *rootcardtest.Card) {
	t.Helper()
	r := newCardRig(t, nil)
	r.pivPart("day-a", o)
	return r, r.roots[r.serial]
}

func pinActOf(pin string, change bool) []string {
	return []string{`,"pin":"` + pin + `"`, `,"change":` + strconv.FormatBool(change)}
}

func wants(t *testing.T, p CardPage, words string) {
	t.Helper()
	if p.Said == nil || !strings.HasPrefix(p.Said.Words, words) {
		t.Fatalf("want %q: %s", words, asJSON(t, p.Said))
	}
}

func TestThePIVPINAndThePUKAreTestedAndChanged(t *testing.T) {
	t.Parallel()
	r, piv := pivRig(t, rootcardtest.Options{PIN: ownPIN, PUK: ownPUK})
	p := r.act(actCardPage)
	for _, pin := range []string{pinPIV, pinPUK} {
		if row := pinRow(t, p, pin); !row.Test || !row.Change || !strings.Contains(row.Text, "Your own ") {
			t.Fatalf("%+v", row)
		}
	}

	r.person.pin = wrongValue
	wants(t, r.act(actCardPIN, pinActOf(pinPIV, false)...), "Wrong. 2 tries left.")
	if n := piv.State().PIN.TriesLeft; n != 2 {
		t.Fatalf("%d tries", n)
	}
	r.person.pin = ownPIN
	wants(t, r.act(actCardPIN, pinActOf(pinPIV, false)...), saidRight)
	if n := piv.State().PIN.TriesLeft; n != 3 {
		t.Fatalf("%d tries", n)
	}
	wants(t, r.act(actCardPIN, pinActOf(pinPIV, true)...), saidChanged)
	if !piv.PINIs([]byte(rootPINs)) {
		t.Fatal("the PIN is not the new one")
	}

	r.person.pin = "11223344"
	wants(t, r.act(actCardPIN, pinActOf(pinPUK, false)...), "Wrong. 2 tries left.")
	r.person.pin = ownPUK
	wants(t, r.act(actCardPIN, pinActOf(pinPUK, false)...), saidRight)
	r.person.values = []string{ownPUK, "24681357", "24681357"}
	wants(t, r.act(actCardPIN, pinActOf(pinPUK, true)...), saidChanged)
	if !piv.PUKIs([]byte("24681357")) {
		t.Fatal("the PUK is not the new one")
	}
	r.noPINOut(ownPIN, ownPUK, wrongValue, rootPINs, "11223344", "24681357")
}

func TestNoPIVValueIsSentWithOneTryLeft(t *testing.T) {
	t.Parallel()
	r, piv := pivRig(t, rootcardtest.Options{PIN: ownPIN, PUK: ownPUK})
	piv.SpendPIN(1)
	piv.SpendPUK(1)
	verify, change := pivCounts(piv)
	p := r.act(actCardPage)
	after, _ := pivCounts(piv)
	read := after - verify // what one reading of the page sends: it reads the counter
	for _, pin := range []string{pinPIV, pinPUK} {
		if row := pinRow(t, p, pin); row.Test || row.Change || !strings.Contains(row.Text, "One try left.") {
			t.Fatalf("%+v", row)
		}
		r.refused(window.ErrNotNow, `{"do":"card-pin","card":"`+r.id+`","pin":"`+pin+`","change":false}`,
			`{"do":"card-pin","card":"`+r.id+`","pin":"`+pin+`","change":true}`)
	}
	if v, c := pivCounts(piv); v != verify+read || c != change || r.person.secrets != 0 {
		t.Errorf("%d VERIFY, %d CHANGE, %d asked", v-verify, c-change, r.person.secrets)
	}
}

func TestAFactoryPIVValueIsNotTypedAndNotTested(t *testing.T) {
	t.Parallel()
	r, piv := pivRig(t, rootcardtest.Options{})
	p := r.act(actCardPage)
	for _, pin := range []string{pinPIV, pinPUK} {
		row := pinRow(t, p, pin)
		if row.Test || !row.Change || !strings.Contains(row.Text, "Still the factory") {
			t.Fatalf("%+v", row)
		}
		r.refused(window.ErrNotNow, `{"do":"card-pin","card":"`+r.id+`","pin":"`+pin+`","change":false}`)
	}
	// only the new value is asked for
	wants(t, r.act(actCardPIN, pinActOf(pinPIV, true)...), saidChanged)
	if !piv.PINIs([]byte(rootPINs)) || r.person.secrets != 0 {
		t.Fatalf("%d asked", r.person.secrets)
	}
	r.person.values = []string{"24681357", "24681357"}
	wants(t, r.act(actCardPIN, pinActOf(pinPUK, true)...), saidChanged)
	if !piv.PUKIs([]byte("24681357")) || r.person.secrets != 2 {
		t.Fatalf("%d asked", r.person.secrets)
	}
}

func TestTheGPGPINAndTheAdminPINAreChanged(t *testing.T) {
	t.Parallel()
	r := newCardRig(t, nil)
	model := r.days[r.serial].model
	r.act(actCardPage)
	wants(t, r.act(actCardPIN, pinActOf(pinGPG, true)...), saidChanged)
	r.person.pin = dayPINs
	wants(t, r.act(actCardPIN, pinActOf(pinGPG, false)...), saidRight)
	if user, _, _ := model.Tries(); user != 3 {
		t.Errorf("%d tries", user)
	}
	// a card that still has the factory Admin PIN: the old one is left empty
	r.person.values = []string{"", "86420975", "86420975"}
	wants(t, r.act(actCardPIN, pinActOf(pinAdmin, true)...), saidChanged)
	r.person.pin = "86420975"
	wants(t, r.act(actCardPIN, pinActOf(pinAdmin, false)...), saidRight)
	r.noPINOut("582047", dayPINs, "86420975")
}

func TestWhatAYubiKeyTypedIsNotSent(t *testing.T) {
	t.Parallel()
	otp := strings.Repeat("cbdefghijkln", 4)[:44]
	r, piv := pivRig(t, rootcardtest.Options{PIN: ownPIN, PUK: ownPUK})
	model := r.days[r.serial].model
	r.act(actCardPage)
	verify, change := pivCounts(piv)
	r.act(actCardPage)
	after, _ := pivCounts(piv)
	read := after - verify
	verify = after

	r.person.pin = otp
	for _, pin := range []string{pinPIV, pinPUK, pinGPG, pinAdmin} {
		wants(t, r.act(actCardPIN, pinActOf(pin, false)...), saidTyped)
	}
	// each act reads the card before it asks and again for the page
	if v, c := pivCounts(piv); v != verify+8*read || c != change {
		t.Errorf("%d VERIFY for %d readings, %d CHANGE", v-verify, 8, c-change)
	}
	// and as the new value
	r.person.values = []string{"12345670", otp, otp}
	wants(t, r.act(actCardPIN, pinActOf(pinAdmin, true)...), saidTyped)
	if n := gpgSent(model); n != 0 {
		t.Errorf("%d commands with a PIN", n)
	}
	r.noPINOut(otp, "12345670")
}

func TestNothingIsSentToACardThatChangedDuringTheQuestion(t *testing.T) {
	t.Parallel()
	r, piv := pivRig(t, rootcardtest.Options{PIN: ownPIN, PUK: ownPUK})
	r.act(actCardPage)
	model := r.days[r.serial].model
	r.person.during = func() { model.SetTries(1, 0, 3) }
	wants(t, r.act(actCardPIN, pinActOf(pinGPG, false)...), saidMoved)
	if n := gpgSent(model); n != 0 {
		t.Errorf("%d commands with a PIN", n)
	}
	r.person.during = func() { piv.SpendPIN(1) }
	r.person.pin = ownPIN
	wants(t, r.act(actCardPIN, pinActOf(pinPIV, false)...), saidMoved)
	if n := piv.State().PIN.TriesLeft; n != 1 {
		t.Errorf("%d tries: something was sent", n)
	}
	r.noPINOut("582047", ownPIN)
}

func TestAWaitingPlanOffersNoAct(t *testing.T) {
	t.Parallel()
	r := newCardRig(t, filled)
	o := owners.Owner{Name: "Ada Example", Folder: "ada-example"}
	list, err := r.store.Read()
	if err != nil {
		t.Fatal(err)
	}
	list.Owners = append(list.Owners, o)
	if err := r.store.Save(list); err != nil {
		t.Fatal(err)
	}
	if err := r.store.SavePlan(o, &owners.Plan{
		AgreedAt: time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC),
		Bundle:   "gpg",
		Answers: guide.Answers{
			Goal: guide.GoalMakeGPG, Key: guide.KeyGPG, Place: guide.PlaceCards, Below: guide.PlaceCards, OldKey: true, DailyCards: 2,
			Names: guide.Names{Root: []string{"root-a", "root-b"}, Daily: []string{"day-a", "day-b"}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	p := r.act(actCardPage)
	if p.Waiting != waitingWords || p.Markable || p.Nameable {
		t.Fatalf("%s", asJSON(t, p))
	}
	for _, part := range p.Parts {
		if part.Act != "" {
			t.Errorf("%+v", part)
		}
	}
	for _, row := range p.PINs {
		if row.Test || row.Change {
			t.Errorf("%+v", row)
		}
	}
	id := `"card":"` + r.id + `"`
	r.refused(window.ErrNotNow, `{"do":"card-empty",`+id+`}`, `{"do":"card-mark",`+id+`}`, `{"do":"card-name",`+id+`,"name":"x"}`,
		`{"do":"card-pin",`+id+`,"pin":"gpg","change":false}`)
	if n := gpgSent(r.days[r.serial].model); n != 0 {
		t.Errorf("%d commands with a PIN", n)
	}
}

func TestAnOldCardIsNotRead(t *testing.T) {
	t.Parallel()
	r, piv := pivRig(t, rootcardtest.Options{PIN: ownPIN, PUK: ownPUK})
	r.unplug("day-a")
	r.wait(func(v View) bool { return !slices.ContainsFunc(v.Cards, func(c Card) bool { return c.Plugged }) })
	r.mu.Lock()
	r.says[r.serial] = mgmtcardtest.New(mgmtcardtest.Options{Serial: r.serial, Firmware: [3]byte{5, 4, 3}, SaysAll: true, FormFactor: 3})
	r.mu.Unlock()
	r.plug("day-a")
	r.wait(func(v View) bool {
		return slices.ContainsFunc(v.Cards, func(c Card) bool { return c.Plugged && c.Number != "" })
	})
	verify, change := pivCounts(piv)
	p := r.act(actCardPage)
	if len(p.Why) != 1 || p.Why[0] != oldWords || len(p.Parts) != 0 || len(p.PINs) != 0 {
		t.Fatalf("%s", asJSON(t, p))
	}
	r.refused(window.ErrNotNow, `{"do":"card-empty","card":"`+r.id+`"}`, `{"do":"card-pin","card":"`+r.id+`","pin":"gpg","change":false}`)
	if v, c := pivCounts(piv); v != verify || c != change || gpgSent(r.days[r.serial].model) != 0 {
		t.Errorf("%d VERIFY, %d CHANGE", v-verify, c-change)
	}
}

func TestTheCardPageSaysThatTheMarksAreGone(t *testing.T) {
	t.Parallel()
	r := newCardRig(t, filled)
	r.keeper.mu.Lock()
	r.keeper.book.BuiltAgain = true
	r.keeper.mu.Unlock()
	if p := r.act(actCardPage); p.MarkLost != markLostWords {
		t.Fatalf("%s", asJSON(t, p))
	}
}

func TestAGPGPartThatIsSwitchedOffIsSwitchedOnAgain(t *testing.T) {
	t.Parallel()
	// a part that only answers as if it is switched off: nobody could read whether its keys are gone
	r := newCardRigNamed(t, "day-a", func(c *openpgpcardtest.Card) {
		c.SetTries(0, 0, 0)
		c.PowerOn()
		c.Exchange([]byte{0x00, 0xA4, 0x04, 0x00, 0x06, 0xD2, 0x76, 0x00, 0x01, 0x24, 0x01})
		c.Exchange([]byte{0x00, 0xE6, 0x00, 0x00})
		c.PowerOff()
	}, func(o *openpgpcardtest.Options) { o.OffAnswer = 0x6985 })
	model := r.days[r.serial].model
	p := r.act(actCardPage)
	if !offers(p, "gpg-on") || !model.Terminated() {
		t.Fatalf("%s", asJSON(t, p))
	}
	r.refused(window.ErrNotNow, `{"do":"card-empty","card":"`+r.id+`"}`)
	if p = r.act(actCardGPGOn); p.AskAct != "gpg-on" || len(p.Ask) == 0 {
		t.Fatalf("%s", asJSON(t, p))
	}
	p = r.act(actCardEmptyYes)
	if p.Said == nil || p.Said.Words == nothingDeleted || model.Terminated() || !offers(p, "empty") {
		t.Fatalf("%s", asJSON(t, p))
	}
	if len(r.person.shown) == 0 || r.person.shown[0].Name != "day-a" {
		t.Errorf("%d questions", len(r.person.shown))
	}
}

func TestAWrongWordSaysWhatWasWrong(t *testing.T) {
	t.Parallel()
	r := newCardRig(t, filled)
	model := r.days[r.serial].model
	r.act(actCardPage)
	for wrong, words := range map[int]string{
		1: "What you typed is not the name of the card, so nothing was changed on it.",
		2: "What you typed is not the second line that was asked for, so nothing was changed on the card.",
	} {
		r.person.shown, r.person.wrong = nil, 0
		r.act(actCardEmpty)
		r.person.wrong = wrong
		p := r.act(actCardEmptyYes)
		if p.Said == nil || p.Said.Words != words || len(p.Ask) != 0 || model.Public(openpgpcardtest.Signature) == nil {
			t.Fatalf("%d: %s", wrong, asJSON(t, p))
		}
		// the card is looked at again before another yes
		r.refused(window.ErrNotNow, `{"do":"card-empty-yes","card":"`+r.id+`"}`)
	}
	r.person.shown, r.person.wrong = nil, 0
	r.act(actCardMark)
	r.person.wrong = 1
	p := r.act(actCardUnmark)
	if !p.Marked || p.Said == nil || p.Said.Words != "What you typed is not the name of the card, so the mark stays." {
		t.Fatalf("%s", asJSON(t, p))
	}
}

func TestACardWithoutANameIsGivenOne(t *testing.T) {
	t.Parallel()
	r := newCardRigNamed(t, "", filled)
	if err := r.keeper.KeepCard(KnownCard{Name: "spare", Serial: 999}); err != nil {
		t.Fatal(err)
	}
	p := r.act(actCardPage)
	if !p.Nameable || p.Name != "" || offers(p, "empty") {
		t.Fatalf("%s", asJSON(t, p))
	}
	for name, words := range map[string]string{
		"My Card": "A name has ", "-a": "A name has ", "day-x": "Names that begin with ", "root": "A name has ", "spare": nameTaken,
	} {
		if name == "root" {
			name, words = "root-x", "Names that begin with "
		}
		wants(t, r.act(actCardName, `,"name":"`+name+`"`), words)
	}
	p = r.act(actCardName, `,"name":"travel"`)
	if p.Name != "travel" || p.Nameable || p.Said != nil || !offers(p, "empty") {
		t.Fatalf("%s", asJSON(t, p))
	}
	r.keeper.mu.Lock()
	i := slices.IndexFunc(r.keeper.book.Cards, func(c KnownCard) bool { return c.Name == "travel" })
	role := ""
	if i >= 0 {
		role = r.keeper.book.Cards[i].Role
	}
	r.keeper.mu.Unlock()
	if role != RoleNew {
		t.Errorf("the role %q", role)
	}
	r.refused(window.ErrNotNow, `{"do":"card-name","card":"`+r.id+`","name":"other"}`)

	wants(t, r.act(actCardPIN, pinActOf(pinGPG, false)...), saidRight)
	wants(t, r.act(actCardPIN, pinActOf(pinGPG, true)...), saidChanged)
	if p = r.act(actCardMark); !p.Marked {
		t.Fatalf("%s", asJSON(t, p))
	}
	if p = r.act(actCardUnmark); p.Marked {
		t.Fatalf("%s", asJSON(t, p))
	}
	r.act(actCardEmpty)
	p = r.act(actCardEmptyYes)
	if p.Said == nil || p.Said.Words == nothingDeleted || r.days[r.serial].model.Public(openpgpcardtest.Signature) != nil {
		t.Fatalf("%s", asJSON(t, p))
	}
}

func TestNoGoalStartsWhileAnActOfACardRuns(t *testing.T) {
	t.Parallel()
	r := newCardRig(t, nil)
	r.act(actCardPage)
	asked, answer := make(chan struct{}), make(chan struct{})
	r.person.during = func() {
		close(asked)
		<-answer
	}
	if err := r.do(`{"do":"card-pin","card":"` + r.id + `","pin":"gpg","change":false}`); err != nil {
		t.Fatal(err)
	}
	<-asked
	r.refused(window.ErrNotNow, `{"do":"start","want":`+softwareWish+`}`)
	close(answer)
	r.s.goals.Wait()
}

func TestNoActOfACardStartsWhileAGoalRuns(t *testing.T) {
	t.Parallel()
	r := newCardRig(t, nil)
	r.act(actCardPage)
	r.want = softwareWish
	if err := r.do(`{"do":"start","want":` + softwareWish + `}`); err != nil {
		t.Fatal(err)
	}
	id := `"card":"` + r.id + `"`
	r.refused(window.ErrNotNow, `{"do":"card-page",`+id+`}`, `{"do":"card-pin",`+id+`,"pin":"gpg","change":false}`,
		`{"do":"card-mark",`+id+`}`)
	if r.person.secrets != 0 {
		t.Errorf("a PIN was asked for")
	}
}
