package pivread

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/cardview"
	evidencepiv "ritueel.id/ritueel/internal/handoff/evidence/piv"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
)

// The made-up serial numbers stand out in a text.
const mine, second = 6543217, 9182736

// reader opens the simulated card in the way in which [open] opens one of the machine.
func reader(c *rootcardtest.Card) func(context.Context, uint32) (session, error) {
	return func(ctx context.Context, serial uint32) (session, error) {
		o := c.Options(rootcard.JobTestPIN)
		o.Serial = serial
		card, err := rootcard.Open(ctx, o)
		if err != nil {
			return nil, err
		}
		return card, nil
	}
}

// quiet holds that no form of a value or of an error shows a serial number.
func quiet(t *testing.T, values ...any) {
	t.Helper()
	for _, v := range values {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%d", "%x"} {
			text := fmt.Sprintf(verb, v)
			for _, n := range []int{mine, second} {
				if strings.Contains(text, fmt.Sprint(n)) || strings.Contains(text, fmt.Sprintf("%x", n)) {
					t.Errorf("%s shows a serial number: %q", verb, text)
				}
			}
		}
	}
}

// nothing holds that an error comes with no reading at all.
func nothing(t *testing.T, what string, r Reading, err, want error) {
	t.Helper()
	if !errors.Is(err, want) || r != (Reading{}) || r.Whole() || r.Serial() != 0 || r.Places() != nil {
		t.Errorf("%s: %v, want %v, and the reading is whole: %v", what, err, want, r.Whole())
	}
	quiet(t, err)
}

// Every call reads the card itself, gives all 24 places with what the card says of each, and lets the card go.
func TestReadGivesEveryPlaceAsTheCardSaysItNow(t *testing.T) {
	c := rootcardtest.New(t, rootcardtest.Options{Serial: mine})
	withKey := []string{}
	for _, id := range append([]string{""}, "9a", "9e", "83", "95") {
		if id != "" {
			c.ForeignKey(id, nil)
			withKey = append(withKey, id)
		}
		r, err := read(t.Context(), mine, reader(c))
		if err != nil {
			t.Fatal(err)
		}
		if r.Serial() != mine || !r.Whole() || len(r.Places()) != 24 {
			t.Fatalf("%d places, whole %v", len(r.Places()), r.Whole())
		}
		for _, p := range r.Places() {
			want := cardview.PlaceNoKey
			if slices.Contains(withKey, p.ID) {
				want = cardview.PlaceHasKey
			}
			if p.Presence != want || (want == cardview.PlaceHasKey) != (len(p.Public) > 0) {
				t.Errorf("with keys in %v the place %s is %v, %d bytes", withKey, p.ID, p.Presence, len(p.Public))
			}
		}
		quiet(t, r, &r, struct{ in Reading }{r}, []any{r})
		// What a caller gets is a copy.
		r.Places()[0].ID = "changed"
		if !r.Whole() {
			t.Error("a reading can be changed from outside")
		}
	}
}

// No PIN, no PUK, no management key and no write reaches the card.
func TestReadSendsReadsAlone(t *testing.T) {
	c := rootcardtest.New(t, rootcardtest.Options{Serial: mine})
	// The driver reads the counter of the PIN with the same command that takes a PIN. With a try spent, a right PIN gives it
	// back and a wrong one takes another, so the counter tells whether a PIN was in it.
	c.SpendPIN(2)
	before := c.State()
	commands := []rootcardtest.Command{
		rootcardtest.ChangeReference, rootcardtest.GenerateKey, rootcardtest.Authenticate, rootcardtest.PutData,
		rootcardtest.DeleteKey, rootcardtest.SetManagementKey, rootcardtest.ResetRetryCounter,
	}
	var sent []int
	for _, command := range commands {
		sent = append(sent, c.Received(command))
	}
	if _, err := read(t.Context(), mine, reader(c)); err != nil {
		t.Fatal(err)
	}
	for i, command := range commands {
		if n := c.Received(command) - sent[i]; n != 0 {
			t.Errorf("the card got the command %v %d times", command, n)
		}
	}
	if before.PIN.TriesLeft != 2 || !reflect.DeepEqual(c.State(), before) {
		t.Errorf("the card was %+v and is %+v", before, c.State())
	}
	// What this package holds of an open card has these two methods and no other.
	s := reflect.TypeFor[session]()
	var names []string
	for i := range s.NumMethod() {
		names = append(names, s.Method(i).Name)
	}
	if !slices.Equal(names, []string{"Close", "Look"}) {
		t.Errorf("a session can %v", names)
	}
}

// The card is taken out before, and after, each command of a reading: never a part of a reading, and the next call starts
// again. The test support of the driver ends the test when the card goes while the driver starts, so the cuts begin after it.
func TestACutReadingIsNoReading(t *testing.T) {
	for _, after := range []bool{false, true} {
		cuts := 0
		for n, done := 1, false; !done; n++ {
			if n > 500 {
				t.Fatal("the reading does not end")
			}
			c := rootcardtest.New(t, rootcardtest.Options{Serial: mine})
			point := rootcardtest.Point{Command: rootcardtest.AnyCommand, N: n}
			r, err := read(t.Context(), mine, func(ctx context.Context, serial uint32) (session, error) {
				s, err := reader(c)(ctx, serial)
				if after {
					c.PullAfter(point)
				} else {
					c.PullBefore(point)
				}
				return s, err
			})
			if done = err == nil && !c.Pulled(); done {
				continue
			}
			if err == nil { // it was pulled after the last answer
				if !r.Whole() {
					t.Errorf("cut %d: a reading by half", n)
				}
				continue
			}
			cuts++
			if errors.Is(err, ErrNoCard) {
				nothing(t, fmt.Sprintf("cut %d", n), r, err, ErrNoCard)
			} else {
				nothing(t, fmt.Sprintf("cut %d", n), r, err, ErrNotRead)
			}
			if _, err := read(t.Context(), mine, reader(c)); !errors.Is(err, ErrNoCard) {
				t.Errorf("cut %d: with no card: %v", n, err)
			}
			c.Insert()
			if r, err := read(t.Context(), mine, reader(c)); err != nil || !r.Whole() {
				t.Errorf("cut %d: with the card back: %v", n, err)
			}
		}
		if cuts < 10 {
			t.Errorf("only %d cuts", cuts)
		}
	}
}

// fake is an open card that says what a test wants.
type fake struct {
	state  rootcard.State
	look   func()
	err    error
	close  error
	closed int
}

func (f *fake) Look(context.Context) (rootcard.State, error) {
	if f.look != nil {
		f.look()
	}
	return f.state, f.err
}

func (f *fake) Close() error { f.closed++; return f.close }

func (f *fake) open(context.Context, uint32) (session, error) { return f, nil }

// whole is what an empty card says.
func whole() rootcard.State {
	st := rootcard.State{Serial: mine}
	for _, id := range evidencepiv.Slots() {
		st.Slots = append(st.Slots, rootcard.SlotState{Slot: id, Key: rootcard.No})
	}
	return st
}

func TestWhatIsNoReading(t *testing.T) {
	lower := fmt.Errorf("the card %d says no", mine)
	for name, tc := range map[string]struct {
		change func(*fake)
		want   error
	}{
		"another card answers":     {func(f *fake) { f.state.Serial = second }, ErrNotRead},
		"a card with no number":    {func(f *fake) { f.state.Serial = 0 }, ErrNotRead},
		"a place is left out":      {func(f *fake) { f.state.Slots = f.state.Slots[1:] }, ErrNotRead},
		"a place is there twice":   {func(f *fake) { f.state.Slots = append(f.state.Slots, f.state.Slots[3]) }, ErrNotRead},
		"another place":            {func(f *fake) { f.state.Slots[3].Slot = "f9" }, ErrNotRead},
		"an error with a state":    {func(f *fake) { f.err = lower }, ErrNotRead},
		"the card is not let go":   {func(f *fake) { f.close = lower }, ErrNotRead},
		"the driver finds no card": {func(f *fake) { f.err = fmt.Errorf("%w: %w", rootcard.ErrNoCard, lower) }, ErrNoCard},
		"the firmware is old":      {func(f *fake) { f.err = fmt.Errorf("%w: %w", rootcard.ErrFirmware, lower) }, ErrOldCard},
	} {
		f := &fake{state: whole()}
		tc.change(f)
		r, err := read(t.Context(), mine, f.open)
		nothing(t, name, r, err, tc.want)
		if f.closed != 1 {
			t.Errorf("%s: closed %d times", name, f.closed)
		}
		// The same errors from the opening.
		if f.err != nil {
			r, err = read(t.Context(), mine, func(context.Context, uint32) (session, error) { return nil, f.err })
			nothing(t, name+", at the opening", r, err, tc.want)
		}
	}
	// The simulated card: another one than the one that was asked for.
	c := rootcardtest.New(t, rootcardtest.Options{Serial: second})
	if r, err := read(t.Context(), mine, reader(c)); err == nil || r.Whole() {
		t.Errorf("another card was read: %v", err)
	}
	// A context that ended, before the card is opened and while it is read.
	ctx, cancel := context.WithCancel(t.Context())
	f := &fake{state: whole(), err: lower, look: cancel}
	r, err := read(ctx, mine, f.open)
	nothing(t, "the end in the middle", r, err, context.Canceled)
	r, err = read(ctx, mine, f.open)
	nothing(t, "the end before", r, err, context.Canceled)
	if f.closed != 1 {
		t.Errorf("the card was opened after the end: closed %d times", f.closed)
	}
}

// What the card did not say is not "no key", and a key that it does not show is a key.
func TestAPlaceSaysOnlyWhatTheCardSaid(t *testing.T) {
	f := &fake{state: whole()}
	f.state.Slots[0].Key = rootcard.NotReported
	f.state.Slots[1].Key = rootcard.Yes
	r, err := read(t.Context(), mine, f.open)
	if err != nil {
		t.Fatal(err)
	}
	places := r.Places()
	if places[0].Presence == cardview.PlaceNoKey || places[0].Presence == cardview.PlaceHasKey {
		t.Errorf("a place that the card does not speak of is %v", places[0].Presence)
	}
	if places[1].Presence != cardview.PlaceHasKey || places[1].Public != nil {
		t.Errorf("a key without a public half is %v", places[1].Presence)
	}
}

// A panic in the middle gives the card back.
func TestAPanicLetsTheCardGo(t *testing.T) {
	f := &fake{state: whole(), look: func() { panic("the driver died") }}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("there was no panic")
			}
		}()
		_, _ = read(t.Context(), mine, f.open)
	}()
	if f.closed != 1 {
		t.Errorf("closed %d times", f.closed)
	}
}

// A test binary reaches no card of the machine.
func TestTheRealCardsAreNotReadByATest(t *testing.T) {
	r, err := Read(t.Context(), mine)
	nothing(t, "the cards of this computer", r, err, ErrNotRead)
}
