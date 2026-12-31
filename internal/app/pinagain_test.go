//go:build linux

package app

import (
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/window/question"
)

// A set-up of a day-to-day card that stopped goes on, and the person types a PIN that the card does not take. ritueel
// never spends the last try of the card.

const (
	wrongPIN = "xx9xx9"
	otherPIN = "kk7kk7"
)

// stoppedAfterDayPIN is a goal that adds day-b, stopped by an end of the program right after the card got its PIN.
func stoppedAfterDayPIN(t *testing.T) *rig {
	t.Helper()
	r := made(t)
	r.wish(r.addCard())
	changed, ended := false, false
	r.days[serials["day-b"]].before = func(ins byte) { // on the one goroutine that talks to the card
		switch {
		case ended:
		case ins == 0x24: // change reference data
			changed = true
		case changed && changesACard(ins):
			ended = true
			r.kill()
		}
	}
	r.walk(func(View) bool { return ended })
	return r
}

// types has the person type these, one after the other, when they are asked for the PIN of the new card, and the right
// PIN after that.
func (r *rig) types(pins ...string) {
	r.person.mu.Lock()
	defer r.person.mu.Unlock()
	r.person.chosen = nil
	r.person.instead = func(title string) (string, error, bool) {
		if title != "Choose the PIN of day-b" || len(pins) == 0 {
			return "", nil, false
		}
		pin := pins[0]
		pins = pins[1:]
		return pin, nil, true
	}
}

func (r *rig) dayPINTries(name string) int {
	r.t.Helper()
	s, err := r.day(openpgpapp.Serial(serials[name]))
	if err != nil {
		r.t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	tries, err := s.PINTries()
	if err != nil {
		r.t.Fatal(err)
	}
	return tries.User
}

func (r *rig) notes() (out []string) {
	r.person.mu.Lock()
	defer r.person.mu.Unlock()
	for _, c := range r.person.chosen {
		if c.What == question.GPGPIN {
			out = append(out, c.Note)
		}
	}
	return out
}

// The card has the PIN, and the person types it wrong once: they are asked again, and no factory PIN is sent.
func TestAMistypedPINOfACardThatHasOneIsAskedAgain(t *testing.T) {
	t.Parallel()
	r := stoppedAfterDayPIN(t)
	r.types(wrongPIN)
	r.walk(r.over())
	if notes := r.notes(); !slices.Equal(notes, []string{"", pinRefusedNote}) {
		t.Errorf("the questions: %q", notes)
	}
	if !r.holdsKeys("day-b") || r.dayPINTries("day-b") != 3 {
		t.Errorf("day-b: keys %v, %d tries", r.holdsKeys("day-b"), r.dayPINTries("day-b"))
	}
	if said := r.saidNow(); len(said) > 0 {
		t.Errorf("said %q", said)
	}
	r.clean()
}

// The person types two PINs that the card does not take: one try is left, ritueel stops with it and says what to do.
func TestTwoWrongPINsLeaveOneTry(t *testing.T) {
	t.Parallel()
	r := stoppedAfterDayPIN(t)
	r.types(wrongPIN, otherPIN)
	r.walk(func(View) bool { return slices.Contains(r.saidNow(), "The PIN of day-b is not set: "+oneTryWords) })
	if got := r.dayPINTries("day-b"); got != 1 {
		t.Errorf("%d tries are left", got)
	}
	// the card stays refused until the goal is stopped and continued, so the words name the two buttons
	for _, want := range []string{"one try left", "GnuPG", "another new card", "“Stop for now”", "“Continue with”"} {
		if !strings.Contains(oneTryWords, want) {
			t.Errorf("the words say no %q", want)
		}
	}
}

// A card with two tries at the start, which has the PIN: the person types it wrong, twice the same. Then the card is taken
// for new, the factory PIN is refused, and one try is left.
func TestASecondTimeTheSamePINNeverSpendsTheLastTry(t *testing.T) {
	t.Parallel()
	r := stoppedAfterDayPIN(t)
	r.spendDayPIN("day-b")
	r.types(wrongPIN, wrongPIN)
	r.walk(func(View) bool { return slices.Contains(r.saidNow(), "The PIN of day-b is not set: "+oneTryWords) })
	if got := r.dayPINTries("day-b"); got != 1 {
		t.Errorf("%d tries are left", got)
	}
}

// A card with two tries at the start is asked for the typed PIN again before anything is sent, and the right one that is
// not the first one is sent as it is.
func TestACardWithTwoTriesIsAskedBeforeAPINIsSent(t *testing.T) {
	t.Parallel()
	r := stoppedAfterDayPIN(t)
	r.spendDayPIN("day-b")
	r.types(wrongPIN)
	r.walk(r.over())
	if notes := r.notes(); !slices.Equal(notes, []string{"", pinRefusedBeforeNote}) {
		t.Errorf("the questions: %q", notes)
	}
	if !r.holdsKeys("day-b") || r.dayPINTries("day-b") != 3 {
		t.Errorf("day-b: keys %v, %d tries", r.holdsKeys("day-b"), r.dayPINTries("day-b"))
	}
	r.clean()
}

// spendDayPIN leaves the card with two tries, as one PIN that was typed wrong does.
func (r *rig) spendDayPIN(name string) {
	r.t.Helper()
	r.days[serials[name]].model.SetTries(2, 0, 3)
}

// A root card whose set-up stopped and whose PIN was then typed wrong once: the check of the PIN gives the tries back.
func TestAStoppedRootCardWithTwoTriesGetsTheCheckOfThePIN(t *testing.T) {
	t.Parallel()
	r, done := setUpCertificateRoot(t)
	asked := false
	r.person.mu.Lock()
	r.person.instead = func(title string) (string, error, bool) {
		asked = asked || title == "PIN of root-a"
		return "", nil, false
	}
	r.person.mu.Unlock()
	ended, spent := false, false
	r.endWhen(func(v View) bool {
		if ended && !spent { // the program has started again, and no card is at work yet
			spent = true
			r.roots[serials["root-a"]].SpendPIN(2)
		}
		return done(v)
	}, func() bool { return r.openAttempt() != "" }, func() { ended = true })
	r.person.mu.Lock()
	defer r.person.mu.Unlock()
	if !spent || !asked || r.roots[serials["root-a"]].State().PIN.TriesLeft != 3 {
		t.Errorf("spent %v, asked %v, %d tries; said %q", spent, asked, r.roots[serials["root-a"]].State().PIN.TriesLeft, r.person.said)
	}
}
