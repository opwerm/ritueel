//go:build linux || darwin

package owners_test

import (
	"errors"
	"os"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/owners"
)

func marked(t *testing.T, s *owners.Store, serial string) bool {
	t.Helper()
	l, err := s.Read()
	ok(t, err)
	return l.NeverEmpty(serial)
}

// The mark belongs to the serial number. In the file it is true or absent, and what else is known of the card stays.
func TestTheMarkOfACard(t *testing.T) {
	s, _ := newStore(t)
	l := twoOwners(t)
	ok(t, l.SetLook("12", "Red", "in the drawer"))
	ok(t, s.Save(l))
	plain := text(t, s.ListPath())
	if marked(t, s, "12") || strings.Contains(plain, "never_empty") {
		t.Errorf("a mark that nobody set: %s", plain)
	}
	ok(t, s.MarkNeverEmpty("0012"))
	ok(t, s.MarkNeverEmpty("12")) // twice is once
	ok(t, s.MarkNeverEmpty("56")) // a card that the list did not know
	l, err := s.Read()
	ok(t, err)
	want := owners.Card{Serial: "12", Name: "root-a", Colour: "blue", Look: "Red", Note: "in the drawer", NeverEmpty: true}
	if c, _ := l.Card("12"); c != want {
		t.Errorf("%+v", c)
	}
	if c, found := l.Card("56"); !found || c != (owners.Card{Serial: "56", NeverEmpty: true}) {
		t.Errorf("%+v", c)
	}
	if l.NeverEmpty("34") || l.NeverEmpty("78") || l.NeverEmpty("") || !l.NeverEmpty("0056") {
		t.Errorf("%+v", l.Cards)
	}
	if got := text(t, s.ListPath()); strings.Count(got, `"never_empty":true`) != 2 || strings.Count(got, "never_empty") != 2 {
		t.Errorf("the file is %s", got)
	}

	// A new name, a name that is taken away and another look leave it.
	ok(t, l.SetCard("12", "root-b", "rose"))
	ok(t, l.SetCard("12", "", "rose"))
	ok(t, l.SetLook("12", "", ""))
	if !l.NeverEmpty("12") {
		t.Error("the mark is gone")
	}
	if err := s.MarkNeverEmpty("12a"); err == nil || strings.Contains(err.Error(), "12a") {
		t.Errorf("a serial number that is none: %v", err)
	}
}

// Every form but true is a list that ritueel did not write. The words name the place in the list, and no serial number.
func TestAMarkThatIsNotTrueIsRefused(t *testing.T) {
	for _, form := range []string{"false", "null", `"true"`, "1", "[true]", "{}"} {
		s, _ := newStore(t)
		put(t, s.ListPath(), `{"version":1,"owners":[],"cards":[{"serial":"7654321"},{"serial":"7654322","never_empty":`+form+`}]}`)
		before := text(t, s.ListPath())
		_, err := s.Read()
		var damaged *owners.Damaged
		if !errors.As(err, &damaged) || strings.Contains(err.Error(), "765432") {
			t.Errorf("%s: %v", form, err)
		}
		if form == "false" && !strings.Contains(err.Error(), "never_empty of card 2 of the list is not true") {
			t.Errorf("%v", err)
		}
		// Setting a mark does not hide that the list is damaged.
		if err := s.MarkNeverEmpty("1"); !errors.As(err, &damaged) || text(t, s.ListPath()) != before {
			t.Errorf("%s: a mark in a damaged list: %v", form, err)
		}
	}
}

// To take the mark away a person types the name of the card, or its role when it has no name.
func TestTheMarkIsTakenAwayOnPurpose(t *testing.T) {
	s, _ := newStore(t)
	ok(t, s.Save(twoOwners(t)))
	for _, serial := range []string{"12", "34"} { // root-a, and a card without a name
		ok(t, s.MarkNeverEmpty(serial))
	}
	before := text(t, s.ListPath())
	for _, c := range []struct {
		serial, typed, role string
		want                error
	}{
		{"12", "", "root card", owners.ErrMarkWord},
		{"12", "Root-a", "root card", owners.ErrMarkWord},
		{"12", "root-a ", "root card", owners.ErrMarkWord},
		{"12", "root card", "root card", owners.ErrMarkWord}, // it has a name, so the role is not enough
		{"34", "", "root card", owners.ErrMarkWord},
		{"34", "root-a", "root card", owners.ErrMarkWord},
		{"34", "", "", owners.ErrMarkNoWord},
		{"34", "root card", "", owners.ErrMarkNoWord},
	} {
		if err := s.UnmarkNeverEmpty(c.serial, c.typed, c.role); !errors.Is(err, c.want) {
			t.Errorf("%+v: %v", c, err)
		}
	}
	if text(t, s.ListPath()) != before {
		t.Error("a refused word changed the list")
	}
	ok(t, s.UnmarkNeverEmpty("0012", "root-a", ""))
	ok(t, s.UnmarkNeverEmpty("34", "root card", "root card"))
	after := text(t, s.ListPath())
	l, err := s.Read()
	ok(t, err)
	if c, _ := l.Card("12"); c != (owners.Card{Serial: "12", Name: "root-a", Colour: "blue"}) || strings.Contains(after, "never_empty") {
		t.Errorf("%+v, the file is %s", c, after)
	}
	// Without a mark no word is needed, and nothing is written, also when there is no list.
	ok(t, s.UnmarkNeverEmpty("12", "", ""))
	if text(t, s.ListPath()) != after {
		t.Error("the list was written again")
	}
	ok(t, os.Remove(s.ListPath()))
	ok(t, s.UnmarkNeverEmpty("12", "", ""))
	if _, err := s.Read(); !errors.Is(err, owners.ErrMissing) {
		t.Errorf("a list was written: %v", err)
	}
}

// The word is held against the list that is replaced: one with another name for the card is not written over.
func TestTheWordIsHeldAgainstTheListUnderItsLock(t *testing.T) {
	s, _ := newStore(t)
	ok(t, s.Save(twoOwners(t)))
	ok(t, s.MarkNeverEmpty("12"))
	old, err := s.Read()
	ok(t, err)
	now, err := s.Read()
	ok(t, err)
	ok(t, now.SetCard("12", "root-b", "blue"))
	ok(t, s.Save(now))
	// what a program does that read the list before the change
	ok(t, old.UnmarkNeverEmpty("12", "root-a", ""))
	if err := s.Save(old); !errors.Is(err, owners.ErrChanged) || !marked(t, s, "12") {
		t.Errorf("the old list was written: %v", err)
	}
	if err := s.UnmarkNeverEmpty("12", "root-a", ""); !errors.Is(err, owners.ErrMarkWord) || !marked(t, s, "12") {
		t.Errorf("the old name takes the mark away: %v", err)
	}

	// A program that writes between the reading and the writing makes ritueel read and judge again.
	tries := 0
	ok(t, s.ChangeMark("34", func(l *owners.List) error {
		if tries++; tries == 1 {
			other, err := s.Read()
			ok(t, err)
			ok(t, other.SetLook("56", "Green", ""))
			ok(t, s.Save(other))
		}
		return l.MarkNeverEmpty("34")
	}))
	l, err := s.Read()
	ok(t, err)
	if c, _ := l.Card("56"); tries != 2 || !l.NeverEmpty("34") || c.Look != "Green" {
		t.Errorf("after %d tries: %+v", tries, l.Cards)
	}

	// Many programs at once lose no mark.
	done := make(chan error)
	serials := []string{"1", "2", "3"}
	for _, serial := range serials {
		go func() {
			err := s.MarkNeverEmpty(serial)
			for errors.Is(err, owners.ErrChanged) || errors.Is(err, owners.ErrBusy) {
				err = s.MarkNeverEmpty(serial)
			}
			done <- err
		}()
	}
	for range serials {
		ok(t, <-done)
	}
	for _, serial := range append(serials, "12") {
		if !marked(t, s, serial) {
			t.Errorf("the mark of %s is lost", serial)
		}
	}
}

// A list that is not there is built again with its cards. No mark comes back, and the new one is in it.
func TestAMarkWithoutAList(t *testing.T) {
	s, _ := newStore(t)
	dir := s.DataPath() + "/eve-example/gpg"
	put(t, dir+"/ritueel.yaml", personal)
	put(t, dir+"/want/cards/root-a.yaml", card("12"))
	put(t, dir+"/want/cards/root-b.yaml", card("34"))
	ok(t, s.MarkNeverEmpty("12"))
	ok(t, os.Remove(s.ListPath()))
	ok(t, s.MarkNeverEmpty("34"))
	l, err := s.Read()
	ok(t, err)
	a, _ := l.Card("12")
	b, _ := l.Card("34")
	if a.Name != "root-a" || a.NeverEmpty || b.Name != "root-b" || !b.NeverEmpty || len(l.Owners) != 1 {
		t.Errorf("%+v", l)
	}
}
