package owners

import (
	"errors"
	"fmt"

	"ritueel.id/ritueel/internal/strictjson"
)

// The mark "Never empty this card" (record 0042). It belongs to the serial number, so a card without a name can have it.
// In the file it is the member never_empty, which is true or absent.

var (
	// ErrMarkWord says that the typed word does not take the mark away.
	ErrMarkWord = errors.New("that is not the name of this card, or its role when it has no name, so the mark stays")
	// ErrMarkNoWord says that there is no word to type.
	ErrMarkNoWord = errors.New("this card has no name, and nobody knows its role, so the mark stays: give the card a name first")
)

// checkMarks refuses a mark that ritueel does not write. To the reader of the list, false and no mark are the same.
func checkMarks(data []byte) error {
	var f struct {
		Cards []struct {
			NeverEmpty *bool `json:"never_empty"`
		} `json:"cards"`
	}
	if err := strictjson.Unmarshal(data, &f, strictjson.Options{MaxBytes: maxFileSize, AllowUnknown: true}); err != nil {
		return err
	}
	for i, c := range f.Cards {
		if c.NeverEmpty != nil && !*c.NeverEmpty {
			return fmt.Errorf("never_empty of card %d of the list is not true", i+1)
		}
	}
	return nil
}

// NeverEmpty says whether the card with the serial has the mark.
func (l *List) NeverEmpty(serial string) bool {
	c, _ := l.Card(serial)
	return c.NeverEmpty
}

// MarkNeverEmpty gives the card with the serial the mark. All else that the list has for the card stays.
func (l *List) MarkNeverEmpty(serial string) error {
	c, known := l.Card(serial)
	if !known {
		if err := l.SetCard(serial, "", ""); err != nil {
			return err
		}
		c, _ = l.Card(serial)
	}
	c.NeverEmpty = true
	return l.put(c)
}

// UnmarkNeverEmpty takes the mark away. typed is what the person typed: the name that this list has for the card, or role
// when it has none. role is the role as the person reads it, and "" when nobody knows it. A card without the mark needs no
// word, and nothing changes.
func (l *List) UnmarkNeverEmpty(serial, typed, role string) error {
	c, _ := l.Card(serial)
	if !c.NeverEmpty {
		return nil
	}
	word := c.Name
	if word == "" {
		word = role
	}
	switch {
	case word == "":
		return ErrMarkNoWord
	case typed != word:
		return ErrMarkWord
	}
	c.NeverEmpty = false
	return l.put(c)
}

// MarkNeverEmpty is [List.MarkNeverEmpty] on the file. A list that is not there is built again first ([Store.Rebuild]), and
// one that cannot be used stays as it is and is an error.
func (s *Store) MarkNeverEmpty(serial string) error {
	return s.changeMark(serial, true, func(l *List) error { return l.MarkNeverEmpty(serial) })
}

// UnmarkNeverEmpty is [List.UnmarkNeverEmpty] on the file. The word is held against the list as it is when the lock is
// taken: a card that got another name meanwhile keeps its mark.
func (s *Store) UnmarkNeverEmpty(serial, typed, role string) error {
	return s.changeMark(serial, false, func(l *List) error { return l.UnmarkNeverEmpty(serial, typed, role) })
}

// changeMark reads the list, changes it and writes it. [Store.Save] compares the file with the one that was read while it
// holds the lock, and after a change by another program everything is read and judged again.
func (s *Store) changeMark(serial string, want bool, change func(*List) error) error {
	var err error
	for range 3 {
		var l *List
		l, err = s.Read()
		if errors.Is(err, ErrMissing) {
			l, _, err = s.Rebuild()
		}
		if err != nil {
			return err
		}
		if l.NeverEmpty(serial) == want {
			return nil
		}
		if err = change(l); err != nil {
			return err
		}
		if err = s.Save(l); !errors.Is(err, ErrChanged) && !errors.Is(err, ErrBusy) {
			return err
		}
	}
	return err
}
