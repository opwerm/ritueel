package owners

import (
	"errors"
	"slices"
)

// ErrNameTaken says that the list has the name for a card, or a name for this card.
var ErrNameTaken = errors.New("owners: the name is taken, or the card has one")

// NameCard gives a card that has no name the name, which no other card has.
func (l *List) NameCard(serial, name string) error {
	c, _ := l.Card(serial)
	if c.Name != "" || slices.ContainsFunc(l.Cards, func(o Card) bool { return o.Name == name }) {
		return ErrNameTaken
	}
	return l.SetCard(serial, name, c.Colour)
}

// NameCard is [List.NameCard] on the file. A list that is not there is built again first ([Store.Rebuild]), and one that
// cannot be used stays as it is and is an error.
func (s *Store) NameCard(serial, name string) error {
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
		if err = l.NameCard(serial, name); err != nil {
			return err
		}
		if err = s.Save(l); !errors.Is(err, ErrChanged) && !errors.Is(err, ErrBusy) {
			return err
		}
	}
	return err
}
