package cardfacts

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/cardview"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/wanted"
)

// open gives the ceremony in the folder, which no record settles, as a stop: every card that its plan names, and every
// card whose file it keeps a copy of. A plan that cannot be read names no cards, so then no card is emptied. The keys
// that the ceremony made are in use: it can still go on.
func (b *bundle) open(folder string) {
	stop, err := b.openStop(folder)
	if err != nil {
		b.fault("the open ceremony history/%s does not say its cards: %v", jsonset.EscapeExact(folder), err)
	}
	b.stops = append(b.stops, stop)
	lines, err := b.journal(folder, "")
	if err != nil {
		b.fault("the journal of births of history/%s cannot be read: %v", jsonset.EscapeExact(folder), err)
	}
	for _, l := range lines {
		if purposes[l.Purpose] != 0 && l.PublicKeySHA256 != "" {
			b.openBirths = append(b.openBirths, l)
		}
	}
}

func (b *bundle) openStop(folder string) (cardview.Stop, error) {
	untold := cardview.Stop{CardsTold: cardview.No}
	plan, err := b.openPlan(folder)
	if err != nil {
		return untold, err
	}
	data, err := plan.Canonical()
	if err != nil {
		return untold, err
	}
	var tree any
	if err := json.Unmarshal(data, &tree); err != nil {
		return untold, err
	}
	c := cardsOfPlan{}
	if err := c.look("", tree); err != nil {
		return untold, err
	}
	// the copies of the card files say which cards the names were
	var known []cardview.Home
	for _, f := range plan.Wanted {
		name, ok := strings.CutPrefix(f.Path, wanted.CardsDir+"/")
		if !ok {
			continue
		}
		name = strings.TrimSuffix(name, ".yaml")
		serial, err := b.cardCopy(folder, plan.Wanted, name)
		if err == nil && !isSerial(serial) {
			err = errors.New("it has the serial number of no card")
		}
		if err != nil {
			return untold, fmt.Errorf("the copy of the card file %+q: %w", name, err)
		}
		known = append(known, cardview.Home{Serial: serial, Name: name})
		c.serials = append(c.serials, serial)
	}
	for _, r := range b.out.Cards {
		known = append(known, cardview.Home{Serial: r.Serial, Name: r.Name})
	}
	for serial, name := range b.names {
		known = append(known, cardview.Home{Serial: serial, Name: name})
	}
	return stopOf(tidy(c.names), c.serials, known, b.out.Owner), nil
}

// cardsOfPlan are the cards that the members of a plan name.
type cardsOfPlan struct{ names, serials []string }

// look takes the cards of a value of a plan. member is the name of the member that holds it.
func (c *cardsOfPlan) look(member string, v any) error {
	switch v := v.(type) {
	case []any:
		for _, e := range v {
			if err := c.look(member, e); err != nil {
				return err
			}
		}
	case map[string]any:
		paired := slices.ContainsFunc([]string{"serial", "card_serial"}, func(m string) bool {
			s, _ := v[m].(string)
			return isSerial(s)
		})
		for name, e := range v {
			if notOfCards[name] {
				continue
			}
			text, isText := e.(string)
			holds := cardMembers[name]
			switch {
			case holds == 0 && (strings.Contains(name, "card") || strings.Contains(name, "serial")):
				return fmt.Errorf("its member %+q is one that this version of ritueel does not know", name)
			case holds == holdsNone || holds == 0:
				if err := c.look(name, e); err != nil {
					return err
				}
			case !isText:
				return fmt.Errorf("its member %+q is not a text", name)
			case text == "":
			case holds == holdsSerial || name == "card" && member == memberCardRevocation:
				if !isSerial(text) {
					return fmt.Errorf("its member %+q is not a serial number", name)
				}
				c.serials = append(c.serials, text)
			case holds == holdsPairName && paired:
				// the serial number beside it says which card it is
			default:
				c.names = append(c.names, text)
			}
		}
	}
	return nil
}

// memberCardRevocation is the one member of a plan whose member card is a serial number and no name.
const memberCardRevocation = "card_revocation"

// giveOpen gives the keys that the open ceremonies made.
func (b *bundle) giveOpen() {
	for _, l := range b.openBirths {
		if !b.told[l.PublicKeySHA256] {
			b.giveBorn(l, cardview.KeyInUse)
		}
	}
}
