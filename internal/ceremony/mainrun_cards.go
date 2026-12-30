package ceremony

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is what the run of a birth does with its root cards before the attempt: it waits until the two cards of the birth are there and no other
// one, and proves the management key of each card that gets a key, with the touch that the plan counts for it. What was proven serves no later step:
// each write and each birth gives the card its management key again, with a touch of its own.

// mainRunUnopened ends the words of a management key that was not proven.
const mainRunUnopened = "no attempt was opened, so there is nothing to close; " + mainRunNothing

// MainKeyCardName is a root card of a birth, by the name of its card file and its serial number.
type MainKeyCardName struct{ Card, Serial string }

// words names the card in a sentence.
func (c MainKeyCardName) words() string {
	return "the root card " + jsonset.EscapeExact(c.Card) + ", serial " + jsonset.EscapeExact(c.Serial)
}

// MainKeyCards is what is wrong with the connected cards before a birth goes on. Either Connected is set, or Missing is not empty.
type MainKeyCards struct {
	// Both are the two root cards of the birth. No other card may be connected.
	Both [2]MainKeyCardName
	// Missing are the root cards of the birth that were not found.
	Missing []MainKeyCardName
	// TakeOut are the names of the card files of connected cards that take no part, and Unknown is true when such a card has no card file.
	TakeOut []string
	Unknown bool
	// Unread says which ports could not be read, and why, or is empty.
	Unread string
	// Connected is the number of connected cards when there are more than two. No card was opened then.
	Connected int
}

// rootCards are the two root cards of the birth, the one of the published key first.
func (s *mainRun) rootCards() [2]MainKeyCardName {
	first, last := s.birth.Keys[0], s.birth.Keys[len(s.birth.Keys)-1]
	both := [2]MainKeyCardName{{first.Card, first.Serial}, {last.Card, last.Serial}}
	if c := s.birth.Certifier; c != nil {
		both[0] = MainKeyCardName{c.Card, c.Serial}
	}
	return both
}

// bringCards returns when both root cards of the birth are there and no other card. It sends no secret and leaves every card closed.
func (s *mainRun) bringCards() error {
	return s.waitForCards(s.ctx, "the change of the connected cards", mainRunNothing, s.cardsAway)
}

// cardsAway looks at the connected cards once. More than two are counted before one is opened.
func (s *mainRun) cardsAway() (*cardsAway, error) {
	in := s.in.MainKeys
	ask := MainKeyCards{Both: s.rootCards()}
	away := &cardsAway{ask: func() error { return in.Prompts.Cards(s.ctx, ask) }}
	var ports []string
	if in.Ports != nil {
		if err := guardCard(func() (e error) { ports, e = in.Ports(); return e }); err != nil {
			return nil, fmt.Errorf("the connected cards could not be listed; %s: %w", mainRunNothing, err)
		}
	}
	if len(ports) > len(ask.Both) {
		ask.Connected = len(ports)
		away.gone = fmt.Sprintf("%d cards are connected, at USB ports %s, and only the root cards %s and %s take part", len(ports),
			jsonset.Escape(strings.Join(ports, ", ")), jsonset.EscapeExact(ask.Both[0].Card), jsonset.EscapeExact(ask.Both[1].Card))
		away.wanted = away.gone + ": take out every other card, because a YubiKey can type characters when it is touched, " +
			"and they would go into a question that has one try, such as the one for a PIN"
		return away, nil
	}

	var missing, there []string
	for _, c := range ask.Both {
		serial, err := openpgpapp.ParseSerial(c.Serial)
		if err != nil {
			return nil, ownErr(err, "the serial number of the card %s is not one of a card; %s", jsonset.EscapeExact(c.Card), mainRunNothing)
		}
		if _, err = managementInfoOf(s.ctx, in.Management, serial); err == nil {
			there = append(there, c.words()+", is there")
			continue
		}
		gone, unread := cardIsAway(err)
		if !gone {
			return nil, rootCardRefusal(jsonset.EscapeExact(c.Card), c.Serial, err, mainRunNothing)
		}
		missing, ask.Missing = append(missing, c.words()), append(ask.Missing, c)
		if unread != nil {
			ask.Unread = unread.Ports
			var held *BackendError
			if errors.As(unread.Err, &held) {
				away.held = slices.Clone(held.Reasons)
			}
		}
	}
	if len(missing) == 0 {
		return nil, nil
	}
	if in.Ports != nil && len(ports) == 0 {
		there = append(there, "no card is connected")
	}
	if len(ports) > len(there) {
		ask.TakeOut = s.otherCards(ask.Both)
		for _, name := range ask.TakeOut {
			there = append(there, "the card "+jsonset.EscapeExact(name)+" is there and takes no part")
		}
		// a port that was not read may hold the card that is missing
		if ask.Unknown = ask.Unread == "" && len(ports) > len(there); ask.Unknown {
			there = append(there, "a card that no card file of this bundle names is there and takes no part")
		}
	}
	if len(there) == 0 {
		there = append(there, "no root card of this birth was found")
	}
	found := strings.Join(there, "; ")
	if ask.Unread != "" {
		found += "; not every port could be read. " + ask.Unread
	}
	is, was := "is", "was"
	if len(missing) > 1 {
		is, was = "are", "were"
	}
	names := strings.Join(missing, ", and ")
	away.wanted = names + ", " + is + " wanted: " + found
	away.gone = names + ", " + was + " not found: " + found
	return away, nil
}

// otherCards are the names of the card files of the bundle whose cards are connected and are none of the birth.
func (s *mainRun) otherCards(both [2]MainKeyCardName) []string {
	names, err := wanted.ListCardNames(s.in.Writer.FS)
	if err != nil {
		return nil // the card is then one that no card file names
	}
	var out []string
	for _, name := range names {
		c, err := wanted.LoadCard(s.in.Writer.FS, name)
		if err != nil || slices.ContainsFunc(both[:], func(b MainKeyCardName) bool { return wanted.SerialKey(b.Serial) == c.SerialKey() }) {
			continue
		}
		if cardThere(s.ctx, s.in.MainKeys.Management, c.Serial) {
			out = append(out, name)
		}
	}
	return out
}

// openSeen opens the card of the key i for the birth and holds its slots to what they were before the plan was shown.
func (s *mainRun) openSeen(i int) (MainKeyBirthCard, error) {
	k := s.birth.Keys[i]
	card, err := s.birthCard(s.ctx, i)
	if err != nil {
		return nil, err
	}
	var st rootcard.State
	if err = guardCard(func() (e error) { st, e = card.Look(s.ctx); return e }); err != nil {
		err = s.cardRefusal(k, err)
	} else if slot := changedSlot(s.seen[i], st.Slots, nil); slot != "" {
		err = ownf("slot %s of the root card %s, serial %s, is not as it was before the plan was shown: run apply again; %s",
			jsonset.EscapeExact(slot), jsonset.EscapeExact(k.Card), jsonset.EscapeExact(k.Serial), mainRunNothing)
	}
	if err != nil {
		_ = guardCard(card.Close)
		return nil, err
	}
	return card, nil
}

// proveManagementKey proves the management key of the card of the key i, with one touch, and closes the card. It changes nothing on the card. A
// touch that is missed ends the run, and is not asked for again.
func (s *mainRun) proveManagementKey(i int) error {
	s.tell.begin(LineCheckManagementKey, s.birth.Keys[i].Card)
	if err := s.bringCards(); err != nil {
		return err
	}
	card, err := s.openSeen(i)
	if err != nil {
		return err
	}
	defer func() { _ = guardCard(card.Close) }()
	k := s.birth.Keys[i]
	if i == 0 {
		s.console.Err("no attempt is open yet: a touch that is missed now ends the run, with no card changed and nothing to close")
	}
	s.sayTouch(MainKeyTouch{Card: k.Card, Serial: k.Serial, Label: k.Label, Step: files.StepCheckManagementKey})
	if err := s.checkConsole(); err != nil {
		return err
	}
	if err := s.ctx.Err(); err != nil {
		return err
	}
	if err := guardCard(func() error { return card.ProveManagementKey(s.ctx, s.keys[i]) }); err != nil {
		return managementKeyRefusal(jsonset.EscapeExact(k.Card), "its sealed file", "the key of the card was changed after the adoption that the history names",
			mainRunUnopened, err)
	}
	s.tell.touched()
	if err := s.ctx.Err(); err != nil {
		return err
	}
	s.tell.done()
	return nil
}

// openCards is the last look at the cards before the attempt. The cards that get a key stay open for [MakeMainKeys]. A birth of one standby keeps one
// card open at a time, so its card is closed again and the make step opens it.
func (s *mainRun) openCards() error {
	if err := s.bringCards(); err != nil {
		return err
	}
	for i := range s.birth.Keys {
		card, err := s.openSeen(i)
		if err != nil {
			return err
		}
		s.cards[i] = card
	}
	if !s.standby() {
		return nil
	}
	card := s.cards[0]
	s.cards[0] = nil
	if err := guardCard(card.Close); err != nil {
		return s.cardRefusal(s.birth.Keys[0], err)
	}
	return nil
}
