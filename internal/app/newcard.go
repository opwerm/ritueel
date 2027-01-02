package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/window/question"
)

// NewCard is a card that is new and gets a name, its PIN and its first ceremony.
type NewCard struct {
	Name, Role, Colour string
	// Want writes the wanted files that name the card. It may be called again with another card, as long as the ceremony did not run. For a card
	// that they name already it writes only what is missing.
	Want func(serial openpgpapp.Serial) error
	// Later is a card whose first ceremony is a step of its own: it gets its name, its PIN and its wanted files now. Both
	// cards of a certificate root must have their files before either is adopted.
	Later bool
}

// The lengths of the PINs, as the question page has them.
const (
	shortestPIN    = 6
	longestRootPIN = 8
	longestGPGPIN  = 127
)

// NewCard prepares a new card. The person says that it is new, with the button of the question for its PIN: nothing else makes a card
// new, and no card is written before that word.
func (l *Leader) NewCard(ctx context.Context, c NewCard) error {
	kind, phase := next.RootCardAdoption, PhaseTouch
	if c.Role == RoleDay {
		kind, phase = next.CardSetup, PhaseWork
	}
	if c.Role == RoleRoot && !l.Facts().Test && !l.s.cfg.RealRootCards { // before its PIN is set: the plan of the ceremony comes after that
		_, err := l.refused(ctx, errRealCard)
		return err
	}
	const after = " Then go on with this plan: it asks for a card again."
	ch := &cardChoice{refused: map[uint32]string{}, unread: map[openpgpapp.Serial]int{}, looked: map[openpgpapp.Serial]bool{}}
	if err := l.settle(ctx, ""); err != nil {
		return err
	}
	l.s.cards.forgetGone()
	for {
		serial, assigned, err := l.takeCard(ctx, c, ch)
		if err != nil {
			return err
		}
		held := func() {}
		if !l.known[c.Name] {
			var done bool
			if held, done, err = l.newPIN(ctx, c, serial, assigned, ch); err != nil {
				return err
			}
			if !done {
				continue
			}
		} else if err := l.keyless(ctx, serial, after); err != nil { // its PIN was set before, and the card can have been away since
			return err
		}
		if err := l.s.cfg.Keeper.KeepCard(KnownCard{Serial: serial, Name: c.Name, Colour: c.Colour, Role: c.Role}); err != nil {
			held()
			return err
		}
		if err := l.s.look(ctx); err != nil {
			held()
			return err
		}
		if c.Later {
			held()
			return nil
		}
		return l.Ceremony(ctx, Ceremony{Kind: kind, Card: c.Name, Phase: phase, Now: true, After: after, held: held})
	}
}

// cardChoice is what the step of a new card keeps of which card it takes, from one look at the cards to the next. A card
// is kept by its whole serial number, never by its port or its order.
type cardChoice struct {
	// refused says why a card is not taken, in a few words for its box in the list. unread are those of them that could not
	// be read to the end, that have a part switched off, or that the person marked, each with how many times it was plugged in
	// until then: such a card is looked at again once it was pulled out and put back.
	refused map[uint32]string
	unread  map[openpgpapp.Serial]int
	// picked is the card that the person picked in the list, 0 for none. held is the card that the step is about before it
	// has the name, picked or the only one: when it is pulled out, the step stops and goes back to the list.
	picked, held openpgpapp.Serial
	// lost is true after the card of the step was pulled out, until the person picks again.
	lost bool
	// looked are the cards whose page of the look the person left, and change is the card whose page the person asked for.
	looked map[openpgpapp.Serial]bool
	change openpgpapp.Serial
	// listed is true once the list was shown: it stays, so that the page does not jump under the pointer. other is true once
	// the card that has the name was refused, so that another one is picked.
	listed, other bool
}

// drop forgets the card of the step, which was pulled out. The person picks again, also when one card is left: the step
// never goes on with another card by itself.
func (ch *cardChoice) drop() {
	ch.picked, ch.held, ch.listed, ch.lost = 0, 0, true, true
}

// refuse keeps that the card of the table is not taken.
func (ch *cardChoice) refuse(t *table, serial openpgpapp.Serial, err error) {
	ch.refused[uint32(serial)] = greyWords(err)
	delete(ch.unread, serial)
	if isAny(err, errUnread, errPIVOff, errGPGOff, errMarked) {
		ch.unread[serial] = t.times(serial)
	}
}

// again forgets the refusal of the cards that could not be read and were pulled out since, also when they are back already: a
// person can do both while a page is open.
func (ch *cardChoice) again(t *table) {
	for serial, times := range ch.unread {
		if !t.here(serial) || t.times(serial) != times {
			delete(ch.unread, serial)
			delete(ch.refused, uint32(serial))
		}
	}
}

// takeCard waits for the card of the step: the only new card, the one that the person picks in the list when there are
// several, or the card that has the name already because the step stopped before. It returns when the person pressed the
// button for the PIN, or at once when the PIN is known. Nothing is written to a card before that press.
func (l *Leader) takeCard(ctx context.Context, c NewCard, ch *cardChoice) (serial openpgpapp.Serial, assigned bool, err error) {
	defer l.s.update(func() { l.s.awaits = false })
	tries := map[openpgpapp.Serial]int{}
	for {
		f := l.Facts()
		file, named := f.Cards[c.Name]
		assigned = named && ch.refused[uint32(file.Serial)] == ""
		l.s.update(func() { l.s.awaits = !assigned })
		var pickable []seat
		var unread bool
		a, err := l.Until(ctx, func() (Now, []string, bool) {
			pickable, unread = nil, false
			var fresh []seat
			var list []PickCard
			// unknown is true when a card was asked which one it is and did not say: it may be the one that the person means
			var untried, partless, unknown bool
			now := Now{Phase: PhasePlug}
			ch.again(l.s.cards)
			if !assigned && ch.held != 0 && !l.s.cards.here(ch.held) {
				delete(tries, ch.held) // it is looked at again when it comes back
				ch.drop()
			}
			gone, back := l.s.cards.pulled()
			for _, p := range l.s.cards.plugged() {
				known, inBook := f.Book.card(p.serial)
				item := PickCard{ID: p.id, Back: p.serial != 0 && p.serial == back}
				switch {
				case assigned && p.serial == file.Serial:
					fresh = append(fresh, p)
					continue
				case p.failed:
					item.Why, item.Failed, unknown, partless = unreadCard, true, true, true
				case p.serial == 0 && p.asked:
					continue // a key that has no serial number, or a card that is gone
				case p.serial == 0:
					item.Reading, untried, unknown = true, untried || !p.tried, unknown || p.tried
					if p.tried {
						item.Why = busyCard
					}
				case inBook && !l.s.onlyNamed(known):
					now.Wrong = append(now.Wrong, known.Name)
					item.InUse = known.Name
				case assigned:
					continue
				// a marked card is never offered as a new one. The page shows it with the reason, also when it is the only card.
				case f.Book.NeverEmpty[p.serial]:
					item.Why, partless = greyMarked, true
				case ch.refused[uint32(p.serial)] != "":
					item.Why = ch.refused[uint32(p.serial)]
				// a card without the part for this role is no new card of this step, and it is listed with the reason
				case noPart(p.who, c.Role) != "":
					item.Why, partless = noPart(p.who, c.Role), true
				default:
					fresh = append(fresh, p)
					if oldFirmware(p.who.Firmware) {
						item.Why = greyFirmware
					} else {
						pickable = append(pickable, p)
					}
				}
				list = append(list, item)
			}
			if assigned {
				pickable = fresh
			} else {
				ch.listed = ch.listed || len(fresh) > 1 || len(fresh) == 1 && (ch.other || unknown)
			}
			i := slices.IndexFunc(pickable, func(p seat) bool { return p.serial == ch.picked })
			if i < 0 {
				ch.picked = 0
			}
			var p seat
			switch {
			case !assigned && ch.listed && i >= 0:
				p = pickable[i]
			case !assigned && (ch.listed || len(fresh) == 0 && partless) && len(list) > 0:
				ch.held = 0
				now = Now{Phase: PhasePick, Pick: list, Gone: gone, Stop: ch.stop(c.Name)}
				return now, []string{actPick}, false
			// a card that is being read may be a second new one
			case len(fresh) == 1 && (assigned || !ch.listed && !untried):
				p = fresh[0]
			default:
				if assigned {
					now.Missing = []string{c.Name}
				}
				now.FreshSeen, now.Stop = len(fresh), ch.stop(c.Name)
				return now, nil, false
			}
			serial = p.serial
			if !assigned {
				ch.held = serial
			}
			if assigned && l.known[c.Name] {
				return now, nil, true
			}
			left, seen := tries[serial]
			if !seen {
				unread = true
				return now, nil, true
			}
			now = Now{Phase: PhasePIN, Fresh: p.id, FreshSeen: 1, Ask: &Ask{Kind: AskNewPIN, PIN: c.pin(left)}}
			takes := []string{asks(AskNewPIN)}
			// How the card looks is asked once, before its PIN, and not for a step that goes on with its own card.
			if !assigned && (ch.change == serial || !ch.looked[serial] && f.Book.Looks[serial] == (Look{})) {
				now, takes = Now{Phase: PhaseLook, Fresh: p.id, FreshSeen: 1}, []string{actLook}
			}
			if !assigned && ch.listed {
				now.Chose, takes = true, append(takes, actPick)
			}
			return now, takes, false
		})
		switch {
		case err != nil:
			return 0, false, err
		case unread:
			left, err := l.lookAtNew(ctx, c, serial, assigned)
			if err == nil {
				tries[serial] = left
				continue
			}
			if ctx.Err() != nil {
				return 0, false, ctx.Err()
			}
			if l.s.cards.here(serial) { // else it was pulled out while it was read
				ch.refuse(l.s.cards, serial, err)
				ch.picked, ch.other = 0, ch.other || assigned
				sentence := refusedWords(err)
				if assigned && c.Role == RoleDay && errors.Is(err, rootcard.ErrTriesLow) {
					sentence = oneTryWords
				}
				if assigned && c.Role == RoleRoot && errors.Is(err, rootcard.ErrTriesLow) {
					if state, err := l.lockedRootState(ctx, serial); err == nil && state.PIN.Factory == rootcard.No {
						sentence = halfReadyWords(c.Name, state)
					}
				}
				if l.s.practising && isAny(err, errHasPIN, errUsedPIV, errUsedGPG, rootcard.ErrNotNew, daycard.ErrNotNew) {
					sentence = practiceUsed
				}
				if err := l.Say(ctx, "ritueel does not use this card", sentence); err != nil {
					return 0, false, err
				}
			}
		case a != nil && a.word == actPick:
			ch.picked, ch.held = 0, 0
			if i := slices.IndexFunc(pickable, func(p seat) bool { return p.id == a.card }); i >= 0 {
				ch.picked, ch.lost = pickable[i].serial, false
				if a.change {
					ch.change = ch.picked
				}
			}
		case a != nil && a.word == actLook:
			if !l.s.cards.here(serial) {
				continue
			}
			if a.look != (Look{}) {
				if err := l.s.cfg.Keeper.KeepLook(serial, a.look); err != nil {
					return 0, false, err
				}
				if err := l.s.look(ctx); err != nil {
					return 0, false, err
				}
			}
			ch.looked[serial], ch.change = true, 0
		case a != nil, l.known[c.Name]:
			return serial, assigned, nil
		}
	}
}

// stop says that the card of the step was pulled out.
func (ch *cardChoice) stop(name string) *StopView {
	if !ch.lost {
		return nil
	}
	return &StopView{Why: StopUnplugged, Card: name}
}

// The few words on the box of a card of the list that cannot be taken.
const (
	greyMarked   = "It is marked “Never empty this card”. You can take the mark away on the page of this card."
	greyFirmware = "Its firmware is too old."
	busyCard     = "Another program uses this card, or it is not ready yet."
	unreadCard   = "ritueel could not read this card. Take it out and put it in again."
)

func greyWords(err error) string {
	switch {
	case errors.Is(err, errMarked):
		return greyMarked
	case isAny(err, errCardInUse, errUsedPIV, errUsedGPG):
		return "It is a card in use."
	case isAny(err, errHoldsKey, errHoldsGPG, ceremony.ErrCardHoldsKeys):
		return "It holds a key."
	case isAny(err, errUnread, ceremony.ErrCardUnseen):
		return "ritueel could not read all of it."
	case isAny(err, errPIVOff, errGPGOff):
		return "A part of it is switched off."
	case isAny(err, errOneTry, rootcard.ErrTriesLow, daycard.ErrTriesLow):
		return "Too few tries left for its PIN."
	case isAny(err, errHasPIN, rootcard.ErrNotNew, daycard.ErrNotNew, rootcard.ErrNeither, daycard.ErrNeitherUserPIN):
		return "It has a PIN already."
	case isAny(err, rootcard.ErrFirmware, daycard.ErrFirmwareOld):
		return greyFirmware
	}
	return "ritueel could not use it."
}

func (c NewCard) pin(tries int) *PINWanted {
	if c.Role == RoleDay {
		return &PINWanted{Card: c.Name, Which: PINGPG, Shortest: shortestPIN, Longest: longestGPGPIN, TriesLeft: tries}
	}
	return &PINWanted{Card: c.Name, Which: PINRootCard, Shortest: shortestPIN, Longest: longestRootPIN, TriesLeft: tries}
}

// What a person reads when a set-up of a day-to-day card that stopped goes on and the card does not take what they typed.
const (
	pinRefusedNote = "The card did not take this PIN. If you typed it wrong, type the right one. " +
		"If you are sure that it is right, type the same PIN again."
	pinRefusedBeforeNote = "The card has refused a PIN before, so type it once more. If you typed it wrong just now, type the right one. " +
		"If you are sure that it is right, type the same PIN again."
	oneTryWords = "The card did not take the PIN, and it has one try left. ritueel sends no PIN to it now. " +
		"If you know its right PIN, give it once in GnuPG (gpg --card-edit, then verify): that brings all tries back. " +
		"Then press “Stop for now” here, and after that “Continue with” this card. " +
		"A card that never got a PIN of yours has the factory PIN of its maker. If you do not know it, take another new card."
)

// errHasPIN is a card that was called nothing yet and has a PIN of somebody.
var errHasPIN = errors.New("app: the card has a PIN already")

// minTries is how many tries a card must have before its first PIN is set.
const minTries = 3

// lookAtNew reads a card that may be new. It sends no PIN and writes nothing.
func (l *Leader) lookAtNew(ctx context.Context, c NewCard, serial openpgpapp.Serial, assigned bool) (tries int, err error) {
	if err := l.unmarked(serial); err != nil { // before the card is opened
		return 0, err
	}
	l.s.cards.use.Lock()
	defer l.s.cards.use.Unlock()
	switch {
	case assigned: // it can have been put to use since the step stopped
		err = l.noKeys(ctx, c.Role, serial)
	case l.s.practising:
		err = l.spare(ctx, c.Role, serial)
	}
	if err != nil {
		return 0, err
	}
	if c.Role == RoleDay {
		tries, err = l.dayTries(ctx, serial)
	} else {
		var state rootcard.State
		if state, err = l.rootState(ctx, uint32(serial)); err == nil {
			// before the PIN: a card that the adoption will refuse gets none
			if err := ceremony.RootCardEmpty(state); err != nil {
				return 0, err
			}
			if !assigned && state.PIN.Factory != rootcard.Yes {
				return 0, errHasPIN
			}
		}
		tries = state.PIN.TriesLeft
	}
	least := minTries
	if assigned {
		least = daycard.MinTries // a PIN typed wrong can have spent one try of a set-up that stopped: see newPIN
	}
	if err == nil && tries < least {
		return 0, rootcard.ErrTriesLow
	}
	if err == nil && !assigned && !l.s.practising {
		err = l.unused(ctx, c.Role, serial)
	}
	return tries, err
}

// The cards that practising refuses.
var (
	errCardInUse = errors.New("app: the list of the real keys knows this card")
	errHoldsKey  = errors.New("app: the card holds a key")
)

// What unused finds on a card, beside [ceremony.ErrCardHoldsKeys] and [ceremony.ErrCardUnseen] of its PIV part.
var (
	errHoldsGPG = errors.New("app: the card holds a GPG key")
	errUsedPIV  = errors.New("app: the PIV part of the card has a PIN, a PUK or a management key of its own")
	errUsedGPG  = errors.New("app: the OpenPGP part of the card was used before")
	// errUnread is a part that gave an error while it was read. It is never called empty.
	errUnread = errors.New("app: a part of the card could not be read")
	// A part that is switched off keeps its keys and shows none of them. It is never called empty either.
	errPIVOff = errors.New("app: the PIV part of the card is switched off")
	errGPGOff = errors.New("app: the OpenPGP part of the card is switched off")

	// errMarked is a card that the person marked with "Never empty this card". A set-up changes the PINs of a card, and what
	// another program keeps on this one may need them.
	errMarked = errors.New("app: the card is marked as one that is never emptied")

	// notEmpty are the reasons of unused, of noKeys and of spare against a card. Each is found before anything is sent.
	notEmpty = []error{errMarked, errCardInUse, errHoldsKey, errHoldsGPG, errUsedPIV, errUsedGPG, errUnread, errPIVOff, errGPGOff, ceremony.ErrCardHoldsKeys, ceremony.ErrCardUnseen}
)

// unmarked holds a card that a step would set up against the person's own list, as it is now: a marked one is errMarked
// (record 0042, rule 3). Practising asks the same list, because the mark is for every set-up. Each way to a first PIN and to
// the first ceremony of a card comes by here: see lookAtNew and parts.
func (l *Leader) unmarked(serial openpgpapp.Serial) error {
	book, err := l.s.ownKeeper().Read()
	if err != nil {
		return err
	}
	if book.NeverEmpty[serial] {
		return errMarked
	}
	return nil
}

// parts asks both parts of a card, PIV first, each with its own question, after the mark of the card. A part that the card
// does not have is passed over, and one that is switched off is an error: what it holds cannot be seen. The caller holds
// the cards.
func (l *Leader) parts(role string, serial openpgpapp.Serial, piv, gpg func() error) error {
	if err := l.unmarked(serial); err != nil {
		return err
	}
	for _, p := range []struct {
		app mgmtapp.Apps
		off error
		own bool
		ask func() error
	}{{mgmtapp.AppPIV, errPIVOff, role == RoleRoot, piv}, {mgmtapp.AppOpenPGP, errGPGOff, role == RoleDay, gpg}} {
		lacks, off := l.s.cards.lacks(serial, p.app)
		if off {
			return p.off
		}
		if lacks {
			continue
		}
		if err := p.ask(); err != nil {
			return partError(p.own, err)
		}
	}
	return nil
}

// unused judges both parts of a card that gets its first PIN: neither holds a key, and nobody set up either of them. A
// card of somebody else, or one that is in use for the other kind of key, is found here, before anything is written. It sends
// no PIN and writes nothing. The caller holds the cards.
func (l *Leader) unused(ctx context.Context, role string, serial openpgpapp.Serial) error {
	return l.parts(role, serial, func() error { return l.unusedPIV(ctx, serial) }, func() error { return l.unusedGPG(ctx, serial, role == RoleDay) })
}

// noKeys judges a card whose set-up stopped, before a PIN goes to it once more: neither part holds a key. It can have a PIN
// of the person by now, so nothing is said of that. It sends no PIN and writes nothing. The caller holds the cards.
func (l *Leader) noKeys(ctx context.Context, role string, serial openpgpapp.Serial) error {
	return l.parts(role, serial, func() error {
		state, err := l.rootState(ctx, uint32(serial))
		if err != nil {
			return err
		}
		return ceremony.RootCardEmpty(state)
	}, func() error {
		card, err := l.s.cfg.Readers.Cards.Day(ctx, serial)
		if err != nil {
			return err
		}
		defer func() { _ = card.Close() }()
		_, err = gpgSlots(card)
		return err
	})
}

// keyless is noKeys right before a ceremony sets secrets on a card that got its PIN earlier. The goal ends at a card that
// holds a key: the person has read why, and after that what they can do.
func (l *Leader) keyless(ctx context.Context, serial openpgpapp.Serial, after string) error {
	l.s.cards.use.Lock()
	err := l.noKeys(ctx, "", serial)
	l.s.cards.use.Unlock()
	if err == nil || ctx.Err() != nil {
		return ctx.Err()
	}
	if err := l.Say(ctx, "ritueel does not use this card", refusedWords(err)+after); err != nil {
		return err
	}
	return errHalt
}

// keylessOnly gives the ways of c to a card that is readied, each with noKeys right before it. A run opens its card again after
// it asked the person something, and the card can have been out until then. The run holds the cards.
func (l *Leader) keylessOnly(c next.Cards) next.Cards {
	day := c.Day
	c.Day = func(ctx context.Context, serial openpgpapp.Serial) (daycard.Session, error) {
		if err := l.noKeys(ctx, RoleDay, serial); err != nil {
			return nil, err
		}
		return day(ctx, serial)
	}
	c.Root = ceremony.BeforeRootCard(c.Root, func(ctx context.Context, serial uint32) error {
		return l.noKeys(ctx, RoleRoot, openpgpapp.Serial(serial))
	})
	return c
}

// partError is the error of a part that was read for unused. What is not known of the part that the step does not need is
// errUnread. The errors of the part of the step have words of their own.
func partError(own bool, err error) error {
	if own || isAny(err, notEmpty...) || isAny(err, rootcard.ErrFirmware, daycard.ErrFirmwareOld) {
		return err
	}
	return fmt.Errorf("%w: %w", errUnread, err)
}

func (l *Leader) unusedPIV(ctx context.Context, serial openpgpapp.Serial) error {
	state, err := l.rootState(ctx, uint32(serial))
	if err != nil {
		return err
	}
	if err := ceremony.RootCardEmpty(state); err != nil { // any of the 24 slots
		return err
	}
	if state.PIN.Factory == rootcard.No || state.PUK.Factory == rootcard.No || state.ManagementKeyFactory == rootcard.No {
		return errUsedPIV
	}
	return nil
}

// unusedGPG judges the OpenPGP part. The card does not say whether its PIN is the one of the factory. What it says is a
// key, what is left of one, a reset code, and a number of tries that is not that of a new card. own is true for the part
// of the step, whose spent tries have words of their own.
func (l *Leader) unusedGPG(ctx context.Context, serial openpgpapp.Serial, own bool) error {
	card, err := l.s.cfg.Readers.Cards.Day(ctx, serial)
	if err != nil {
		return err
	}
	defer func() { _ = card.Close() }()
	left, err := gpgSlots(card)
	if err != nil {
		return err
	}
	tries, err := card.PINTries()
	if err != nil {
		return err
	}
	if left || tries.ResetCode != 0 || tries.Admin != minTries || tries.User > minTries || !own && tries.User < minTries {
		return errUsedGPG
	}
	return nil
}

// gpgSlots looks at the three places for a key in the OpenPGP part. left is true when a place without a key says something of
// one that was there.
func gpgSlots(card interface {
	KeySlots() ([3]openpgpapp.KeySlot, error)
}) (left bool, err error) {
	slots, err := card.KeySlots()
	if err != nil {
		return false, err
	}
	var unseen bool
	for _, k := range slots {
		switch k.Origin {
		case openpgpapp.KeyGenerated, openpgpapp.KeyImported:
			return false, errHoldsGPG
		case openpgpapp.KeyAbsent:
			left = left || k.Fingerprint != [20]byte{} || !k.Created.IsZero()
		default:
			unseen = true
		}
	}
	if unseen {
		return false, ceremony.ErrCardUnseen
	}
	return left, nil
}

// spare judges a card for practising: it is not one of the real keys, and it holds no key in either of its two parts. A PIN of
// an earlier practice in the part that the step does not need is no reason against it. In the part of the step it is, because
// the set-up would fail after it set a PIN. A card that cannot be read for that is not taken. It writes nothing.
func (l *Leader) spare(ctx context.Context, role string, serial openpgpapp.Serial) error {
	book, err := l.s.ownKeeper().Read()
	if err != nil {
		return err
	}
	if l.s.inUse(book, uint32(serial)) {
		return errCardInUse // before it is opened
	}
	// used is what is wrong with the part of the step. A key in the other part comes before it: the words for a used part tell
	// the person to empty the card.
	var used error
	tolerate := func(own bool, err error) error {
		if !isAny(err, errUsedPIV, errUsedGPG) {
			return err
		}
		if own {
			used = err
		}
		return nil
	}
	err = l.parts(role, serial, func() error { return tolerate(role == RoleRoot, l.unusedPIV(ctx, serial)) },
		func() error { return tolerate(role == RoleDay, l.unusedGPG(ctx, serial, role == RoleDay)) })
	switch {
	case isAny(err, ceremony.ErrCardHoldsKeys, errHoldsGPG):
		return errHoldsKey
	case err != nil:
		return err
	}
	return used
}

func (l *Leader) rootState(ctx context.Context, serial uint32) (rootcard.State, error) {
	card, err := l.s.cfg.Readers.RootPIN(ctx, serial)
	if err != nil {
		return rootcard.State{}, err
	}
	defer func() { _ = card.Close() }()
	return card.Look(ctx)
}

func (l *Leader) rootTries(ctx context.Context, serial uint32) (int, error) {
	state, err := l.rootState(ctx, serial)
	return state.PIN.TriesLeft, err
}

func (l *Leader) dayTries(ctx context.Context, serial openpgpapp.Serial) (int, error) {
	card, err := l.s.cfg.Readers.DayPIN(ctx, serial)
	if err != nil {
		return 0, err
	}
	defer func() { _ = card.Close() }()
	tries, err := card.PINTries()
	return tries.User, err
}

// newPIN asks for the PIN, writes the wanted files and sets the PIN. The files come first: when the program ends in the middle, they say which
// card it was. held gives the window back; it is held for the questions of the ceremony that follows. done is false when the step begins
// again.
func (l *Leader) newPIN(ctx context.Context, c NewCard, serial openpgpapp.Serial, assigned bool, ch *cardChoice) (held func(), done bool, err error) {
	release, err := l.s.cfg.Window.Hold(ctx)
	if err != nil {
		return nil, false, err
	}
	defer func() {
		if !done {
			release()
		}
	}()
	if assigned { // an end of the plan that was cut can have taken some of its files back: those are written again
		if err := c.Want(serial); err != nil {
			return nil, false, l.halt(ctx, err)
		}
		if err := l.s.look(ctx); err != nil {
			return nil, false, err
		}
	}
	q := question.Choice{What: question.RootCardPIN, Card: c.Name, Title: "Choose the PIN of " + c.Name, Button: "This card is new: set the PIN",
		Lines: []string{"The card asks for this PIN before it signs. ritueel does not keep it, so write it down."}}
	if c.Role == RoleDay {
		q.What = question.GPGPIN
	}
	// the button of this question is the yes, so it says which card it is about
	card := l.cardIn(serial)
	if words := card.Words(); words != "" {
		q.Lines = append([]string{"The card that is set up: " + words + "."}, q.Lines...)
	}
	q.Digits = card.Number
	if assigned {
		q.Lines = append(q.Lines, "If you chose a PIN for "+c.Name+" before the step stopped, type that one.")
		if c.Role == RoleRoot {
			// a root card says whether it has a PIN of the person: then it is asked for that one, and no new one is chosen
			state, err := l.lockedRootState(ctx, serial)
			if err != nil {
				return nil, false, l.haltIf(ctx, err)
			}
			if state.PIN.Factory == rootcard.No {
				if ok, err := l.finishRootPIN(ctx, c.Name, serial, ch); err != nil || !ok {
					return nil, false, err
				}
				l.knows(c.Name)
				return release, true, nil
			}
		}
	}
	// before is the PIN that was typed first, when the card of a set-up that stopped is asked about it once more
	var pin, before []byte
	defer func() { clear(pin); clear(before) }()
	for wanted := assigned; ; {
		pin, err = l.s.cfg.Window.Choose(ctx, q)
		if yes, err := said(ctx, err); err != nil || !yes {
			return nil, false, err
		}
		// pulled out while the PIN was typed: nothing is written, and no other card takes its place
		if !l.s.cards.here(serial) {
			ch.drop()
			return nil, false, nil
		}
		if !wanted {
			wanted = true
			if err := c.Want(serial); err != nil {
				return nil, false, l.halt(ctx, err)
			}
			if err := l.s.look(ctx); err != nil {
				return nil, false, err
			}
		}
		l.Show(Now{Phase: PhaseWork})
		err := l.setPIN(ctx, c, serial, assigned, pin, before)
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		if !l.s.cards.here(serial) { // pulled out in the set-up: the step stops and says so
			ch.drop()
			return nil, false, nil
		}
		if isAny(err, errAskRefused, errAskBefore) {
			q.Note = pinRefusedNote
			if errors.Is(err, errAskBefore) {
				q.Note = pinRefusedBeforeNote
			}
			before, pin = pin, nil
			continue
		}
		if isAny(err, errHasPIN, errOneTry, rootcard.ErrNotNew, rootcard.ErrNeither, rootcard.ErrTriesLow, daycard.ErrNotNew, daycard.ErrTriesLow) || isAny(err, notEmpty...) {
			ch.refuse(l.s.cards, serial, err)
			ch.other = ch.other || assigned
		}
		words := refusedWords(err)
		switch {
		case errors.Is(err, daycard.ErrNotNew):
			words = l.spentWords(ctx, serial)
		case l.s.practising && isAny(err, errUsedPIV, errUsedGPG):
			words = practiceUsed
		}
		return nil, false, l.Say(ctx, "The PIN of "+c.Name+" is not set", words)
	}
	l.knows(c.Name)
	return release, true, nil
}

// spentWords are about a day-to-day card that refused the PIN of a new card. The card does not say beforehand that it has
// another one, so that cost one of its tries, and somebody uses this card.
func (l *Leader) spentWords(ctx context.Context, serial openpgpapp.Serial) string {
	l.s.cards.use.Lock()
	tries, err := l.dayTries(ctx, serial)
	l.s.cards.use.Unlock()
	left := ""
	switch {
	case err != nil:
	case tries == 1:
		left = ": 1 try is left"
	default:
		left = fmt.Sprintf(": %d tries are left", tries)
	}
	words := "This card has a PIN already, so it is not new. To find that out, ritueel sent it the PIN that every new card has. The card counted that as one wrong try" +
		left + ". The right PIN of the card, typed once in GnuPG, gives it all its tries back. Nothing else was changed on it. "
	if l.s.practising {
		return words + EmptyACard
	}
	return words + "Take another new card."
}

// cardIn is what a person can know a plugged card by.
func (l *Leader) cardIn(serial openpgpapp.Serial) Card {
	look := l.Facts().Book.Looks[serial]
	c := Card{Look: look.Name, Note: look.Note}
	seats := l.s.cards.plugged()
	if i := slices.IndexFunc(seats, func(p seat) bool { return p.serial == serial }); i >= 0 {
		c.describe(seats[i], seats)
	}
	return c
}

// knows keeps that the card of the name has the PIN of the person.
func (l *Leader) knows(name string) {
	if l.known == nil {
		l.known = map[string]bool{}
	}
	l.known[name] = true
}

// finishRootPIN ends the set-up of a root card that stopped after the card got the PIN of the person. Its PUK and management
// key can be those of the factory still: the adoption that follows changes them. The typed PIN goes to the card with the
// check of the PIN, so a card with one try is sent nothing, and after a wrong PIN the person is asked again. ok is false
// when the step begins again.
func (l *Leader) finishRootPIN(ctx context.Context, name string, serial openpgpapp.Serial, ch *cardChoice) (ok bool, err error) {
	first := "The set-up of " + name + " stopped before it was done. Type the PIN that you chose for it: ritueel sends it to the card once."
	look := func() error {
		l.s.cards.use.Lock()
		defer l.s.cards.use.Unlock()
		return l.noKeys(ctx, RoleRoot, serial)
	}
	refused := func(err error) (bool, error) {
		ch.refuse(l.s.cards, serial, err)
		ch.other = true
		return false, l.Say(ctx, "The PIN of "+name+" is not set", refusedWords(err))
	}
	for wrong := false; ; {
		err := look()
		if isAny(err, notEmpty...) {
			return refused(err)
		}
		if err != nil {
			return false, l.haltIf(ctx, err)
		}
		state, err := l.lockedRootState(ctx, serial)
		if err != nil {
			return false, l.haltIf(ctx, err)
		}
		if state.PIN.TriesLeft < ceremony.PINCheckTries {
			ch.refused[uint32(serial)], ch.other = "Too few tries left for its PIN.", true
			return false, l.Say(ctx, haltTitle, halfReadyWords(name, state))
		}
		var after error // of the look after the answer
		err = l.askRootPIN(ctx, name, serial.String(), first, wrong, func(context.Context) error {
			after = look()
			return after
		})
		var backend *ceremony.BackendError
		switch {
		case ctx.Err() != nil:
			return false, ctx.Err()
		case isAny(after, notEmpty...):
			return refused(after)
		case after != nil:
			return false, l.haltIf(ctx, after)
		case err == nil:
			return true, nil
		case errors.Is(err, question.ErrNo):
			return false, nil
		case !errors.As(err, &backend):
			return false, l.Say(ctx, haltTitle, checkSentence(err))
		case slices.Contains(backend.Reasons, ceremony.ReasonWrongPIN), slices.Contains(backend.Reasons, ceremony.ReasonPINLocked):
			wrong = true // the next turn reads what the card has left
		case slices.Contains(backend.Reasons, ceremony.ReasonPINDefault): // nothing was sent
			if err := l.Say(ctx, haltTitle, checkSentence(err)); err != nil {
				return false, err
			}
		default:
			ch.refused[uint32(serial)], ch.other = "ritueel could not use it.", true
			return false, l.Say(ctx, haltTitle, checkSentence(err))
		}
	}
}

func (l *Leader) lockedRootState(ctx context.Context, serial openpgpapp.Serial) (rootcard.State, error) {
	l.s.cards.use.Lock()
	defer l.s.cards.use.Unlock()
	return l.rootState(ctx, uint32(serial))
}

// halfReadyWords say what a person can do with a root card of a set-up that stopped, when ritueel sends no PIN to it. The
// card may be emptied only when it is [ceremony.Emptiable]. A locked card with a PUK and a management key of its own is
// unlocked instead.
func halfReadyWords(name string, s rootcard.State) string {
	words := "The card " + name + " does not say how many tries of its PIN are left, so ritueel sends no PIN to it."
	switch s.PIN.TriesLeft {
	case 0:
		words = "The PIN of " + name + " is locked: no try is left, and ritueel sends no PIN to it."
	case 1:
		words = "The card " + name + " has one try of its PIN left, and ritueel sends no PIN to it now. If you are sure of the PIN, " +
			"use it once with ykman: unplug every other YubiKey first, so that only " + name + " is plugged in, and run “ykman piv access " +
			"change-pin”, with that PIN as the old and the new one. That gives all tries back."
	}
	holds := ceremony.HoldsKey(s)
	switch {
	case s.PIN.TriesLeft == 0 && s.PUK.Factory == rootcard.No && s.ManagementKeyFactory == rootcard.No:
		words += " “ritueel cards unlock " + name + "”, typed at a terminal, sets a new PIN with the PUK that ritueel keeps."
		if holds {
			words += " This card may hold a key, so do not empty it."
		}
	case ceremony.Emptiable(s):
		words += " If you do not know the PIN, you can empty this card, because ritueel sees no key on it. Unplug every other YubiKey " +
			"first, so that only " + name + " is plugged in. Look twice which card it is, and then run “ykman piv reset”. " +
			ceremony.ResetErases + ". ritueel never empties a card itself."
	case holds:
		words += " This card may hold a key, so do not empty it. If you do not know the PIN, take another new card."
	default:
		words += " If you do not know the PIN, take another new card."
	}
	return words + " After that, press “Stop for now” here, and then “Continue with” this card."
}

// haltIf says an error, when there is one.
func (l *Leader) haltIf(ctx context.Context, err error) error {
	if err == nil || ctx.Err() != nil {
		return ctx.Err()
	}
	return l.halt(ctx, err)
}

// What setPIN returns when the question for the PIN of a day-to-day card is to be asked once more, and when the card has
// taken neither of two PINs.
var (
	errAskRefused = errors.New("app: the day card refused the typed PIN")
	errAskBefore  = errors.New("app: the day card has refused a PIN before")
	errOneTry     = errors.New("app: the day card has one try left")
)

// setPIN gives the card its PIN. resume is true for a card whose step stopped before: it can have the new PIN already.
// before is the PIN that the person typed for it just before, nil for the first one.
func (l *Leader) setPIN(ctx context.Context, c NewCard, serial openpgpapp.Serial, resume bool, pin, before []byte) error {
	l.s.cards.use.Lock()
	defer l.s.cards.use.Unlock()
	if c.Role == RoleDay {
		if !resume {
			return l.firstDayPIN(ctx, serial, pin)
		}
		return l.resumeDayPIN(ctx, serial, pin, before)
	}
	// the card was judged before the person typed the PIN, so it is looked at again right before the first write
	if err := l.stillUnused(ctx, RoleRoot, serial); err != nil {
		return err
	}
	card, err := l.s.cfg.Readers.RootPIN(ctx, uint32(serial))
	if err != nil {
		return err
	}
	defer func() { _ = card.Close() }()
	if resume {
		_, _, err = card.ResumePIN(ctx, rootcard.PersonCalledNew(uint32(serial)), pin)
	} else {
		_, err = card.SetPIN(ctx, rootcard.PersonCalledNew(uint32(serial)), pin)
	}
	return err
}

// stillUnused is unused right before the first write. Practising has its own rule: see spare.
func (l *Leader) stillUnused(ctx context.Context, role string, serial openpgpapp.Serial) error {
	if l.s.practising {
		return l.spare(ctx, role, serial)
	}
	return l.unused(ctx, role, serial)
}

// firstDayPIN gives a day-to-day card its first PIN.
func (l *Leader) firstDayPIN(ctx context.Context, serial openpgpapp.Serial, pin []byte) error {
	if err := l.stillUnused(ctx, RoleDay, serial); err != nil {
		return err
	}
	return l.setDayPIN(ctx, serial, pin, daySet)
}

// resumeDayPIN ends a set-up of a day-to-day card that stopped. The card does not say which PIN it has, so the typed one
// is sent alone first. The factory PIN is sent only when the person types the same PIN once more: the card is new then.
// Each of the two is sent with two tries or more, so the card keeps one, whatever it answers. A card that got a key since
// the stop is sent nothing: its PIN can be the right one, and then the set-up that follows would change its Admin PIN.
func (l *Leader) resumeDayPIN(ctx context.Context, serial openpgpapp.Serial, pin, before []byte) error {
	if err := l.noKeys(ctx, RoleDay, serial); err != nil {
		return err
	}
	tries, err := l.dayTries(ctx, serial)
	if err != nil {
		return err
	}
	if before != nil && bytes.Equal(before, pin) {
		err := l.firstDayPIN(ctx, serial, pin)
		if errors.Is(err, daycard.ErrNotNew) {
			return errOneTry
		}
		return err
	}
	// with a try spent already, nothing is sent before the person had the words of that
	if before == nil && tries < daycard.FinishTries {
		return errAskBefore
	}
	err = l.setDayPIN(ctx, serial, pin, dayTry)
	switch {
	case !errors.Is(err, daycard.ErrTypedRefused):
		return err
	case before == nil:
		return errAskRefused
	}
	return errOneTry
}

// The two ways in which a PIN goes to a day-to-day card: as the new one, from the factory PIN, or alone.
type dayWay bool

const (
	daySet dayWay = false
	dayTry dayWay = true
)

// setDayPIN gives a day-to-day card its PIN, or with dayTry asks it with the PIN alone. The pin stays the caller's.
func (l *Leader) setDayPIN(ctx context.Context, serial openpgpapp.Serial, pin []byte, way dayWay) error {
	session, err := l.s.cfg.Readers.DayPIN(ctx, serial)
	if err != nil {
		return err
	}
	work := daycard.NewPINSetup(session)
	defer func() { _ = work.Done() }()
	if _, err := work.Check(serial); err != nil {
		return err
	}
	secret := apdu.NewSecret(slices.Clone(pin))
	if way == dayTry {
		return work.Try(daycard.PersonCalledNew(serial), secret)
	}
	return work.Set(daycard.PersonCalledNew(serial), secret)
}

func isAny(err error, targets ...error) bool {
	return slices.ContainsFunc(targets, func(t error) bool { return errors.Is(err, t) })
}

// EmptyACard says how a person empties a spare card. No run of a goal does it.
const EmptyACard = "ritueel empties the GPG part of a card itself: on the page of the card, or with “ritueel cards reset NAME gpg”. " +
	"What ritueel does not empty, such as the PIV part, is emptied with the program ykman, by “ykman openpgp reset” and " +
	"“ykman piv reset”: each erases every key in that part for ever. Do it with a spare card only. Before a reset with ykman, " +
	"unplug every other YubiKey, so that only that card is plugged in, and look twice which card it is."

// What a person reads about a card that is not empty.
const (
	cardMarked = "You marked this card “Never empty this card”. A set-up changes its PINs, so ritueel does not take it as a new card. Use another card. " +
		"If the mark is wrong, take it away on the page of this card: type its name there, or its role when it has no name. Then put the card in again."
	cardHoldsKeys = "This card already holds keys, which you or another program may need. ritueel takes a card only when it is empty. Use another card."
	cardHoldsGPG  = "This card already holds a GPG key, which somebody may need. ritueel takes a card only when it is empty. Use another card."
	cardUsedPIV   = "Somebody set up this card before: its part for root keys (PIV) has a PIN or a management key of its own. So it is not new. Use another card."
	cardUsedGPG   = "Somebody used the GPG part of this card before, so it is not new. Use another card."
	cardUnseen    = "ritueel could not see whether this card is empty, so it does not use it. Use another card."
	cardUnread    = "ritueel could not read all of this card, so it does not know whether it is empty. Take it out and put it in again, or use another card."
	cardPIVOff    = "The part of this card for root keys (PIV) is switched off. It can still hold a key, and ritueel cannot see that, so it does not use the card. " +
		"Use another card. Or unplug every other YubiKey, switch the part on with “ykman config usb --enable PIV”, and put the card in again."
	cardGPGOff = "The part of this card for GPG keys (OpenPGP) is switched off. It can still hold a key, and ritueel cannot see that, so it does not use the card. " +
		"Use another card. Or unplug every other YubiKey, switch the part on with “ykman config usb --enable OPENPGP”, and put the card in again."
	// practiceUsed is said of a spare card whose part for the step was set up before.
	practiceUsed = "This card has a PIN already, or another secret of its own, so it is not empty. " + EmptyACard
	// nothingChanged is said of a card that was refused before its first write.
	nothingChanged = " Nothing was changed on this card."
)

// refusedWords are newCardSentence, and that nothing was written when the card was refused for what is on it.
func refusedWords(err error) string {
	if isAny(err, notEmpty...) {
		return newCardSentence(err) + nothingChanged
	}
	return newCardSentence(err)
}

// newCardSentence says why a card is not taken. The app cannot reset a card, so it says that it cannot.
func newCardSentence(err error) string {
	switch {
	case errors.Is(err, errMarked):
		return cardMarked
	case errors.Is(err, errCardInUse):
		return "Your list knows this card as a card in use, so ritueel does not practise with it. Take a spare card."
	case errors.Is(err, errHoldsKey):
		return "This card holds a key, so ritueel does not practise with it. " + EmptyACard
	case errors.Is(err, ceremony.ErrCardHoldsKeys):
		return cardHoldsKeys
	case errors.Is(err, errHoldsGPG):
		return cardHoldsGPG
	case errors.Is(err, errUsedPIV):
		return cardUsedPIV
	case errors.Is(err, errUsedGPG):
		return cardUsedGPG
	case errors.Is(err, errPIVOff):
		return cardPIVOff
	case errors.Is(err, errGPGOff):
		return cardGPGOff
	case errors.Is(err, errUnread):
		return cardUnread
	case errors.Is(err, ceremony.ErrCardUnseen):
		return cardUnseen
	case errors.Is(err, errOneTry):
		return oneTryWords
	case isAny(err, rootcard.ErrTriesLow, daycard.ErrTriesLow):
		return "This card has too few tries left for its PIN. ritueel cannot make a card new again, so take another new card."
	case isAny(err, errHasPIN, rootcard.ErrNotNew, daycard.ErrNotNew):
		return "This card has a PIN already, so it is not new. ritueel does not change it. Take another new card."
	case isAny(err, rootcard.ErrNeither, daycard.ErrNeitherUserPIN):
		return "This card has another PIN than the one that you typed, so ritueel does not use it. Take another new card."
	case isAny(err, rootcard.ErrFactoryPIN, daycard.ErrFactoryPIN):
		return "This is the PIN that every new card has. Choose another one."
	case isAny(err, rootcard.ErrFirmware, daycard.ErrFirmwareOld):
		return sentences["firmware-old"]
	}
	return "ritueel could not finish the work with this card. Try again, or take another new card."
}
