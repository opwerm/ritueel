package app

import (
	"bytes"
	"context"
	"errors"
	"slices"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/window/question"
)

// NewCard is a card that is new and gets a name, its PIN and its first ceremony.
type NewCard struct {
	Name, Role, Colour string
	// Want writes the wanted files that name the card. It may be called again with another card, as long as the ceremony did not run.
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
	refused := allowed{} // cards that are not new, or cannot be used
	if err := l.settle(ctx, ""); err != nil {
		return err
	}
	for {
		serial, assigned, err := l.takeCard(ctx, c, refused)
		if err != nil {
			return err
		}
		held := func() {}
		if !l.known[c.Name] {
			var done bool
			if held, done, err = l.newPIN(ctx, c, serial, assigned, refused); err != nil {
				return err
			}
			if !done {
				continue
			}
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
		return l.Ceremony(ctx, Ceremony{Kind: kind, Card: c.Name, Phase: phase, Now: true, held: held})
	}
}

// takeCard waits for the one new card, or for the card that has the name already because the step stopped before. It returns when the
// person pressed the button for the PIN, or at once when the PIN is known.
func (l *Leader) takeCard(ctx context.Context, c NewCard, refused allowed) (serial openpgpapp.Serial, assigned bool, err error) {
	defer l.s.update(func() { l.s.awaits = false })
	tries := map[openpgpapp.Serial]int{}
	for {
		f := l.Facts()
		file, named := f.Cards[c.Name]
		assigned = named && !refused[uint32(file.Serial)]
		l.s.update(func() { l.s.awaits = !assigned })
		var fresh []seat
		var unread bool
		a, err := l.Until(ctx, func() (Now, []string, bool) {
			fresh, unread = nil, false
			now := Now{Phase: PhasePlug}
			for _, p := range l.s.cards.plugged() {
				known, inBook := f.Book.card(p.serial)
				switch {
				case assigned && p.serial == file.Serial:
					fresh = append(fresh, p)
				case p.serial == 0 || refused[uint32(p.serial)]:
				case inBook:
					now.Wrong = append(now.Wrong, known.Name)
				case !assigned:
					fresh = append(fresh, p)
				}
			}
			if len(fresh) != 1 {
				if assigned {
					now.Missing = []string{c.Name}
				}
				now.FreshSeen = len(fresh)
				return now, nil, false
			}
			serial = fresh[0].serial
			if assigned && l.known[c.Name] {
				return now, nil, true
			}
			left, seen := tries[serial]
			if !seen {
				unread = true
				return now, nil, true
			}
			now = Now{Phase: PhasePIN, Fresh: fresh[0].id, FreshSeen: 1, Ask: &Ask{Kind: AskNewPIN, PIN: c.pin(left)}}
			return now, []string{asks(AskNewPIN)}, false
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
				refused[uint32(serial)] = true
				sentence := newCardSentence(err)
				if assigned && c.Role == RoleDay && errors.Is(err, rootcard.ErrTriesLow) {
					sentence = oneTryWords
				}
				if assigned && c.Role == RoleRoot && errors.Is(err, rootcard.ErrTriesLow) {
					if state, err := l.lockedRootState(ctx, serial); err == nil && state.PIN.Factory == rootcard.No {
						sentence = halfReadyWords(c.Name, state)
					}
				}
				if l.s.practising && isAny(err, errHasPIN, rootcard.ErrNotNew, daycard.ErrNotNew) {
					sentence = "This card has a PIN already, so it is not empty. " + EmptyACard
				}
				if err := l.Say(ctx, "ritueel does not use this card", sentence); err != nil {
					return 0, false, err
				}
			}
		case a != nil, l.known[c.Name]:
			return serial, assigned, nil
		}
	}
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
	l.s.cards.use.Lock()
	defer l.s.cards.use.Unlock()
	if l.s.practising && !assigned {
		if err := l.spare(ctx, serial); err != nil {
			return 0, err
		}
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
	return tries, err
}

// The cards that practising refuses.
var (
	errCardInUse = errors.New("app: the list of the real keys knows this card")
	errHoldsKey  = errors.New("app: the card holds a key")
)

// spare judges a card for practising: it is not one of the real keys, and it holds no key in either of its two parts. A card
// that cannot be read for that is not taken. It reads and writes nothing.
func (l *Leader) spare(ctx context.Context, serial openpgpapp.Serial) error {
	book, err := l.s.ownKeeper().Read()
	if err != nil {
		return err
	}
	if l.s.inUse(book, uint32(serial)) {
		return errCardInUse // before it is opened
	}
	state, err := l.rootState(ctx, uint32(serial))
	if err != nil {
		return err
	}
	// any of the 24 slots
	switch err := ceremony.RootCardEmpty(state); {
	case errors.Is(err, ceremony.ErrCardUnseen):
		return err
	case err != nil:
		return errHoldsKey
	}
	card, err := l.s.cfg.Readers.Cards.Day(ctx, serial)
	if err != nil {
		return err
	}
	defer func() { _ = card.Close() }()
	slots, err := card.KeySlots()
	if err != nil {
		return err
	}
	if slices.ContainsFunc(slots[:], func(k openpgpapp.KeySlot) bool {
		return k.Origin == openpgpapp.KeyGenerated || k.Origin == openpgpapp.KeyImported
	}) {
		return errHoldsKey
	}
	return nil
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
func (l *Leader) newPIN(ctx context.Context, c NewCard, serial openpgpapp.Serial, assigned bool, refused allowed) (held func(), done bool, err error) {
	release, err := l.s.cfg.Window.Hold(ctx)
	if err != nil {
		return nil, false, err
	}
	defer func() {
		if !done {
			release()
		}
	}()
	q := question.Choice{What: question.RootCardPIN, Card: c.Name, Title: "Choose the PIN of " + c.Name, Button: "This card is new: set the PIN",
		Lines: []string{"The card asks for this PIN before it signs. ritueel does not keep it, so write it down."}}
	if c.Role == RoleDay {
		q.What = question.GPGPIN
	}
	if assigned {
		q.Lines = append(q.Lines, "If you chose a PIN for "+c.Name+" before the step stopped, type that one.")
		if c.Role == RoleRoot {
			// a root card says whether it has a PIN of the person: then it is asked for that one, and no new one is chosen
			state, err := l.lockedRootState(ctx, serial)
			if err != nil {
				return nil, false, l.haltIf(ctx, err)
			}
			if state.PIN.Factory == rootcard.No {
				if ok, err := l.finishRootPIN(ctx, c.Name, serial, refused); err != nil || !ok {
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
		if isAny(err, errAskRefused, errAskBefore) {
			q.Note = pinRefusedNote
			if errors.Is(err, errAskBefore) {
				q.Note = pinRefusedBeforeNote
			}
			before, pin = pin, nil
			continue
		}
		if isAny(err, errHasPIN, errOneTry, rootcard.ErrNotNew, rootcard.ErrNeither, rootcard.ErrTriesLow, daycard.ErrNotNew, daycard.ErrTriesLow) {
			refused[uint32(serial)] = true
		}
		return nil, false, l.Say(ctx, "The PIN of "+c.Name+" is not set", newCardSentence(err))
	}
	l.knows(c.Name)
	return release, true, nil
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
func (l *Leader) finishRootPIN(ctx context.Context, name string, serial openpgpapp.Serial, refused allowed) (ok bool, err error) {
	first := "The set-up of " + name + " stopped before it was done. Type the PIN that you chose for it: ritueel sends it to the card once."
	for wrong := false; ; {
		state, err := l.lockedRootState(ctx, serial)
		if err != nil {
			return false, l.haltIf(ctx, err)
		}
		if state.PIN.TriesLeft < ceremony.PINCheckTries {
			refused[uint32(serial)] = true
			return false, l.Say(ctx, haltTitle, halfReadyWords(name, state))
		}
		err = l.askRootPIN(ctx, name, serial.String(), first, wrong)
		var backend *ceremony.BackendError
		switch {
		case ctx.Err() != nil:
			return false, ctx.Err()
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
			refused[uint32(serial)] = true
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
			return l.setDayPIN(ctx, serial, pin, daySet)
		}
		return l.resumeDayPIN(ctx, serial, pin, before)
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

// resumeDayPIN ends a set-up of a day-to-day card that stopped. The card does not say which PIN it has, so the typed one
// is sent alone first. The factory PIN is sent only when the person types the same PIN once more: the card is new then.
// Each of the two is sent with two tries or more, so the card keeps one, whatever it answers.
func (l *Leader) resumeDayPIN(ctx context.Context, serial openpgpapp.Serial, pin, before []byte) error {
	tries, err := l.dayTries(ctx, serial)
	if err != nil {
		return err
	}
	if before != nil && bytes.Equal(before, pin) {
		err := l.setDayPIN(ctx, serial, pin, daySet)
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

// EmptyACard says how a person empties a spare card. ritueel does not do it.
const EmptyACard = "A YubiKey is emptied with its program ykman, by “ykman openpgp reset” and “ykman piv reset”: each erases every key in " +
	"that part for ever. Do it with a spare card only. Before a reset, unplug every other YubiKey, so that only that card is " +
	"plugged in, and look twice which card it is."

// What a person reads about a card that is not taken for root keys.
const (
	cardHoldsKeys = "This card already holds keys, which you or another program may need. ritueel takes a card for root keys only when it is empty. Use another card."
	cardUnseen    = "ritueel could not see whether this card is empty, so it does not use it. Use another card."
)

// newCardSentence says why a card is not taken. The app cannot reset a card, so it says that it cannot.
func newCardSentence(err error) string {
	switch {
	case errors.Is(err, errCardInUse):
		return "Your list knows this card as a card in use, so ritueel does not practise with it. Take a spare card."
	case errors.Is(err, errHoldsKey):
		return "This card holds a key, so ritueel does not practise with it. " + EmptyACard
	case errors.Is(err, ceremony.ErrCardHoldsKeys):
		return cardHoldsKeys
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
