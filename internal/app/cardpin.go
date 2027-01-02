package app

import (
	"context"
	"crypto/subtle"
	"errors"
	"slices"
	"strconv"
	"strings"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/window/question"
)

// This file is the test and the change of one PIN from the card page. Each typed value is sent once, and a PIN goes only
// to the card: into no log, error, state or file. The engines of packages daycard and rootcard hold the floor of tries and
// the memory of what a card did not take.

// The words of the ends of an act on a PIN.
const (
	saidRight     = "Right. The card has all its tries again."
	saidChanged   = "Changed. The card has the new one."
	saidNothing   = "Nothing was sent."
	saidMoved     = "The card is not as it was when ritueel asked, so nothing was sent."
	saidUnknown   = "The change was sent and the card did not answer, so it may have the old one or the new one. Read the tries on this page before you type anything, and send no value that you are not sure of."
	saidTyped     = "A YubiKey typed this. Nothing was sent."
	saidBefore    = "This value was sent before and was not accepted, so it is not sent again. Nothing was sent."
	saidValue     = "The card takes no value like this: check the length and the signs. Nothing was sent."
	saidFactory   = "That is the factory value. It is not sent."
	saidSame      = "The old one and the new one are the same. Nothing was sent."
	saidNotSame   = "The two new values were not the same. Nothing was sent."
	saidNoAnswer  = "It was sent and the card did not answer, so a try may be spent. ritueel does not send it again."
	saidFailed    = "ritueel could not do it."
	saidTakeOut   = " Take the card out and put it back before you go on."
	saidNotAlone  = "This card shares its PIN with other parts, or ritueel cannot tell, so nothing was sent."
	saidUnchecked = "The card took the new one, and the check of it failed. Test it before you rely on it."
	// saidFewForEmpty is the end of an empty old Admin PIN on a card with two tries or fewer.
	saidFewForEmpty = "The card has two tries or fewer left, so ritueel sends no factory PIN that you did not type. " + saidNothing
	saidKept        = "A sealed file may keep this one, so ritueel does not send it. " + saidNothing
	saidReadTries   = " Read the tries on this page."
	// emptyWords stand above the field of the old Admin PIN, before anything is typed.
	factoryAdminWords = "Leave it empty only for a card that still has the factory Admin PIN. On another card that costs one try."
)

// pinSaid is how an act on a PIN ended, as both engines say it.
type pinSaid struct {
	err            error
	change         bool
	before, after  int
	unknown        bool
	takeOut, wrong bool
}

// words says the end to the person. No word holds a value.
func (r pinSaid) words() string {
	is := func(errs ...error) bool {
		return slices.ContainsFunc(errs, func(e error) bool { return errors.Is(r.err, e) })
	}
	var out string
	switch {
	case r.err == nil && r.change:
		out = saidChanged
	case r.err == nil:
		out = saidRight
	case is(daycard.ErrTypedByAYubiKey):
		out = saidTyped
	case is(daycard.ErrSentBefore, rootcard.ErrSentBefore, rootcard.ErrDoubtful):
		out = saidBefore
	case is(daycard.ErrUserPINUnchecked, daycard.ErrNewPINUnchecked):
		out = saidUnchecked
	case r.unknown:
		out = saidUnknown
	case r.wrong:
		out = "Wrong."
		if r.after >= 0 {
			out += " " + strconv.Itoa(r.after) + " tries left."
		}
		if r.after == 1 {
			out = "Wrong. 1 try left."
		}
		if r.change {
			out += " Nothing was changed."
		}
		out += " ritueel does not try again."
	case is(daycard.ErrFactoryPIN, rootcard.ErrFactoryPIN, rootcard.ErrFactoryPUK):
		out = saidFactory
	case is(daycard.ErrSameUserPIN, daycard.ErrSamePIN, rootcard.ErrSameValue):
		out = saidSame
	case is(openpgpapp.ErrPINLength, daycard.ErrUserPINLength, daycard.ErrUserPINCharacter, daycard.ErrAdminPINCharacter,
		rootcard.ErrPINLength, rootcard.ErrPINCharacter, rootcard.ErrPUKForm, rootcard.ErrPINRule, rootcard.ErrPUKRule):
		out = saidValue
	case is(daycard.ErrPINUnanswered, rootcard.ErrUnanswered):
		out = saidNoAnswer
	case is(rootcard.ErrPINNotAlone, rootcard.ErrFIPS):
		out = saidNotAlone
	case is(daycard.ErrTriesLow, rootcard.ErrLastTry, rootcard.ErrPINBlocked, rootcard.ErrPUKBlocked):
		out = "The card has too few tries left. " + saidNothing
	case is(rootcard.ErrKept, daycard.ErrAdminPINKept):
		out = saidKept
	case r.before < 0 && !r.takeOut:
		// both engines read the tries before they send anything
		out = saidFailed + " " + saidNothing
	default:
		out = saidFailed + saidReadTries
	}
	if r.takeOut {
		out += saidTakeOut
	}
	return out
}

// errNotSame is two new values that differ.
var errNotSame = errors.New("app: the two new values are not the same")

// typed asks one secret on the question page. The caller clears it.
func (s *Sitting) typed(ctx context.Context, title, label string, lines []string, mayBeEmpty bool) ([]byte, error) {
	return s.cfg.Window.Secret(ctx, question.Secret{Title: title, Label: label, Lines: lines, MayBeEmpty: mayBeEmpty})
}

// newValue asks the new value twice. A PIN of the card uses the page for a new PIN, which holds the rules of the card.
func (s *Sitting) newValue(ctx context.Context, pin, name, card, title string, lines []string) ([]byte, error) {
	switch pin {
	case pinPIV:
		return s.cfg.Window.Choose(ctx, question.Choice{What: question.RootCardPIN, Card: card, Title: title, Lines: lines})
	case pinGPG:
		return s.cfg.Window.Choose(ctx, question.Choice{What: question.GPGPIN, Card: card, Title: title, Lines: lines})
	}
	first, err := s.typed(ctx, title, "New "+name, lines, false)
	if err != nil {
		return nil, err
	}
	again, err := s.typed(ctx, title, "The same new "+name+" again", lines, false)
	defer clear(again)
	if err == nil && subtle.ConstantTimeCompare(first, again) != 1 {
		err = errNotSame
	}
	if err != nil {
		clear(first)
		return nil, err
	}
	return first, nil
}

var pinNames = map[string]string{pinPIV: "PIV PIN", pinPUK: "PUK", pinGPG: "GPG PIN", pinAdmin: "GPG admin PIN"}

// pinAct tests or changes one PIN. The card is read again first, so that nothing is asked for a card that takes no PIN.
func (s *Sitting) pinAct(ctx context.Context, id string, serial openpgpapp.Serial, name, pin string, change bool) {
	page, seen := s.readCard(ctx, id, serial)
	i := slices.IndexFunc(page.PINs, func(r CardPINRow) bool { return r.PIN == pin })
	if i < 0 || change && !page.PINs[i].Change || !change && !page.PINs[i].Test {
		s.showCard(ctx, id, serial, &CardSaid{Words: saidNothing + " The card is not as this page showed it.", Why: List[string]{}})
		return
	}
	row := page.PINs[i]
	card := name
	if card == "" {
		card = "this card, number ends " + page.Number // two cards without a name can be plugged in
	}
	what := pinNames[pin]
	said, err := s.runPIN(ctx, serial, seen, row, card, what, change)
	switch {
	case ctx.Err() != nil:
		return
	case errors.Is(err, question.ErrNo):
		said = "" // the person said no: nothing was sent
	case errors.Is(err, errNotSame):
		said = saidNotSame
	case err != nil:
		s.cfg.Fault(errors.New("app: a question about a PIN failed"))
		said = saidFailed
	}
	var out *CardSaid
	if said != "" {
		out = &CardSaid{Words: said, Why: List[string]{}, Warn: said != saidRight && said != saidChanged}
	}
	s.showCard(ctx, id, serial, out)
}

// runPIN asks for the values and does the act. The error is one of a question.
func (s *Sitting) runPIN(ctx context.Context, serial openpgpapp.Serial, seen *cardSeen, row CardPINRow, card, what string, change bool) (string, error) {
	factory := strings.Contains(row.Text, "Still the factory")
	tries, _, _ := strings.Cut(row.Text, " tries left.")
	lines := []string{tries + " tries left. A wrong value uses one."}
	if change {
		lines = []string{tries + " tries left. A wrong old one uses one."}
		if row.PIN == pinPIV || row.PIN == pinGPG {
			owners := "you"
			if len(seen.owners) > 0 {
				owners = strings.Join(seen.owners, " and ")
			}
			lines = append(lines, "The PIN is for all keys on this card, for "+owners+", and for every other program that uses them. "+
				"A program that knows the old PIN and tries it by itself can lock the card.")
			if seen.unknown {
				lines = append(lines, "The card also holds keys that ritueel does not know.")
			}
		}
	}
	if factory {
		lines[0] = tries + " tries left." // no old one is typed
	}
	title := "Test the " + what + " of " + card
	if change {
		title = "Change the " + what + " of " + card
	}
	var current, next []byte
	defer func() { clear(current); clear(next) }()
	var err error
	// A PIV value that the card says is the factory one is not typed (record 0003, rule 14). A card does not say it of a
	// GPG PIN.
	oldAdmin := change && row.PIN == pinAdmin
	if !factory {
		label := what + " of " + card
		if change {
			label = "Old " + label
		}
		l := lines
		if oldAdmin {
			l = append(slices.Clip(l), factoryAdminWords)
		}
		if current, err = s.typed(ctx, title, label, l, oldAdmin); err != nil {
			return "", err
		}
		// What a YubiKey typed is not sent, and the new value is not asked for.
		if typedByAYubiKey(current) {
			return saidTyped, nil
		}
		// An empty field sends the factory PIN: not to a card with few tries.
		if oldAdmin && len(current) == 0 && row.tries <= daycard.MinTries {
			return saidFewForEmpty, nil
		}
	}
	if change {
		if next, err = s.newValue(ctx, row.PIN, what, card, title, lines); err != nil {
			return "", err
		}
		if typedByAYubiKey(next) {
			return saidTyped, nil
		}
	}
	// A question can stand for long: the card can have been out, and its tries, a plan or the folders can have changed. It is
	// read again, and the cards are held from that reading until the act is done.
	if err := s.look(ctx); err != nil {
		s.cfg.Fault(err)
		return saidFailed + " " + saidNothing, nil
	}
	s.cards.use.Lock()
	defer s.cards.use.Unlock()
	page, now := s.readCardHeld(ctx, "", serial)
	i := slices.IndexFunc(page.PINs, func(r CardPINRow) bool { return r.PIN == row.PIN })
	if i < 0 || change && !page.PINs[i].Change || !change && !page.PINs[i].Test || factory != strings.Contains(page.PINs[i].Text, "Still the factory") {
		return saidMoved, nil
	}
	if oldAdmin && len(current) == 0 && page.PINs[i].tries <= daycard.MinTries {
		return saidFewForEmpty, nil
	}
	if row.PIN == pinPIV || row.PIN == pinPUK {
		return s.runPIV(ctx, serial, now, row.PIN, current, next, change).words(), nil
	}
	return s.runGPG(ctx, serial, now, row.PIN, current, next, change).words(), nil
}

func typedByAYubiKey(value []byte) bool {
	secret := apdu.NewSecret(value)
	defer secret.Wipe()
	return daycard.TypedByAYubiKey(secret)
}

// runPIV does the act on the PIV part.
func (s *Sitting) runPIV(ctx context.Context, serial openpgpapp.Serial, seen *cardSeen, pin string, current, next []byte, change bool) pinSaid {
	out := pinSaid{change: change, before: -1, after: -1}
	i := seen.info
	var notKept rootcard.NotKept
	if seen.known && !seen.kept {
		notKept = rootcard.NotKeptByRitueel(uint32(serial))
	}
	r, err := ceremony.HandPIN(ctx, ceremony.HandPINIn{Serial: uint32(serial), PUK: pin == pinPUK, Change: change, NotKept: notKept,
		Alone:  rootcard.PINAloneOf(uint32(serial), i.FormFactor, i.FIPSSeries, i.FIPSCapable),
		Memory: s.rootPINMemory, Open: s.cfg.Readers.HandPIV, Current: current, New: next})
	out.err, out.before, out.after, out.takeOut = err, r.Before, r.After, r.TakeOut
	out.unknown = err != nil && change && r.Outcome == rootcard.Unknown
	out.wrong = rootcard.WrongSecret(err)
	return out
}

// runGPG does the act on the GPG part. The values are copied into secrets of the engine, which wipes them.
func (s *Sitting) runGPG(ctx context.Context, serial openpgpapp.Serial, seen *cardSeen, pin string, current, next []byte, change bool) pinSaid {
	out := pinSaid{change: change, before: -1, after: -1}
	session, err := s.cfg.Readers.DayHand(ctx, serial)
	if err != nil {
		out.err = err
		return out
	}
	act := daycard.NewPINAct(session, s.dayPINMemory)
	defer func() { _ = act.Done() }()
	if _, err := act.Check(serial); err != nil {
		out.err = err
		return out
	}
	old := apdu.NewSecret(current)
	var r daycard.PINReport
	switch {
	case pin == pinGPG && change:
		r, err = act.ChangeUserPIN(old, apdu.NewSecret(next))
	case pin == pinGPG:
		r, err = act.TestUserPIN(old)
	case change:
		known := daycard.KnownPIN(old)
		if len(current) == 0 {
			known = daycard.EmptyAnswer()
		}
		// The word that no sealed file keeps it: only when every folder was read and none does.
		var notKept daycard.NotKept
		if seen.known && !seen.kept {
			notKept = daycard.NotKeptByRitueel(serial)
		}
		r, err = act.ChangeAdminPIN(known, apdu.NewSecret(next), notKept)
	default:
		r, err = act.TestAdminPIN(old)
	}
	out.err, out.before, out.after, out.takeOut = err, r.Before, r.After, r.TakeOut
	out.unknown = err != nil && change && r.Outcome == daycard.PINUnknown
	out.wrong = errors.Is(err, daycard.ErrPINRefused) || errors.Is(err, daycard.ErrOldUserPINWrong) || errors.Is(err, daycard.ErrOldPINWrong)
	return out
}
