package app

import (
	"context"
	"crypto/subtle"
	"errors"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/window/question"
)

// This file is the test and the change of one PIN from the card page. Each typed value is sent once, and a PIN goes only
// to the card: into no log, error, state or file. The engines of packages daycard and rootcard hold the floor of tries and
// the memory of what a card did not take, and package ceremony holds the words, which the command line says too.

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

// pinAct tests or changes one PIN. The card is read again first, so that nothing is asked for a card that takes no PIN.
func (s *Sitting) pinAct(ctx context.Context, id string, serial openpgpapp.Serial, name, pin string, change bool) {
	page, seen := s.readCard(ctx, id, serial)
	i := slices.IndexFunc(page.PINs, func(r CardPINRow) bool { return r.PIN == pin })
	if i < 0 || change && !page.PINs[i].Change || !change && !page.PINs[i].Test {
		s.showCard(ctx, id, serial, &CardSaid{Words: ceremony.SaidNothing + " The card is not as this page showed it.", Why: List[string]{}})
		return
	}
	row := page.PINs[i]
	card := name
	if card == "" {
		card = "this card, number ends " + page.Number // two cards without a name can be plugged in
	}
	what := ceremony.HandPINNames[pin]
	said, err := s.runPIN(ctx, serial, seen, row, card, what, change)
	switch {
	case ctx.Err() != nil:
		return
	case errors.Is(err, question.ErrNo):
		said = "" // the person said no: nothing was sent
	case errors.Is(err, errNotSame):
		said = ceremony.SaidNotSame
	case err != nil:
		s.cfg.Fault(errors.New("app: a question about a PIN failed"))
		said = ceremony.SaidFailed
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
	lines := ceremony.HandLines(ceremony.HandRow{PIN: row.PIN, Text: row.Text, Factory: factory}, change, seen.owners, seen.unknown)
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
			l = append(slices.Clip(l), ceremony.HandEmptyAnswerWords)
		}
		if current, err = s.typed(ctx, title, label, l, oldAdmin); err != nil {
			return "", err
		}
		// What a YubiKey typed is not sent, and the new value is not asked for.
		if ceremony.HandTypedByAYubiKey(current) {
			return ceremony.SaidTyped, nil
		}
		// An empty field sends the factory PIN: not to a card with few tries.
		if ceremony.HandFewForEmpty(ceremony.HandRow{PIN: row.PIN, Left: row.tries}, change, current) {
			return ceremony.SaidFewForEmpty, nil
		}
	}
	if change {
		if next, err = s.newValue(ctx, row.PIN, what, card, title, lines); err != nil {
			return "", err
		}
		if ceremony.HandTypedByAYubiKey(next) {
			return ceremony.SaidTyped, nil
		}
	}
	// A question can stand for long: the card can have been out, and its tries, a plan or the folders can have changed. It is
	// read again, and the cards are held from that reading until the act is done.
	if err := s.look(ctx); err != nil {
		s.cfg.Fault(err)
		return ceremony.SaidFailed + " " + ceremony.SaidNothing, nil
	}
	s.cards.use.Lock()
	defer s.cards.use.Unlock()
	page, now := s.readCardHeld(ctx, "", serial)
	i := slices.IndexFunc(page.PINs, func(r CardPINRow) bool { return r.PIN == row.PIN })
	if i < 0 || change && !page.PINs[i].Change || !change && !page.PINs[i].Test || factory != strings.Contains(page.PINs[i].Text, "Still the factory") {
		return ceremony.SaidMoved, nil
	}
	if ceremony.HandFewForEmpty(ceremony.HandRow{PIN: row.PIN, Left: page.PINs[i].tries}, change, current) {
		return ceremony.SaidFewForEmpty, nil
	}
	notKept := now.known && !now.kept
	if row.PIN == pinPIV || row.PIN == pinPUK {
		return ceremony.RunHandPIV(ctx, s.cfg.Readers.HandPIV, uint32(serial), now.info, s.rootPINMemory, row.PIN == pinPUK, change, notKept, current, next).Words(), nil
	}
	return ceremony.RunHandGPG(ctx, s.cfg.Readers.DayHand, serial, s.dayPINMemory, row.PIN == pinAdmin, change, notKept, current, next).Words(), nil
}
