package cardreset

import (
	"context"
	"errors"
	"fmt"

	"ritueel.id/ritueel/internal/cardfacts"
	"ritueel.id/ritueel/internal/cardview"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/pivread"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// Seen is one card as a page shows it: nothing of it is a yes to anything.
type Seen struct {
	View  cardview.View
	Facts cardfacts.Result
	// Info is what the management application says, and Part the GPG part. Neither holds a secret.
	Info mgmtapp.Info
	Part daycard.Part
}

// Format prints a fixed text for every verb.
func (*Seen) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("cardreset.Seen" + notShown)) }

// See reads the card and the folders for the page of a card, by the way of [Look]. It sends no PIN and changes nothing, and
// holds nothing when it returns. Part of the options is not used. An error is an [*Error], or that of ctx.
func See(ctx context.Context, o Options) (*Seen, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	serial := o.Serial.number()
	if serial == 0 {
		return nil, refused(refuseNotRead)
	}
	piv, err := o.readPIV(ctx)
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case err == nil:
	case errors.Is(err, pivread.ErrNoCard):
		return nil, refused(refuseNotThere)
	case errors.Is(err, pivread.ErrOldCard):
		return nil, refused(refuseTooOld)
	default:
		return nil, refused(refuseNotRead)
	}
	info, s, err := o.openGPG()
	if err != nil {
		switch {
		case errors.Is(err, openpgpapp.ErrWrongSerial):
			return nil, refused(refuseOtherCard)
		case errors.Is(err, mgmtapp.ErrNoOpenPGP):
			return nil, refused(refuseAppOff)
		}
		return nil, refused(refuseNotRead)
	}
	g := &gpg{work: daycard.NewReset(s, info), info: info}
	defer g.close()
	if g.seen, err = g.work.Look(); err != nil {
		return nil, refused(refuseNotRead)
	}
	card := cardview.Card{Serial: serial, PIV: piv.Places()}
	card.Whole = g.facts(&card) && piv.Serial() == serial && piv.Whole()
	facts := o.readFacts(ctx, card)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return &Seen{View: cardview.Of(facts.Input), Facts: facts, Info: info, Part: g.seen}, nil
}

// ActSwitchOn is [Page.Act] of the act that deletes nothing and only switches the GPG part on again.
const ActSwitchOn = actSwitchOn
