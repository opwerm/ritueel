package ceremony

import (
	"context"
	"errors"
	"fmt"

	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// This file waits in place for the root cards of a birth, a company's and a person's: the run says which card it needs and what is there, asks the
// person to change it, and looks again. It sends no secret, asks for no touch, and repeats nothing but the look.

// cardsAway is what a look at the connected cards found in the way of a run.
type cardsAway struct {
	// wanted is the line that says what the run needs and what is there, and gone the same for a run that ends over it.
	wanted, gone string
	// held are the reasons of the refusal when another program holds a card. Empty is a card that was not found.
	held []string
	// ask asks the person for the change, and returns when the person says that it is done.
	ask func() error
}

// waitForCards looks until nothing is in the way, and asks maxPassphraseTries times at most. what names the change that is asked for. nothing ends the
// words of a refusal before the attempt. It is empty after the attempt, when the words of such a refusal are not true any more.
func (r *run) waitForCards(ctx context.Context, what, nothing string, look func() (*cardsAway, error)) error {
	for n := 0; ; n++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		away, err := look()
		if err != nil || away == nil {
			return err
		}
		if n >= maxPassphraseTries {
			switch {
			case nothing == "":
				return ownf("%s", away.gone)
			case len(away.held) != 0:
				return &BackendError{Reasons: away.held, Msg: away.gone + "; " + nothing}
			}
			return refused(ReasonCardUnknown, "%s; %s", away.gone, nothing)
		}
		r.console.Err("%s", away.wanted)
		// the words of a panic of guardPrompt say that nothing was written, which is not true after the attempt
		if nothing == "" {
			err = guardMake("question to the person", away.ask)
		} else {
			err = guardPrompt(away.ask)
		}
		switch {
		case err == nil:
		case nothing == "":
			return ownErr(err, "%s was not done: %s", what, causeText(err))
		default:
			return r.answered(what, err)
		}
	}
}

// cardIsAway reports whether the error of a search by serial number says that the card was not found, and gives the ports that could not be read, or
// nil. Any other error is of a card that is there.
func cardIsAway(err error) (away bool, unread *CardUnreadPortsError) {
	if errors.As(err, &unread) {
		return true, unread
	}
	return errors.Is(err, openpgpapp.ErrWrongSerial) || errors.Is(err, rootcard.ErrNoCard) || errors.Is(err, rootcard.ErrWrongCard), nil
}

// cardThere reports whether the card of the serial number answers.
func cardThere(ctx context.Context, open func(context.Context, openpgpapp.Serial) (ManagementSession, error), serial string) bool {
	n, err := openpgpapp.ParseSerial(serial)
	if err != nil {
		return false
	}
	_, err = managementInfoOf(ctx, open, n)
	return err == nil
}

// managementKeyRefusal is the error of a management key that the card of the name did not prove. It has no counter of tries. source is where the key
// came from, wayOut what to do when the card has another key, and nothing what the run left untouched.
func managementKeyRefusal(name, source, wayOut, nothing string, err error) error {
	switch {
	case errors.Is(err, rootcard.ErrNoTouch):
		return &BackendError{Msg: "the root card " + name + " was not touched in time, or it does not have the management key of " + source + ", so the key " +
			"was not proven; no try of a counter was used; run apply again and touch the card when it blinks; " + nothing}
	case errors.Is(err, rootcard.ErrWrongKey):
		return &BackendError{Reasons: []string{ReasonSealedWrong}, Msg: "the root card " + name + " does not have the management key of " + source + "; " +
			"no try of a counter was used; " + wayOut + "; " + nothing}
	}
	return cardError(fmt.Errorf("the management key of the root card %s was not proven; %s: %w", name, nothing, err))
}
