package ceremony

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// This file is the check of the PIN of a root card after a mistyped one. It is no ceremony: it has no plan and no record, and
// it writes nothing into a bundle. The command line and the app both run it, with the same words.

// PINCheckTries is the least number of tries of the PIN at a check: a card with one try is sent no PIN.
const PINCheckTries = rootcard.CheckTries

// PINCheckCard is a root card that is open for the check of its PIN and for no other work: a [rootcard.Card].
type PINCheckCard interface {
	Look(ctx context.Context) (rootcard.State, error)
	CheckPIN(ctx context.Context, pin []byte) error
	Close() error
}

// PINCheckIn is what [CheckRootPIN] works with.
type PINCheckIn struct {
	// Card and Serial are the name and the serial number of the root card, from its card file.
	Card, Serial string
	// Row is a row of the bundle on the card. The PIN is that of the whole card, so any row of it does.
	Row int
	// Open opens the card with the serial number. nil is the driver on the USB devices of the machine.
	Open func(ctx context.Context, serial uint32, row int) (PINCheckCard, error)
	// Ask asks the person for the PIN, after the card said that it has tries for one. words are what they read before they
	// type, and tries what the card says is left. The PIN is wiped here.
	Ask func(ctx context.Context, words []string, tries int) ([]byte, error)
}

// PINCheckWords are what a person reads before they type the PIN, one sentence each. card is the name of the card as it is
// shown, and tries what the card says is left, at least [PINCheckTries].
func PINCheckWords(card string, tries int) []string {
	after := fmt.Sprintf("A wrong PIN leaves %d, and ritueel then stops with this card.", tries-1)
	if tries > PINCheckTries {
		after = fmt.Sprintf("A wrong PIN leaves %d.", tries-1)
	}
	return []string{
		fmt.Sprintf("This is the PIN of the root card %s. It is sent to the card once, and nothing else is done.", card),
		fmt.Sprintf("%d tries are left. Look at your note first.", tries),
		after,
	}
}

const (
	pinCheckNothing = "no PIN was sent"
	pinCheckTool    = "if you are sure of the PIN, use it once with the tool of the maker of the card (ykman), which gives the tries back"
)

func defaultPINCheckCard(ctx context.Context, serial uint32, row int) (PINCheckCard, error) {
	c, err := rootcard.Open(ctx, rootcard.Options{Serial: serial, Row: row, Job: rootcard.JobCheckPIN})
	if err != nil {
		return nil, err // not c: a nil *Card in an interface is not nil
	}
	return c, nil
}

// pinCheckRemains says what a card with fewer than [PINCheckTries] tries still has.
func pinCheckRemains(name string, left int) string {
	switch left {
	case 1:
		return "one try left. Stop and look up the PIN of the root card " + name + " before you type again. ritueel sends no PIN to it any more. Its keys are still on it; " + pinCheckTool
	case 0:
		return pinLockedWords(name)
	}
	return "the root card " + name + " does not say how many tries of its PIN are left, so ritueel sends it no PIN"
}

// capital is the text of this file with a first letter that begins a sentence.
func capital(text string) string { return strings.ToUpper(text[:1]) + text[1:] }

// triesReason is the reason of a root card with too few tries of its PIN: a card with none is locked.
func triesReason(left int) string {
	if left == 0 {
		return ReasonPINLocked
	}
	return ReasonPINTriesLow
}

// CheckRootPIN opens the root card, asks for its PIN and has the card check it, once. It returns how many tries the card
// said were left before. A refusal is a [*RefusedError] or a [*BackendError], and what Ask returns is returned as it is.
func CheckRootPIN(ctx context.Context, in PINCheckIn) (int, error) {
	name := jsonset.EscapeExact(in.Card)
	serial, err := openpgpapp.ParseSerial(in.Serial)
	if err != nil {
		return -1, ownErr(err, "the serial number of the card %s is not one of a card; %s", name, pinCheckNothing)
	}
	open := in.Open
	if open == nil {
		open = defaultPINCheckCard
	}
	var card PINCheckCard
	if err := guardCard(func() (e error) { card, e = open(ctx, uint32(serial), in.Row); return e }); err != nil {
		return -1, rootCardOpenError(name, in.Serial, err, pinCheckNothing)
	}
	if isNilValue(card) {
		return -1, ownf("the root card %s was not opened; %s", name, pinCheckNothing)
	}
	defer func() { _ = guardCard(card.Close) }()
	var st rootcard.State
	if err := guardCard(func() (e error) { st, e = card.Look(ctx); return e }); err != nil {
		return -1, rootCardOpenError(name, in.Serial, err, pinCheckNothing)
	}
	left := st.PIN.TriesLeft
	switch {
	case st.Serial != uint32(serial):
		return -1, rootCardOpenError(name, in.Serial, rootcard.ErrWrongCard, pinCheckNothing)
	case left < PINCheckTries:
		return left, &BackendError{Reasons: []string{triesReason(left)}, Msg: pinCheckRemains(name, left) + "; " + pinCheckNothing}
	}
	pin, err := in.Ask(ctx, PINCheckWords(name, left), left)
	defer clear(pin)
	if err != nil {
		return left, err
	}
	if err := guardCard(func() error { return card.CheckPIN(ctx, pin) }); err != nil {
		return left, pinCheckRefusal(name, in.Serial, err)
	}
	return left, nil
}

// rootCardOpenError is the error of a card that could not be opened or read, in the check and in the unlock of a PIN.
// nothing says what was not done.
func rootCardOpenError(name, serial string, err error, nothing string) error {
	if errors.Is(err, rootcard.ErrNoCard) || errors.Is(err, rootcard.ErrWrongCard) {
		return &RefusedError{Reasons: []string{ReasonCardUnknown}, Msg: "the root card " + name + ", serial " + jsonset.EscapeExact(serial) +
			", was not found: plug it in and try again; " + nothing}
	}
	return rootCardRefusal(name, serial, err, nothing)
}

// pinCheckRefusal is the error of a PIN that the card did not take or was not given.
func pinCheckRefusal(name, serial string, err error) error {
	backend := func(reason, msg string) error { return &BackendError{Reasons: []string{reason}, Msg: msg} }
	var refusal *rootcard.Error
	switch {
	case errors.Is(err, rootcard.ErrFactoryPIN):
		return backend(ReasonPINDefault, "the factory PIN was typed for "+name+", and it is never sent; "+pinCheckNothing)
	case errors.Is(err, rootcard.ErrPINLength):
		return backend(ReasonWrongPIN, "the PIN of a root card has 6 to 8 characters; "+pinCheckNothing+", so no try is spent")
	case errors.Is(err, rootcard.ErrWrongCard):
		return rootCardOpenError(name, serial, err, pinCheckNothing)
	case errors.As(err, &refusal) && errors.Is(err, rootcard.ErrCheckTries):
		return backend(triesReason(refusal.TriesLeft), pinCheckRemains(name, refusal.TriesLeft)+"; "+pinCheckNothing)
	case errors.As(err, &refusal) && rootcard.WrongSecret(err):
		said := "the root card " + name + " did not take the PIN, and one try was used. "
		switch {
		case refusal.TriesLeft >= PINCheckTries:
			return backend(ReasonWrongPIN, fmt.Sprintf("%sTries left: %d. ritueel did not send the PIN again", said, refusal.TriesLeft))
		case refusal.TriesLeft == 0:
			return backend(ReasonPINLocked, said+capital(pinCheckRemains(name, 0)))
		case refusal.TriesLeft > 0:
			return backend(ReasonWrongPIN, said+capital(pinCheckRemains(name, refusal.TriesLeft)))
		}
		return backend(ReasonWrongPIN, said+"The card does not say how many tries are left")
	case errors.As(err, &refusal) && refusal.TryMayBeSpent:
		return cardError(fmt.Errorf("the PIN of the root card %s was not checked: a try may have been used, and it is not known whether the PIN is right: %w", name, err))
	}
	return cardError(fmt.Errorf("the PIN of the root card %s was not checked: %w", name, err))
}
