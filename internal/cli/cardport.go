package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/prompt"
	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/usbreader"
)

// The reason codes of the choice of a card (docs/reference/cards.md, "What is checked on a card").
const (
	reasonCardHeld    = "card-held"
	reasonCardUnknown = "card-unknown"
)

// CardPorts is the form of [usbreader.List]: the USB ports that hold a card. It opens nothing.
type CardPorts func() ([]string, error)

// CardOpener is the form of [usbreader.Open].
type CardOpener func(usbreader.Choice, openpgpapp.Options) (*openpgpapp.Session, error)

// cardOpening returns the way to open the day-to-day card of a ceremony (record 0008, rule 18). port is the value of
// --card-port, or "" when the flag is absent.
//
// The function that it returns lists the ports first and opens at most one of them: the named one, which must be in the
// list, or the only one there is. No card, several cards with no port named, and a port with no card are usage errors,
// and nothing is opened then. A card that another program holds is a [BackendRefusal]; ritueel does not end that
// program. A card with another serial number than the one asked for is a [Refusal] that names the wanted card, by
// name and serial number, and never the number of the card that was found. name gives the wanted card's name in the
// bundle when it is needed, or "" when the plan names none; it may be nil.
func cardOpening(port string, list CardPorts, open CardOpener, name func() string) func(context.Context, openpgpapp.Serial) (daycard.Session, error) {
	return func(ctx context.Context, serial openpgpapp.Serial) (daycard.Session, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ports, err := list()
		if err != nil {
			return nil, fmt.Errorf("the connected cards could not be listed: %w", err)
		}
		chosen, err := choosePort(port, ports)
		if err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s, err := open(usbreader.Choice{Port: chosen, Serial: serial.String()}, openpgpapp.Options{})
		switch {
		case errors.Is(err, usbreader.ErrBusy):
			return nil, BackendRefusal{Reasons: []string{reasonCardHeld}, Msg: "another program holds the card at USB port " +
				chosen + ", such as scdaemon of GnuPG or a PC/SC service; to let go of it, run `gpgconf --kill scdaemon` " +
				"or end that service, then run this command again (ritueel does not do that for you)"}
		case errors.Is(err, openpgpapp.ErrWrongSerial):
			// The error of the layer holds both serial numbers, so none of its text is taken over.
			wanted := "the card"
			if name != nil {
				if n := name(); n != "" {
					wanted += " " + jsonset.EscapeExact(n)
				}
			}
			return nil, Refusal{Reasons: []string{reasonCardUnknown}, Msg: "the card at USB port " + chosen +
				" is not the card that this ceremony is for. Put in " + wanted + ", serial " + jsonset.EscapeExact(serial.String()) +
				". The card at the port was only asked which card it is: no PIN of it was asked, and none was sent to it"}
		case err != nil:
			return nil, fmt.Errorf("the card at USB port %s could not be opened: %w", chosen, err)
		}
		return s, nil
	}
}

// choosePort returns the one port to open, or why there is none.
func choosePort(named string, ports []string) (string, error) {
	switch {
	case named != "" && slices.Contains(ports, named):
		return named, nil
	case named != "" && len(ports) == 0:
		return "", UsageError{Msg: fmt.Sprintf("no card at USB port %+q: no card is connected", named)}
	case named != "":
		return "", UsageError{Msg: fmt.Sprintf("no card at USB port %+q: %s", named, connectedAt(ports))}
	case len(ports) == 0:
		return "", UsageError{Msg: "no card is connected: plug in the day-to-day card and run this command again"}
	case len(ports) > 1:
		return "", UsageError{Msg: connectedAt(ports) + "; name one with `--card-port PORT` (none was opened)"}
	}
	return ports[0], nil
}

// dayCard is the way to the day-to-day card of a run, at the port of --card-port.
func dayCard(r *applyRun) func(context.Context, openpgpapp.Serial) (daycard.Session, error) {
	return cardOpening(r.c.FlagString(flagCardPort), r.c.Env.CardPorts, r.c.Env.CardOpener, plannedCard(r.k))
}

// plannedCard is the name of the card file of the one day-to-day card that the plan of k opens: the card of a set-up, of
// a load, or the one that makes keys. It is read when the card is opened, since a direct apply makes its plan late.
func plannedCard(k *next.Ceremony) func() string {
	return func() string {
		switch p := k.Plan(); {
		case p == nil:
		case p.CardSetup != nil:
			return p.CardSetup.Card
		case p.CardLoad != nil:
			return p.CardLoad.Card
		case p.Bindings != nil:
			if i := slices.IndexFunc(p.Bindings.Subkeys, func(s ceremony.PlanSubkey) bool { return s.Fingerprint == "" }); i >= 0 {
				return p.Bindings.Subkeys[i].Card
			}
		}
		return ""
	}
}

// pinTries is how often a person may type a PIN before the run gives up.
const pinTries = 3

// cardUserPIN returns the way to ask for the user PIN of the card at the terminal of src. After a PIN of a length or with a character that no card takes,
// the person types it again, at most [pinTries] times in all; no PIN was sent to the card then. Every other error is returned at once, and a PIN that
// the card refuses is never asked for again, since this function is called once.
func cardUserPIN(src *prompt.Source, console *ceremony.Console) func(context.Context, string, string, bool) (apdu.Secret, error) {
	return func(ctx context.Context, card, serial string, rootCard bool) (apdu.Secret, error) {
		for i := 1; ; i++ {
			pin, err := src.CardUserPIN(ctx, jsonset.EscapeExact(card), jsonset.EscapeExact(serial), rootCard)
			if i >= pinTries || !errors.Is(err, prompt.ErrPINLength) && !errors.Is(err, prompt.ErrPINCharacter) {
				return pin, err
			}
			left := "two more times"
			if pinTries-i == 1 {
				left = "once more"
			}
			console.Err("%s; no PIN was sent to the card; you can type it %s", strings.TrimPrefix(err.Error(), "prompt: "), left)
		}
	}
}

// connectedAt says where the connected cards are. It is given at least one port.
func connectedAt(ports []string) string {
	if len(ports) == 1 {
		return "one card is connected, at USB port " + ports[0]
	}
	return fmt.Sprintf("%d cards are connected, at USB ports %s", len(ports), strings.Join(ports, ", "))
}
