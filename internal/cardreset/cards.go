package cardreset

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"ritueel.id/ritueel/internal/cardfacts"
	"ritueel.id/ritueel/internal/cardview"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/pivread"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/usbreader"
)

// Serial is the serial number of a card in a form that no text shows. Make it with [SerialOf]. The zero value is no card.
type Serial struct {
	n *uint32 // behind a pointer, so that a copy in another struct prints an address and no more
}

// SerialOf is the serial number n.
func SerialOf(n uint32) Serial { return Serial{&n} }

// Format prints a fixed text for every verb.
func (Serial) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("cardreset.Serial" + notShown)) }

func (s Serial) number() uint32 {
	if s.n == nil {
		return 0
	}
	return *s.n
}

// Doubles are what a test puts in the place of the cards of this computer ([ForTest]). A nil member is the real one.
type Doubles struct {
	// ReadPIV is in the place of [pivread.Read].
	ReadPIV func(ctx context.Context, serial uint32) (pivread.Reading, error)
	// OpenGPG claims the card at the port alone, as mgmtapp.OpenForReset does.
	OpenGPG func(port string, serial uint32) (mgmtapp.Info, daycard.ResetSession, error)
	// ReadFacts is in the place of [cardfacts.Read].
	ReadFacts func(ctx context.Context, home, settings string, card cardview.Card) cardfacts.Result
}

func (o Options) readPIV(ctx context.Context) (pivread.Reading, error) {
	if o.doubles.ReadPIV != nil {
		return o.doubles.ReadPIV(ctx, o.Serial.number())
	}
	return pivread.Read(ctx, o.Serial.number())
}

func (o Options) openGPG() (mgmtapp.Info, daycard.ResetSession, error) {
	if o.doubles.OpenGPG != nil {
		return o.doubles.OpenGPG(o.Port, o.Serial.number())
	}
	return openUSB(o.Port, o.Serial.number())
}

func (o Options) readFacts(ctx context.Context, card cardview.Card) cardfacts.Result {
	if o.doubles.ReadFacts != nil {
		return o.doubles.ReadFacts(ctx, o.Home, o.Settings, card)
	}
	return cardfacts.Read(ctx, o.Home, o.Settings, card)
}

// openUSB claims a real card of this computer alone. With an error nothing is held.
func openUSB(port string, serial uint32) (mgmtapp.Info, daycard.ResetSession, error) {
	if testing.Testing() {
		return mgmtapp.Info{}, nil, errTest
	}
	choice := usbreader.Choice{Port: port, Serial: openpgpapp.Serial(serial).String()}
	info, s, err := usbreader.OpenForReset(choice, openpgpapp.Options{})
	if err != nil {
		return info, nil, err // not s: a nil *ResetSession in the interface is not a nil interface
	}
	return info, s, nil
}

// errTest stops a test binary from reaching a card of the machine that runs it.
var errTest = errors.New("cardreset: a test does not open the USB devices of the machine")
