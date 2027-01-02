package cardreset

import (
	"errors"
	"testing"

	"ritueel.id/ritueel/internal/cardview"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/usbreader"
)

// PIVReading is the PIV part of a card, as [Options.ReadPIV] gives it. This package never opens that part: only the
// packages that work with root cards may.
type PIVReading struct {
	// Serial is the serial number that the card itself gave in this reading, never the one that was asked for.
	Serial uint32
	// Places are all its 24 key places ([cardview.PIVPlaces]). One that is missing refuses the card.
	Places []cardview.Place
}

var (
	// ErrNoCard is the error of [Options.ReadPIV] when no card with the serial number is there.
	ErrNoCard = errors.New("cardreset: no card with the serial number was found")
	// ErrOldCard is the error of [Options.ReadPIV] for a card whose firmware is too old for ritueel.
	ErrOldCard = errors.New("cardreset: the firmware of the card is too old")
)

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
