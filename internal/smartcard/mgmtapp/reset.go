package mgmtapp

import (
	"errors"

	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// ErrNoOpenPGP marks a card whose OpenPGP application is not there, or is switched off in the device configuration. That
// is another state than an application that was terminated.
var ErrNoOpenPGP = errors.New("mgmtapp: the card has no OpenPGP application that is enabled over USB")

// kept is a transport that a session gives back without losing it: the next session on the same card uses it.
type kept struct{ openpgpapp.Transport }

func (kept) Close() error { return nil }

// OpenForReset opens one card for a reset of its OpenPGP application, and returns what the management application says
// about the card. Both applications are asked through the one transport, which is held from before the first question
// until the session is closed. So no other program and no other card comes between the two, and the serial number of the
// one counts for the other: an OpenPGP application that is switched off cannot say its own.
//
// This package resets nothing: it reads only, and [openpgpapp.OpenReset] makes the session. What the device information
// forbids is not judged here; the caller does that before the first command that changes the card. A card without the
// application is [ErrNoOpenPGP]. The device information is returned with an error too, once it was read.
//
// OpenForReset owns the transport: with an error it has closed it.
func OpenForReset(t openpgpapp.Transport, want openpgpapp.Serial, o openpgpapp.Options) (Info, *openpgpapp.ResetSession, error) {
	if t == nil {
		return Info{}, nil, ErrNoTransport
	}
	fail := func(i Info, err error) (Info, *openpgpapp.ResetSession, error) {
		// The cause is what the caller reads; a failed close adds nothing that they can act on.
		_ = t.Close()
		return i, nil, err
	}
	s, err := Open(kept{t}, want, Options{Budget: o.Budget, ReadOnly: true})
	if err != nil {
		return fail(Info{}, err)
	}
	info := s.Opened()
	if err := s.Close(); err != nil { // the card loses its power here and stays held
		return fail(info, err)
	}
	if info.USB.Supported&info.USB.Enabled&AppOpenPGP == 0 {
		return fail(info, ErrNoOpenPGP)
	}
	r, err := openpgpapp.OpenReset(t, want, info.Serial, o)
	return info, r, err
}
