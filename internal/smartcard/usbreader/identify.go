package usbreader

import (
	"errors"
	"fmt"

	"atoom.id/key/usbccid"

	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
)

var (
	// ErrNotSeen marks a [Plug] that no [Watch] told. No device was looked at.
	ErrNotSeen = errors.New("usbreader: no watch of the USB ports saw this card")
	// ErrAsked marks a card that was asked already since it was plugged in. It was not asked again.
	ErrAsked = errors.New("usbreader: the card at this USB port was asked already which one it is")
	// ErrReplaced marks a port that holds another device now than the one that was seen there. It was not asked.
	ErrReplaced = errors.New("usbreader: another device is at this USB port now")
	// ErrNotKnown marks a device that does not say which card it is in the way of a YubiKey 5.
	ErrNotKnown = errors.New("usbreader: the device at this USB port does not say which card it is")
)

// Identify asks the card that [Watch] told which one it is, and gives it free at once. The card gets the one read of
// [mgmtapp.Identify] and nothing else: no PIN, no change, no question to an application that holds keys. No other port is
// opened.
//
// A card is asked once for each time that it is plugged in, whatever it answers: a second call is [ErrAsked]. Only a
// card that got nothing can be asked later: one that another program holds ([ErrBusy]), and one that this user may not
// open ([ErrNoPermission]), which can also be so for a moment after the card was plugged in, until the system has given
// the right.
//
// The other answers are [mgmtapp.ErrNoSerial] for a card that gives no serial number, [ErrNotKnown] for a device that
// answers in another way, [ErrUnplugged] for a card that was pulled out before or during the read, [ErrReplaced] for a
// port where another device sits now, [ErrNoAnswer] and [ErrNotSeen]. After any error nothing is held, and the identity
// is the zero value. No error holds a serial number.
//
// The answer is of this Plug. It says nothing about the port after Watch told that the Plug left. A test never calls
// Identify, as it never calls [Open].
func Identify(p Plug) (mgmtapp.Identity, error) { return host().identify(p) }

func (s system) identify(p Plug) (mgmtapp.Identity, error) {
	if p.asked == nil || p.Port != p.seen.PortPath {
		return mgmtapp.Identity{}, ErrNotSeen
	}
	if p.asked.Load() {
		return mgmtapp.Identity{}, ErrAsked
	}
	r, err := s.claimSeen(p)
	if err != nil {
		return mgmtapp.Identity{}, err
	}
	// Two callers at once: the claim lets one in, and this stops the other when it comes after.
	if p.asked.Swap(true) {
		return mgmtapp.Identity{}, errors.Join(ErrAsked, r.Close())
	}
	id, err := mgmtapp.Identify(r, mgmtapp.Options{})
	var refused *mgmtapp.StatusError
	if errors.As(err, &refused) || errors.Is(err, mgmtapp.ErrUnexpectedData) {
		err = fmt.Errorf("%w: %w", ErrNotKnown, err)
	}
	return id, err
}

// claimSeen opens the reader of the device that was seen, and of no other.
func (s system) claimSeen(p Plug) (*reader, error) {
	found, err := s.discover(usbccid.Filter{PortPath: p.seen.PortPath})
	switch {
	case err != nil:
		return nil, translate(err)
	case len(found) == 0:
		return nil, fmt.Errorf("%w: %s", ErrUnplugged, p.Port)
	case len(found) != 1 || found[0] != p.seen:
		return nil, fmt.Errorf("%w: %s", ErrReplaced, p.Port)
	}
	r, err := s.openReader(p.seen)
	if errors.Is(err, usbccid.ErrWrongDevice) {
		err = fmt.Errorf("%w: %w", ErrReplaced, err)
	}
	return r, err
}
