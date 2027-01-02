// Package cardtouch makes cards blink over their passkey side and says which one a person touched. It uses
// atoom.id/key/usbhid: the selection of CTAP 2, which needs no PIN and writes nothing. No WINK is sent, and nothing else.
//
// A touch here is only a choice. No yes, no PIN and no write follows from it.
//
// A card is found by the place of its smart card side (port, bus and device number), and is used only when its passkey side
// says the serial number of the smart card side.
//
// A test never reaches a device: the sides of a test are simulated keys, and [Host] panics in a test.
package cardtouch

import (
	"context"
	"errors"
	"io/fs"
	"testing"

	"atoom.id/key/usbhid"
	"atoom.id/key/usbhid/ctaphid"
)

// At is the place of a card, as its smart card side was found.
type At struct {
	Port         string
	Bus, Address int
}

// Card is a card that is asked to blink: where it is, and the serial number that its smart card side said.
type Card struct {
	At     At
	Serial uint32
}

// Side opens the passkey side of the card at a place. It sends nothing. The clock is nil for the real one.
type Side interface {
	Open(at At) (*usbhid.Device, ctaphid.Clock, error)
}

// State is what is known of one card.
type State int

// The states.
const (
	// Waited is a card that blinked and was not touched.
	Waited State = iota
	// Waiting is a card that blinks now.
	Waiting
	// Touched is a card that the person touched.
	Touched
	// Cannot is a card that cannot blink: it has no passkey side that is on, or it does not say the serial number of the
	// card that was asked for.
	Cannot
	// NoAccess is a card whose passkey side this user may not open.
	NoAccess
	// Busy is a card that another program uses.
	Busy
	// Stuck is a card that may still wait for a touch and no longer hears: it must be taken out.
	Stuck
)

// errNotThere is a card of which no passkey side was found at its place, or another one.
var errNotThere = errors.New("cardtouch: no passkey side of this card")

// Blink makes the cards blink until one is touched or ctx ends, and gives the state of each. ctx needs a deadline. tell, which
// may be nil, hears while it runs that a card blinks or that it cannot; the calls come one at a time. Blink returns only when
// every request was ended and every device is closed. A nil side is the computer.
func Blink(ctx context.Context, side Side, cards []Card, tell func(i int, s State)) []State {
	if side == nil {
		side = Host()
	}
	if tell == nil {
		tell = func(int, State) {}
	}
	out := make([]State, len(cards))
	var keys []*ctaphid.Key
	var at []int // the card of each key
	defer func() {
		for _, k := range keys {
			_ = k.Close()
		}
	}()
	for i, c := range cards {
		key, err := open(ctx, side, c)
		if err != nil {
			out[i] = stateOf(err)
			if out[i] != Waited {
				tell(i, out[i])
			}
			continue
		}
		keys, at = append(keys, key), append(at, i)
	}
	if len(keys) == 0 || ctx.Err() != nil {
		return out
	}
	selection, err := ctaphid.SelectOne(ctx, func(j int, err error) {
		s := Waiting
		if err != nil {
			s = stateOf(err)
		}
		if s != Waited {
			tell(at[j], s)
		}
	}, keys...)
	for j, i := range at {
		switch {
		case err != nil:
			out[i] = Cannot
		default:
			out[i] = stateOf(selection.Errs[j])
		}
	}
	return out
}

// open opens the passkey side of a card and checks that it is the same card.
func open(ctx context.Context, side Side, c Card) (*ctaphid.Key, error) {
	device, clock, err := side.Open(c.At)
	if err != nil {
		return nil, err
	}
	key, err := ctaphid.Open(ctx, device, ctaphid.Options{Allow: []ctaphid.Command{ctaphid.CommandSelection}, Clock: clock})
	if err != nil {
		_ = device.Close()
		return nil, err
	}
	serial, err := key.Serial(ctx)
	if err == nil && (serial != c.Serial || c.Serial == 0) {
		err = errNotThere
	}
	if err != nil {
		_ = key.Close()
		return nil, err
	}
	return key, nil
}

// stateOf is the state of a card whose request ended with err. nil is a touch.
func stateOf(err error) State {
	switch {
	case err == nil:
		return Touched
	case errors.Is(err, ctaphid.ErrStillWaiting), errors.Is(err, ctaphid.ErrAnswerLost):
		return Stuck
	case errors.Is(err, usbhid.ErrBusyElsewhere):
		return Busy
	case errors.Is(err, fs.ErrPermission):
		return NoAccess
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return Waited
	}
	return Cannot
}

// Host is the passkey side of the cards of this computer. A test never calls its Open: it panics there.
func Host() Side { return host{} }

type host struct{}

func (host) Open(at At) (*usbhid.Device, ctaphid.Clock, error) {
	if testing.Testing() {
		panic("cardtouch: a test would reach the devices of the computer")
	}
	return tree{sys: usbhid.DefaultSysfsDir, dev: usbhid.DefaultDevDir}.Open(at)
}

// vendorYubico is the USB vendor of the cards.
const vendorYubico = 0x1050

// tree is a sysfs tree of USB devices and the directory of their nodes.
type tree struct{ sys, dev string }

func (t tree) Open(at At) (*usbhid.Device, ctaphid.Clock, error) {
	if at.Port == "" {
		return nil, nil, errNotThere
	}
	found, err := usbhid.Discover(t.sys, t.dev, usbhid.Filter{VendorID: vendorYubico, PortPath: at.Port, Bus: at.Bus, Address: at.Address})
	if err != nil {
		return nil, nil, err
	}
	if len(found) != 1 {
		return nil, nil, errNotThere
	}
	d, err := found[0].Open()
	if err != nil {
		return nil, nil, err // not d: a nil *Device stays nil
	}
	return d, nil, nil
}
