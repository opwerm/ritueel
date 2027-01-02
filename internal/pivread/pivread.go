// Package pivread reads the PIV part of one card for three users: the page of a card, the test of a PIN, and the emptying of
// a part (record 0037). A wrong answer here hides a key in use from them, so it has one call, [Read], and holds to this:
//
//   - Each call reads the card itself. Nothing is kept from an earlier one.
//   - It finds the card by its serial number, claims it alone, and lets go of it before it returns, also after an error or a
//     panic.
//   - It sends reads only. The package rootcard has the list of them, as the rule of the job that it opens the card for, and
//     what this package holds of an open card has no method for a PIN, a PUK, the management key or a write.
//   - There is no reading by half. An error comes with the zero value, which [Reading.Whole] calls no reading.
//   - No error and no printed value holds a serial number.
//
// It writes nothing, and it judges nothing: package cardview does.
package pivread

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"ritueel.id/ritueel/internal/cardview"
	evidencepiv "ritueel.id/ritueel/internal/handoff/evidence/piv"
	"ritueel.id/ritueel/internal/rootcard"
)

var (
	// ErrNoCard is for a card that is not there. One that another program holds is [ErrNotRead].
	ErrNoCard = errors.New("pivread: no card with the serial number was found")
	// ErrOldCard is for a card whose firmware is below 5.7.4.
	ErrOldCard = errors.New("pivread: the firmware of the card is too old")
	// ErrNotRead is for every other failure, another card than the one that was asked for among them. The cause is left out,
	// because the texts of the layers below can hold a serial number.
	ErrNotRead = errors.New("pivread: the PIV part of the card could not be read")
)

// Reading is the PIV part of one card, as the card gave it in one call of [Read]. Its zero value is no reading.
type Reading struct {
	is *content
}

// content is behind a pointer, and the serial number in it behind another one: fmt calls no method of a value that lies in
// a member of a struct that is not exported, and with %s it follows the first pointer there.
type content struct {
	serial *uint32
	places []cardview.Place
}

// Format prints a fixed text for every verb.
func (Reading) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("pivread.Reading(not shown)")) }

// Serial is the serial number that the card itself said while it was read, 0 for the zero value.
func (r Reading) Serial() uint32 {
	if r.is == nil {
		return 0
	}
	return *r.is.serial
}

// Places are the 24 key places ([cardview.PIVPlaces]), nil for the zero value. A place says "no key" only when the card said
// so. A key whose public half could not be read is there without it.
func (r Reading) Places() []cardview.Place {
	if r.is == nil {
		return nil
	}
	out := slices.Clone(r.is.places)
	for i := range out {
		out[i].Public = slices.Clone(out[i].Public)
		out[i].Fingerprint = slices.Clone(out[i].Fingerprint)
	}
	return out
}

// Whole reports whether a card said its serial number and each of the 24 places is there once. What [Read] gives without an
// error is whole.
func (r Reading) Whole() bool {
	if r.Serial() == 0 {
		return false
	}
	ids := evidencepiv.Slots()
	for _, p := range r.is.places {
		i := slices.Index(ids, p.ID)
		if i < 0 {
			return false
		}
		ids = slices.Delete(ids, i, i+1)
	}
	return len(ids) == 0
}

// Read reads the PIV part of the card with the serial number. The error is [ErrNoCard], [ErrOldCard], [ErrNotRead], or that
// of ctx when it ended.
func Read(ctx context.Context, serial uint32) (Reading, error) { return read(ctx, serial, open) }

// session is all that this package can do with an open card.
type session interface {
	Look(ctx context.Context) (rootcard.State, error)
	Close() error
}

// open claims a card for the job whose rule allows reads alone. The row says nothing here: that job takes any card.
func open(ctx context.Context, serial uint32) (session, error) {
	c, err := rootcard.Open(ctx, rootcard.Options{Serial: serial, Row: 2, Job: rootcard.JobTestPIN})
	if err != nil {
		return nil, err // not c: a nil *Card in the interface is not a nil interface
	}
	return c, nil
}

func read(ctx context.Context, serial uint32, open func(context.Context, uint32) (session, error)) (out Reading, err error) {
	defer func() {
		if err != nil {
			out, err = Reading{}, plain(ctx, err)
		}
	}()
	if err := ctx.Err(); err != nil {
		return Reading{}, err
	}
	card, err := open(ctx, serial)
	if err != nil {
		return Reading{}, err
	}
	defer func() {
		// A card that was not given back is not free for the next one, so the reading does not count then.
		if closing := card.Close(); err == nil {
			err = closing
		}
	}()
	state, err := card.Look(ctx)
	if err != nil {
		return Reading{}, err
	}
	out = Reading{is: &content{serial: &state.Serial, places: cardview.PIVPlaces(state)}}
	if state.Serial != serial || !out.Whole() {
		return Reading{}, ErrNotRead
	}
	return out, nil
}

// plain is the error of this package for one of a lower layer.
func plain(ctx context.Context, err error) error {
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.Is(err, rootcard.ErrNoCard):
		return ErrNoCard
	case errors.Is(err, rootcard.ErrFirmware):
		return ErrOldCard
	}
	return ErrNotRead
}
