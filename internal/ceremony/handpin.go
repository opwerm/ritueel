package ceremony

import (
	"context"
	"errors"

	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the test and the change of a PIN or a PUK of a card by hand, for the app: it opens no root card for such work
// itself. The rules are those of package rootcard.

// HandPINCard is a card that is open for one act by hand on its PIN or PUK: a [rootcard.Card].
type HandPINCard interface {
	Look(ctx context.Context) (rootcard.State, error)
	TestPINByHand(ctx context.Context, memory *rootcard.PINMemory, alone rootcard.PINAlone, pin []byte) (rootcard.PINReport, error)
	TestPUKByHand(ctx context.Context, memory *rootcard.PINMemory, alone rootcard.PINAlone, puk []byte) (rootcard.PINReport, error)
	ChangePINByHand(ctx context.Context, memory *rootcard.PINMemory, alone rootcard.PINAlone, current, replacement []byte) (rootcard.PINReport, error)
	ChangePUKByHand(ctx context.Context, memory *rootcard.PINMemory, alone rootcard.PINAlone, current, replacement []byte, said rootcard.NotKept) (rootcard.PINReport, error)
	Close() error
}

// HandPINOpen opens the card with the serial number for one job. nil is the driver on the USB devices of the machine.
type HandPINOpen func(ctx context.Context, serial uint32, job rootcard.Job) (HandPINCard, error)

var errNoHandCard = errors.New("ceremony: the card was not opened")

func openHandPIN(ctx context.Context, open HandPINOpen, serial uint32, job rootcard.Job) (card HandPINCard, err error) {
	if open == nil {
		open = func(ctx context.Context, serial uint32, job rootcard.Job) (HandPINCard, error) {
			c, err := rootcard.Open(ctx, rootcard.Options{Serial: serial, Row: wanted.FirstBundleRow, Job: job})
			if err != nil {
				return nil, err // not c: a nil *Card in an interface is not nil
			}
			return c, nil
		}
	}
	err = guardCard(func() (e error) { card, e = open(ctx, serial, job); return e })
	if err == nil && isNilValue(card) {
		err = errNoHandCard
	}
	return card, err
}

// LookHandPIN reads what the card says of its PIN, PUK and management key. No try is used.
func LookHandPIN(ctx context.Context, open HandPINOpen, serial uint32) (st rootcard.State, err error) {
	card, err := openHandPIN(ctx, open, serial, rootcard.JobTestPIN)
	if err != nil {
		return st, err
	}
	defer func() { _ = guardCard(card.Close) }()
	err = guardCard(func() (e error) { st, e = card.Look(ctx); return e })
	return st, err
}

// HandPINIn is one act of [HandPIN].
type HandPINIn struct {
	Serial uint32
	// PUK is an act on the PUK, and not on the PIN. Change gives the card New in place of Current, and without it Current is
	// tested only.
	PUK, Change bool
	// NotKept is the caller's word, from what it knows of the list and the folders, that no sealed file keeps the PUK of
	// this card. An act on the PUK is refused without it: the zero value is the word of nobody.
	NotKept rootcard.NotKept
	Alone   rootcard.PINAlone
	Memory  *rootcard.PINMemory
	Open    HandPINOpen
	// Current and New are the caller's, who wipes them. An empty Current is the factory value of a card that says that it has it.
	Current, New []byte
}

// HandPIN opens the card and does the act, once. The error is one of the opening or of package rootcard.
func HandPIN(ctx context.Context, in HandPINIn) (report rootcard.PINReport, err error) {
	// nothing is sent until the card is open
	report = rootcard.PINReport{Before: -1, After: -1, Outcome: rootcard.Unchanged}
	if in.PUK && !in.NotKept.Covers(in.Serial) {
		return report, rootcard.ErrKept
	}
	job := rootcard.JobTestPIN
	switch {
	case in.PUK && in.Change:
		job = rootcard.JobChangePUK
	case in.PUK:
		job = rootcard.JobTestPUK
	case in.Change:
		job = rootcard.JobChangePIN
	}
	card, err := openHandPIN(ctx, in.Open, in.Serial, job)
	if err != nil {
		return report, err
	}
	defer func() { _ = guardCard(card.Close) }()
	returned := false
	err = guardCard(func() (e error) {
		var r rootcard.PINReport
		switch {
		case in.PUK && in.Change:
			r, e = card.ChangePUKByHand(ctx, in.Memory, in.Alone, in.Current, in.New, in.NotKept)
		case in.PUK:
			r, e = card.TestPUKByHand(ctx, in.Memory, in.Alone, in.Current)
		case in.Change:
			r, e = card.ChangePINByHand(ctx, in.Memory, in.Alone, in.Current, in.New)
		default:
			r, e = card.TestPINByHand(ctx, in.Memory, in.Alone, in.Current)
		}
		report, returned = r, true
		return e
	})
	if !returned { // a panic: nobody knows how far it came
		report.Outcome, report.TakeOut = rootcard.Unknown, true
	}
	return report, err
}
