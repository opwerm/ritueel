// Package rootcardtest is TEST-ONLY support: a simulated root card for the tests of the code that uses package
// rootcard. The driver of atoom runs over a model of the card (package yubikeytest). No device of the machine is
// opened. No program imports this package, and a program that links it panics at its start (guard.go).
//
// [New] makes a card. [Card.Options] gives the options with which rootcard.Open opens it, and each Open is a new run
// of the driver. PullBefore and PullAfter cut the connection at a chosen command, and Insert puts the card back.
//
// The attestation certificate of the simulated card has no path length, and ritueel's check asks for one of 0. So
// what the card states of a new key is signed again by a maker of package attesttest, and the check is held to
// that maker.
package rootcardtest

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"atoom.id/key/pivattest/pivtest"
	"atoom.id/key/purpose"
	"atoom.id/key/yubikey"
	"atoom.id/key/yubikey/yubikeytest"

	"ritueel.id/ritueel/internal/handoff/evidence/attest"
	"ritueel.id/ritueel/internal/handoff/evidence/attesttest"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/rootcard"
)

// Point is the N-th command of a kind, where the connection is cut.
type Point = yubikeytest.Point

// Command is a command to the card.
type Command = yubikeytest.Command

// The commands of the calls of package rootcard. A certificate is sent as more than one PutData.
const (
	AnyCommand       = yubikeytest.AnyCommand
	Verify           = yubikeytest.Verify           // Unlock
	ChangeReference  = yubikeytest.ChangeReference  // ChangePUK and ProvePUK
	GenerateKey      = yubikeytest.GenerateKey      // MakeKey
	Authenticate     = yubikeytest.Authenticate     // the management key, and a signature
	PutData          = yubikeytest.PutData          // WritePlaceholder
	DeleteKey        = yubikeytest.DeleteKey        // DeleteHalfBorn
	SetManagementKey = yubikeytest.SetManagementKey // ChangeManagementKey
)

// Serial is the serial number of a card when the options give none.
const Serial = 7654321

// missedTouch is how long a card waits for a touch before it refuses.
const missedTouch = 15 * time.Second

// Options are the card as it is at the start. The zero value is a new card for row 2: every secret is the factory
// value.
type Options struct {
	Serial uint32 // 0: Serial
	Row    int    // 0: 2
	// PIN and PUK are the values of the card. Empty: the factory value.
	PIN, PUK string
	// ManagementKey is 24 bytes. Nil: the factory key.
	ManagementKey      []byte
	ManagementKeyTouch bool
}

// Card is one simulated root card. The methods of the simulation are those of package yubikeytest: PullBefore,
// PullAfter, Insert, Received, State, PINIs, PUKIs and ManagementKeyIs. It is for one test.
type Card struct {
	*yubikeytest.Sim
	t      testing.TB
	serial uint32
	row    int
	maker  *attesttest.Maker
	allow  func(context.Context, yubikey.CardCall) error
	waited time.Duration // what the clock of package rootcard is ahead of the machine's
	step   time.Duration // what that clock gains at each reading
}

// New makes a card. The driver over it is closed at the end of the test.
func New(t testing.TB, o Options) *Card {
	t.Helper()
	if o.Serial == 0 {
		o.Serial = Serial
	}
	if o.Row == 0 {
		o.Row = 2
	}
	decl, err := port.CardPurpose(o.Row)
	if err != nil {
		t.Fatalf("rootcardtest: %v", err)
	}
	c := &Card{t: t, serial: o.Serial, row: o.Row}
	c.Sim = yubikeytest.New(t, yubikeytest.Options{
		Card: pivtest.Options{PIN: o.PIN, PUK: o.PUK, ManagementKey: o.ManagementKey, ManagementKeyTouch: o.ManagementKeyTouch},
		Service: &yubikey.Options{
			Serial: o.Serial, Purposes: []purpose.Declaration{decl}, Logger: slog.New(slog.DiscardHandler),
			Card: &yubikey.CardOptions{StartWithRefusedKeys: true,
				Allow: func(ctx context.Context, call yubikey.CardCall) error { return c.allow(ctx, call) }},
		},
	})
	c.maker = attesttest.NewMaker(t, attesttest.MakerOptions{TokenECDSA: true, Now: time.Now()})
	return c
}

// Options are those with which rootcard.Open opens the card for a job. A card that is pulled out is not found.
func (c *Card) Options(job rootcard.Job) rootcard.Options {
	c.t.Helper()
	start := func(o yubikey.Options) (*yubikey.Service, error) {
		if c.Pulled() {
			return nil, yubikey.ErrNoCard
		}
		c.allow = o.Card.Allow
		return c.Restart(), nil
	}
	now := func() time.Time {
		c.waited += c.step
		return time.Now().Add(c.waited)
	}
	chain := func(leaf, _ []byte) ([]byte, []byte, *attest.Bundle, error) {
		restated, token := c.maker.Restate(c.t, leaf, nil)
		return restated, token, c.maker.Bundle(c.t), nil
	}
	return rootcard.ForTest(c.t, rootcard.Options{Serial: c.serial, Row: c.row, Job: job}, start, chain, now)
}

// Open opens the card for a job, as a new run. It is closed at the end of the test.
func (c *Card) Open(job rootcard.Job) *rootcard.Card {
	c.t.Helper()
	card, err := rootcard.Open(context.Background(), c.Options(job))
	if err != nil {
		c.t.Fatalf("rootcardtest: %v", err)
	}
	c.t.Cleanup(func() { _ = card.Close() })
	return card
}

// NoTouch has nobody touch the card from now on. The clock of package rootcard shows the wait, as a real card's.
func (c *Card) NoTouch() {
	c.step = missedTouch
	c.Sim.NoTouch()
}

// Touch has the person at the card touch it again.
func (c *Card) Touch() {
	c.step = 0
	c.Sim.Touch()
}
