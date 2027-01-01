// Package rootcardtest is TEST-ONLY support: a simulated root card for the tests of the code that uses package
// rootcard. The driver of atoom runs over a model of the card (package yubikeytest). No device of the machine is
// opened. No program imports this package, and a program that links it panics at its start (guard.go).
//
// [New] makes a card. [Card.Options] gives the options with which rootcard.Open opens it, and each Open is a new run
// of the driver. PullBefore and PullAfter cut the connection at a chosen command, and Insert puts the card back.
//
// The attestation of a new key is the card's own. ritueel's check is held to the maker of the simulation, which no
// program trusts.
package rootcardtest

import (
	"context"
	"crypto/aes"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"atoom.id/key/pivattest/pivtest"
	"atoom.id/key/purpose"
	"atoom.id/key/yubikey"
	"atoom.id/key/yubikey/yubikeytest"

	"ritueel.id/ritueel/internal/handoff/evidence/attest"
	evidencepiv "ritueel.id/ritueel/internal/handoff/evidence/piv"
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
	Verify           = yubikeytest.Verify           // Unlock, and the check of a new PIN
	ChangeReference  = yubikeytest.ChangeReference  // ChangePUK, ProvePUK and SetPIN
	GenerateKey      = yubikeytest.GenerateKey      // MakeKey
	Authenticate     = yubikeytest.Authenticate     // the management key, and a signature
	PutData          = yubikeytest.PutData          // WritePlaceholder
	DeleteKey        = yubikeytest.DeleteKey        // DeleteHalfBorn
	SetManagementKey = yubikeytest.SetManagementKey // ChangeManagementKey

	ResetRetryCounter = yubikeytest.ResetRetryCounter // UnblockPIN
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
	served []purpose.Declaration // the one purpose of the driver over the card
	trust  *attest.Bundle        // the maker of the simulation
	allow  func(context.Context, yubikey.CardCall) error
	waited time.Duration // what the clock of package rootcard is ahead of the machine's
	step   time.Duration // what that clock gains at each reading
	// Before hears each call that the driver is about to make on the card, when it is set.
	Before func()
	// Dead is set while no program runs: the card refuses every call, as that of a program that has ended.
	Dead atomic.Bool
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
	c := &Card{t: t, serial: o.Serial, row: o.Row, served: []purpose.Declaration{decl}}
	c.Sim = yubikeytest.New(t, yubikeytest.Options{
		Card: pivtest.Options{PIN: o.PIN, PUK: o.PUK, ManagementKey: o.ManagementKey, ManagementKeyTouch: o.ManagementKeyTouch},
		Service: &yubikey.Options{
			Serial: o.Serial, Purposes: c.served, Logger: slog.New(slog.DiscardHandler),
			Card: &yubikey.CardOptions{StartWithRefusedKeys: true,
				Allow: func(ctx context.Context, call yubikey.CardCall) error {
					if c.Before != nil {
						c.Before()
					}
					if c.Dead.Load() {
						return yubikey.ErrNoCard
					}
					return c.allow(ctx, call)
				}},
		},
	})
	v := c.Vendor()
	spec := attest.BundleSpec{Version: "simulated", Roots: [][]byte{v.Root.Raw}}
	for _, i := range v.Intermediates {
		spec.PIVIntermediates = append(spec.PIVIntermediates, i.Raw)
	}
	if c.trust, err = attest.NewBundle(spec); err != nil {
		t.Fatalf("rootcardtest: %v", err)
	}
	return c
}

// Options are those with which rootcard.Open opens the card for a job. A card that is pulled out is not found.
// The caller may set the purpose: the driver over the card then serves that one.
func (c *Card) Options(job rootcard.Job) rootcard.Options {
	c.t.Helper()
	start := func(o yubikey.Options) (*yubikey.Service, error) {
		if c.Pulled() {
			return nil, yubikey.ErrNoCard
		}
		if len(o.Purposes) != 1 {
			return nil, fmt.Errorf("rootcardtest: %d purposes, and an open declares one", len(o.Purposes))
		}
		// Each new run of the simulation reads the list that it was made with.
		c.served[0] = o.Purposes[0]
		c.allow = o.Card.Allow
		return c.Restart(), nil
	}
	now := func() time.Time {
		c.waited += c.step
		return time.Now().Add(c.waited)
	}
	chain := func(leaf, signer []byte) ([]byte, []byte, *attest.Bundle, error) {
		return leaf, signer, c.trust, nil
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

// SpendPIN has somebody send wrong PINs with another program, until the PIN has the number of tries left. With 0 the card
// is locked.
func (c *Card) SpendPIN(left int) {
	c.t.Helper()
	setup := c.otherProgram()
	for c.State().PIN.TriesLeft > left {
		if err := setup.ChangePin(context.Background(), []byte("no-pin-1"), []byte("no-pin-2"), true); err == nil {
			c.t.Fatal("rootcardtest: the card took a wrong PIN")
		}
	}
}

// SpendPUK is SpendPIN for the PUK.
func (c *Card) SpendPUK(left int) {
	c.t.Helper()
	setup := c.otherProgram()
	for c.State().PUK.TriesLeft > left {
		if err := setup.CheckPuk(context.Background(), []byte("no-puk-1"), true); err == nil {
			c.t.Fatal("rootcardtest: the card took a wrong PUK")
		}
	}
}

// ForeignKey has another program make a P-384 key in one of the 24 slots, such as "9a", with the management key of
// the card. Nil: the factory key.
//
// The program speaks to the model of the card itself, not through the driver, which makes no key in 9e. The test
// package of the driver (yubikeytest) does not export that model, so it is taken by reflection and unsafe, which only
// test support may do. An exported way in that package to speak to the model as another program would replace this.
func (c *Card) ForeignKey(slot string, managementKey []byte) {
	c.t.Helper()
	if managementKey == nil {
		managementKey = pivtest.DefaultManagementKey
	}
	ref, err := strconv.ParseUint(slot, 16, 8)
	if err != nil || !slices.Contains(evidencepiv.Slots(), slot) {
		c.t.Fatalf("rootcardtest: %q is not a key slot", slot)
	}
	block, err := aes.NewCipher(managementKey)
	if err != nil {
		c.t.Fatalf("rootcardtest: %v", err)
	}
	field := reflect.ValueOf(c.Sim).Elem().FieldByName("card")
	model := *(**pivtest.Card)(unsafe.Pointer(field.UnsafeAddr())) //nolint:gosec // test support only
	send := func(apdu ...byte) []byte {
		c.t.Helper()
		model.Touch(0)
		resp, _ := model.Exchange(apdu)
		if n := len(resp); n < 2 || resp[n-2] != 0x90 || resp[n-1] != 0 {
			c.t.Fatalf("rootcardtest: a foreign key in slot %s: command %02X was refused", slot, apdu[1])
		}
		return resp[:len(resp)-2]
	}
	selectPIV := func() { send(0x00, 0xA4, 0x04, 0x00, 0x05, 0xA0, 0x00, 0x00, 0x03, 0x08) }
	selectPIV()
	// The mutual authentication with the management key, AES-192: the witness of the card, then the proof.
	got := send(0x00, 0x87, 0x0A, 0x9B, 0x04, 0x7C, 0x02, 0x80, 0x00, 0x00)
	proof := append([]byte{0x00, 0x87, 0x0A, 0x9B, 0x26, 0x7C, 0x24, 0x80, 0x10}, make([]byte, aes.BlockSize)...)
	block.Decrypt(proof[len(proof)-aes.BlockSize:], got[4:])
	proof = append(append(proof, 0x81, 0x10), make([]byte, aes.BlockSize)...)
	send(append(proof, 0x00)...)
	send(0x00, 0x47, 0x00, byte(ref), 0x05, 0xAC, 0x03, 0x80, 0x01, 0x14, 0x00) // GENERATE, P-384
	selectPIV()                                                                 // the session is no longer authenticated
	model.ForgetTouches()
}

// otherProgram is the driver without the rules of package rootcard.
func (c *Card) otherProgram() yubikey.CardSetup {
	c.t.Helper()
	c.allow = func(context.Context, yubikey.CardCall) error { return nil }
	setup, err := c.Restart().CardSetup()
	if err != nil {
		c.t.Fatalf("rootcardtest: %v", err)
	}
	return setup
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
