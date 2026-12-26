package rootcard

import (
	"context"
	"crypto/x509"
	"errors"
	"log/slog"
	"testing"
	"time"

	vendortest "atoom.id/key/pivattest/attesttest"
	"atoom.id/key/pivattest/pivtest"
	"atoom.id/key/purpose"
	"atoom.id/key/yubikey"
	"atoom.id/key/yubikey/yubikeytest"

	"ritueel.id/ritueel/internal/handoff/evidence/attest"
	"ritueel.id/ritueel/internal/handoff/evidence/attesttest"
	"ritueel.id/ritueel/internal/keystore/port"
)

const serial = 7654321

var (
	ctx = context.Background()

	pin     = []byte("246813")
	wrong   = []byte("99999999")
	puk     = []byte("13572468")
	newPUK  = []byte("86429753")
	oldKey  = []byte("old management key 24 by")
	newKey  = []byte("new management key 24 by")
	badKey  = []byte("bad management key 24 by")
	factory = []byte(pivtest.DefaultPUK)
)

// bench is one simulated card. ritueel's own check reads its attestations, against the maker of the simulation. No
// test of this package reaches a device of the machine.
type bench struct {
	t     *testing.T
	sim   *yubikeytest.Sim
	allow func(context.Context, yubikey.CardCall) error
	now   time.Time
	step  time.Duration            // what the clock moves at each reading
	claim func(s *attesttest.Slot) // when set, the attestation is forged, with what this changes
	after func()                   // runs when the driver has started, before the card is read
	edit  func(o *Options)         // changes the options of the next Open

	served   []purpose.Declaration // the one purpose of the driver over the card
	declared []purpose.Declaration // what the last Open declared to the driver
}

// ready is a card whose three secrets are not the factory ones.
func ready() pivtest.Options {
	return pivtest.Options{PIN: string(pin), PUK: string(puk), ManagementKey: oldKey, ManagementKeyTouch: true}
}

// unadopted is a card as its holder gives it to an adoption: the PIN is set, the rest is the factory one.
func unadopted() pivtest.Options { return pivtest.Options{PIN: string(pin)} }

func newBench(t *testing.T, card pivtest.Options) *bench {
	t.Helper()
	return newShapedBench(t, card, nil)
}

// newShapedBench is newBench with the shape of the card's attestation certificate (nil: as a real card's).
func newShapedBench(t *testing.T, card pivtest.Options, f9 *vendortest.F9Options) *bench {
	t.Helper()
	// The certificates of the simulated maker are valid around the clock of the machine.
	b := &bench{t: t, now: time.Now(), step: time.Second}
	decl, err := port.CardPurpose(2)
	if err != nil {
		t.Fatal(err)
	}
	b.served = []purpose.Declaration{decl}
	b.sim = yubikeytest.New(t, yubikeytest.Options{Card: card, F9: f9, Service: &yubikey.Options{
		Serial: serial, Purposes: b.served, Logger: slog.New(slog.DiscardHandler),
		Card: &yubikey.CardOptions{StartWithRefusedKeys: true, Allow: func(ctx context.Context, c yubikey.CardCall) error {
			return b.allow(ctx, c)
		}},
	}})
	return b
}

// options are those of an Open of the job, with the simulated card in the place of the devices.
func (b *bench) options(job Job) Options {
	o := Options{Serial: serial, Row: 2, Job: job,
		start: func(o yubikey.Options) (*yubikey.Service, error) {
			b.allow = o.Card.Allow
			// Each new run of the simulation reads the list that it was made with.
			if b.declared = o.Purposes; len(o.Purposes) != 1 {
				b.t.Fatalf("an open declares %d purposes", len(o.Purposes))
			}
			b.served[0] = o.Purposes[0]
			svc := b.sim.Restart()
			if b.after != nil {
				b.after()
			}
			return svc, nil
		},
		attest: b.chain,
		now: func() time.Time {
			b.now = b.now.Add(b.step)
			return b.now
		},
	}
	if b.edit != nil {
		b.edit(&o)
	}
	return o
}

// open opens the card for a job, as a new run.
func (b *bench) open(job Job) *Card {
	b.t.Helper()
	c, err := Open(ctx, b.options(job))
	if err != nil {
		b.t.Fatal(err)
	}
	b.t.Cleanup(func() { _ = c.Close() })
	return c
}

// raw is the driver with no rule, to prepare a card.
func (b *bench) raw() *yubikey.Service {
	b.allow = func(context.Context, yubikey.CardCall) error { return nil }
	return b.sim.Restart()
}

// spendPUK leaves the PUK with the number of tries.
func (b *bench) spendPUK(left int) {
	b.t.Helper()
	setup, err := b.raw().CardSetup()
	if err != nil {
		b.t.Fatal(err)
	}
	for range 3 - left {
		if err := setup.CheckPuk(ctx, []byte("00000000"), false); !errors.Is(err, yubikey.ErrCardWrongSecret) {
			b.t.Fatalf("spending a try: %v", err)
		}
	}
}

// chain is the card's own attestation, against the maker that this simulation alone trusts. With a claim, a forged
// one takes its place.
func (b *bench) chain(leaf, signer []byte) ([]byte, []byte, *attest.Bundle, error) {
	if b.claim != nil {
		return b.forge(leaf)
	}
	v := b.sim.Vendor()
	spec := attest.BundleSpec{Version: "simulated", Roots: [][]byte{v.Root.Raw}}
	for _, c := range v.Intermediates {
		spec.PIVIntermediates = append(spec.PIVIntermediates, c.Raw)
	}
	trust, err := attest.NewBundle(spec)
	return leaf, signer, trust, err
}

// forge signs what the card states of a key, changed by the claim, with a maker of package attesttest. The simulated
// card cannot be told to state something else.
func (b *bench) forge(leaf []byte) ([]byte, []byte, *attest.Bundle, error) {
	c, err := x509.ParseCertificate(leaf)
	if err != nil {
		return nil, nil, nil, err
	}
	s := attesttest.Slot{Subject: c.Subject.CommonName}
	for _, e := range c.Extensions {
		switch {
		case e.Id.Equal(vendortest.OIDFirmware):
			s.Firmware = e.Value
		case e.Id.Equal(vendortest.OIDSerial):
			s.Serial = e.Value
		case e.Id.Equal(vendortest.OIDPolicy):
			s.Policy = e.Value
		case e.Id.Equal(vendortest.OIDFormFactor):
			s.Form = e.Value
		}
	}
	b.claim(&s)
	m := attesttest.NewMaker(b.t, attesttest.MakerOptions{TokenECDSA: true, Now: b.now})
	forged, token := m.PIVChain(b.t, c.PublicKey, s)
	return forged, token, m.Bundle(b.t), nil
}

// received counts the commands of one kind that reached the card.
func (b *bench) received(c yubikeytest.Command) int { return b.sim.Received(c) }

// born makes the key of row 2 on a ready card and closes the run.
func (b *bench) born() Born {
	b.t.Helper()
	c := b.open(JobBirth)
	born, _, err := c.MakeKey(ctx, oldKey)
	if err != nil {
		b.t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		b.t.Fatal(err)
	}
	return born
}

// look reads the state and gives the slot of the key.
func look(t *testing.T, c *Card) (State, SlotState) {
	t.Helper()
	s, err := c.Look(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, slot := range s.Slots {
		if slot.Slot == c.Slot() {
			return s, slot
		}
	}
	t.Fatal("the state has no slot of the row")
	return s, SlotState{}
}

// wantError holds an error to its reason and to what it says about the card and the tries.
func wantError(t *testing.T, err, reason error, outcome Outcome, spent bool, left int) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("not a refusal of the card: %v", err)
	}
	if reason != nil && !errors.Is(err, reason) {
		t.Errorf("the reason of %v is not %v", err, reason)
	}
	if e.Outcome != outcome || e.TryMayBeSpent != spent || e.TriesLeft != left {
		t.Errorf("%v: outcome %v, spent %v, left %d; want %v, %v, %d", err, e.Outcome, e.TryMayBeSpent, e.TriesLeft, outcome, spent, left)
	}
}
