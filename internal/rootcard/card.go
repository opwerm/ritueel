package rootcard

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"atoom.id/key/purpose"
	"atoom.id/key/yubikey"

	"ritueel.id/ritueel/internal/handoff/evidence/attest"
	evidencepiv "ritueel.id/ritueel/internal/handoff/evidence/piv"
	"ritueel.id/ritueel/internal/handoff/evidence/yubico"
	"ritueel.id/ritueel/internal/keystore/port"
)

// Job is the work at hand. It decides which calls may reach the card.
type Job int

// The jobs. The zero value is none of them and is refused.
const (
	// JobAdopt sets the PUK and the management key of a card. It never makes or deletes a key.
	JobAdopt Job = iota + 1
	// JobBirth makes the key of the row and purpose, its placeholder, or deletes a half-born key. It never changes the
	// PUK or the management key.
	JobBirth
	// JobSign signs with the key of the row and purpose. It needs neither. A key that does not sign has no such job.
	JobSign
	// JobSetPIN changes the PIN of a new card from the factory one. It never changes or proves the PUK or the
	// management key, and never makes, uses or deletes a key.
	JobSetPIN
	// JobCheckPIN sends the PIN that the person typed, once, so that a right one gives the card its tries again. It
	// sets up, makes, uses and deletes nothing: the rule of the job allows no call but the reads.
	JobCheckPIN
	// JobUnblockPIN gives a card whose PIN has no try left a new PIN, with the PUK (record 0003, rule 21). It never
	// changes the PUK or the management key, and never makes, uses or deletes a key.
	JobUnblockPIN
	// JobTestPIN sends the PIN that the person typed, once ([Card.TestPINByHand]). The rule of the job allows no call
	// but the reads.
	JobTestPIN
	// JobChangePIN changes the PIN by hand ([Card.ChangePINByHand]), and nothing else.
	JobChangePIN
	// JobTestPUK has the card check a PUK ([Card.TestPUKByHand]). It changes no value.
	JobTestPUK
	// JobChangePUK changes the PUK by hand ([Card.ChangePUKByHand]), and nothing else.
	JobChangePUK
)

// Options say which card is opened, and for what.
type Options struct {
	// Serial is the serial number of the card, from its card file. Required.
	Serial uint32
	// Row is the row of the bundle on the card, 2 to 6 (record 0003, rule 3). Required. For an act by hand on a card
	// that has no row, any of them does.
	Row int
	// Purpose is the key of the row, a purpose of [port.CardPurposeNamed]. Empty: [port.PurposeOpenPGPPrimary].
	Purpose string
	// Job is the work at hand. Required.
	Job Job

	// What follows is set by tests only: those of this package, and [ForTest].

	start func(yubikey.Options) (*yubikey.Service, error) // nil: the driver on the USB devices of the machine
	// attest gives the chain that is verified and the set it is verified against. nil: the card's chain, against
	// the pinned set of the maker.
	attest func(leaf, signer []byte) ([]byte, []byte, *attest.Bundle, error)
	now    func() time.Time // nil: the clock of the machine
	// agreed sees the two shared secrets of a proof before they are compared: the card's and the software's.
	agreed func(card, software []byte)
}

// Card is one open root card, for one key of a row and one job.
type Card struct {
	o    Options
	decl purpose.Declaration
	svc  *yubikey.Service
	// setup is the card calls of the driver, without a Protobuf message between, so no copy of a secret is left in
	// one.
	setup yubikey.CardSetup

	salt     [32]byte
	sent     map[[sha256.Size]byte]bool
	unlocked bool
	closed   bool
	stops    []func()

	// born is the public key that MakeKey of this run made and accepted. tried: the PIN of its proof was sent. proven:
	// the card agreed.
	born          []byte
	tried, proven bool
}

// Format prints a fixed text for every verb.
func (Card) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("rootcard.Card{}")) }

// errTestDevice stops a test binary from reaching a card of the machine that runs it.
var errTestDevice = errors.New("rootcard: a test does not open the USB devices of the machine")

func startDriver(o yubikey.Options) (*yubikey.Service, error) {
	if testing.Testing() {
		return nil, errTestDevice
	}
	return yubikey.New(o)
}

// purposeOf is the built purpose whose key lives in the slot, or "" for a slot of none.
func purposeOf(slot string) string {
	for row := 2; row <= 6; row++ {
		for _, name := range []string{port.PurposeX509Root, port.PurposeOpenPGPPrimary, port.PurposeBackupRecovery} {
			if d, err := port.CardPurposeNamed(row, name); err == nil && d.Slot == slot {
				return name
			}
		}
	}
	return ""
}

// rule is what the host of the driver allows: the calls of one job, on the one key of the slot and its purpose.
// Reading the card and the certificate of any slot is allowed to every job.
func rule(job Job, slot string) func(context.Context, yubikey.CardCall) error {
	name := purposeOf(slot)
	return func(_ context.Context, call yubikey.CardCall) error {
		// A last try is never sent: a wrong value would block the card.
		if call.LastTry {
			return ErrJob
		}
		switch call.Verb {
		case "Describe", "ReadCertificate":
			return nil
		}
		ok := false
		switch job {
		case JobAdopt:
			switch call.Verb {
			case "ChangePuk", "CheckPuk", "SetManagementKey", "CheckManagementKey":
				ok = true
			}
		case JobBirth:
			switch call.Verb {
			case "CheckManagementKey":
				ok = true
			case "MakeKey":
				ok = name != "" && call.Purpose == name
			// A certificate is written only where nothing is: never over another one, and never removed.
			case "WriteCertificate":
				ok = call.Slot == slot && !call.Replace && !call.Remove
			// The only removal of a job: the delete of a half-born key. Its attestation is read first.
			case "DeleteKey", "ReadUnacceptedAttestation":
				ok = call.Slot == slot
			}
		case JobSetPIN:
			ok = call.Verb == "ChangePin"
		case JobUnblockPIN:
			ok = call.Verb == "UnblockPin"
		// The acts by hand: each has its one call. JobTestPIN has none: a verification is no call of the card service.
		case JobChangePIN:
			ok = call.Verb == "ChangePin"
		case JobTestPUK:
			ok = call.Verb == "CheckPuk"
		case JobChangePUK:
			ok = call.Verb == "ChangePuk"
		}
		if !ok {
			return ErrJob
		}
		return nil
	}
}

// Open opens the card with the serial number of the options. It refuses another card ([ErrWrongCard]), firmware
// below 5.7.4 ([ErrFirmware]), a card that does not say whether its PIN, PUK and management key are factory values
// ([ErrNotReported]) and a factory PIN ([ErrFactory]). For a birth and a signature it also refuses a factory PUK or
// management key (record 0003, rule 14). [JobCheckPIN] takes a card with a factory PUK or management key, because a
// set-up that stopped leaves such a card with the PIN of its person. Only [JobSetPIN] takes a card with any factory
// value, the PIN too, and so do the four jobs of the acts by hand. A secret is factory when its present value is the factory one, also after a change back to it.
// A card that is not found is [ErrNoCard]. It sends no secret. The caller closes the card.
//
// The card is opened for one key: that of the row and the purpose of the options. The driver is told of no other. A
// purpose that is not built is [ErrOptions] with [port.ErrCardNotBuilt], and [JobSign] for a key that does not sign
// is [ErrJob]. Both are refused before the driver starts.
func Open(ctx context.Context, o Options) (*Card, error) {
	if ctx == nil || o.Serial == 0 || o.Job < JobAdopt || o.Job > JobChangePUK {
		return nil, ErrOptions
	}
	if o.Purpose == "" {
		o.Purpose = port.PurposeOpenPGPPrimary
	}
	decl, err := port.CardPurposeNamed(o.Row, o.Purpose)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrOptions, err)
	}
	if o.Job == JobSign && !decl.Allows(purpose.Sign) {
		return nil, fmt.Errorf("%w: the %s key does not sign", ErrJob, decl.Name)
	}
	if o.start == nil {
		o.start = startDriver
	}
	if o.attest == nil {
		o.attest = pinned
	}
	if o.now == nil {
		o.now = time.Now
	}
	c := &Card{o: o, decl: decl, sent: map[[sha256.Size]byte]bool{}}
	if _, err := io.ReadFull(rand.Reader, c.salt[:]); err != nil {
		return nil, fmt.Errorf("rootcard: no random salt: %w", err)
	}
	c.svc, err = o.start(yubikey.Options{
		Serial:   o.Serial,
		Purposes: []purpose.Declaration{decl},
		// A half-born key that the driver does not serve must not stop the start: a birth deletes it.
		Card:   &yubikey.CardOptions{Allow: rule(o.Job, decl.Slot), StartWithRefusedKeys: true},
		Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		return nil, fmt.Errorf("rootcard: the card cannot be opened: %w", named(err))
	}
	ok := false
	defer func() {
		if !ok {
			_ = c.Close()
		}
	}()
	if c.setup, err = c.svc.CardSetup(); err != nil {
		return nil, fmt.Errorf("rootcard: %w", err)
	}
	d, err := c.describe(ctx)
	if err != nil {
		return nil, err
	}
	if err := admit(d, o.Job); err != nil {
		return nil, err
	}
	ok = true
	return c, nil
}

// byHandJob reports whether the job is that of an act by hand. The jobs are named one by one: a job that is added later
// is not by hand unless it is named here.
func byHandJob(job Job) bool {
	switch job {
	case JobTestPIN, JobChangePIN, JobTestPUK, JobChangePUK:
		return true
	}
	return false
}

// admit judges what a card says of itself for a job.
func admit(d yubikey.CardDescription, job Job) error {
	var major, minor, patch int
	if _, err := fmt.Sscanf(d.Firmware, "%d.%d.%d", &major, &minor, &patch); err != nil ||
		slices.Compare([]int{major, minor, patch}, []int{5, 7, 4}) < 0 {
		return ErrFirmware
	}
	// An act by hand takes a card that ritueel did not set up, and judges the value of its own secret itself.
	byHand := byHandJob(job)
	secrets := []struct {
		name    string
		factory yubikey.CardAnswer
		refused bool // for this job
	}{
		{"PIN", d.PIN.Factory, job != JobSetPIN && !byHand},
		{"PUK", d.PUK.Factory, job != JobSetPIN && job != JobAdopt && job != JobCheckPIN && !byHand},
		{"management key", d.ManagementKey.Factory, job != JobSetPIN && job != JobAdopt && job != JobCheckPIN && !byHand},
	}
	for _, s := range secrets {
		if s.factory != yubikey.CardYes && s.factory != yubikey.CardNo {
			return fmt.Errorf("%w: the %s", ErrNotReported, s.name)
		}
	}
	for _, s := range secrets {
		if s.factory == yubikey.CardYes && s.refused {
			return fmt.Errorf("%w: the %s", ErrFactory, s.name)
		}
	}
	return nil
}

// describe reads the card and holds it to the serial number.
func (c *Card) describe(ctx context.Context) (yubikey.CardDescription, error) {
	if c.closed {
		return yubikey.CardDescription{}, ErrEnded
	}
	d, err := c.setup.Describe(ctx)
	if err != nil {
		return d, fmt.Errorf("rootcard: the card cannot be read: %w", named(err))
	}
	if d.Serial != c.o.Serial {
		return yubikey.CardDescription{}, ErrWrongCard
	}
	return d, nil
}

// Close ends the work with the card: the PIN is wiped and the card is free. A second Close does nothing.
func (c *Card) Close() error {
	if c.closed {
		return nil
	}
	c.closed, c.unlocked = true, false
	clear(c.sent)
	for _, stop := range c.stops {
		stop()
	}
	return c.svc.Close()
}

// Slot is the slot of the key that the card was opened for, "83" for the OpenPGP primary of row 2.
func (c *Card) Slot() string { return c.decl.Slot }

// Answer is what a card says to a question of yes or no.
type Answer int

// The answers.
const (
	NotReported Answer = iota
	Yes
	No
)

func answerOf(a yubikey.CardAnswer) Answer {
	switch a {
	case yubikey.CardYes:
		return Yes
	case yubikey.CardNo:
		return No
	}
	return NotReported
}

// String says the answer.
func (a Answer) String() string {
	switch a {
	case Yes:
		return "yes"
	case No:
		return "no"
	}
	return "not reported"
}

// Certificate says what the certificate object of a slot holds.
type Certificate int

// What a slot may hold.
const (
	NoCertificate Certificate = iota
	// Placeholder is the certificate that ritueel puts in a used root slot (record 0003, rule 17).
	Placeholder
	// OtherCertificate is any other object, also one that cannot be read.
	OtherCertificate
)

// String says what the slot holds.
func (c Certificate) String() string {
	switch c {
	case NoCertificate:
		return "none"
	case Placeholder:
		return "placeholder"
	}
	return "another certificate"
}

// SlotState is one key slot of the card.
type SlotState struct {
	Slot string
	Row  int
	// Column is the job of the slot in its row: "x509-root", "openpgp-primary", "ssh-break-glass" or
	// "backup-recovery". It is empty for a slot of row 1, which ritueel does not use.
	Column string
	// Key is whether the slot holds a key. The members that follow are set when it does.
	Key                    Answer
	Algorithm              string
	PINPolicy, TouchPolicy string
	Origin                 string
	// SPKI is the public key as a DER SubjectPublicKeyInfo.
	SPKI        []byte
	Certificate Certificate
}

// Secret is what a card says of its PIN or its PUK.
type Secret struct {
	Factory Answer
	// TriesLeft is -1 when the card does not say.
	TriesLeft int
}

// State is what a card says of itself. It holds no secret.
type State struct {
	Serial               uint32
	Firmware             string
	PIN, PUK             Secret
	ManagementKeyFactory Answer
	// Slots are the 20 root slots: rows 2 to 6 of the layout of record 0003.
	Slots []SlotState
	// Other are the slots 9a, 9c, 9d and 9e of row 1, where other programs keep their keys.
	Other []SlotState
}

// AllSlots is every key slot that was read, the 24 of a card: a question whether the card holds a key asks them all.
func (s State) AllSlots() []SlotState { return slices.Concat(s.Other, s.Slots) }

// String writes the state, one line for the card and one for each slot.
func (s State) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "card %d, firmware %s; PIN: factory %v, tries %d; PUK: factory %v, tries %d; management key: factory %v\n",
		s.Serial, s.Firmware, s.PIN.Factory, s.PIN.TriesLeft, s.PUK.Factory, s.PUK.TriesLeft, s.ManagementKeyFactory)
	for _, t := range s.AllSlots() {
		column := t.Column
		if column == "" {
			column = "not of ritueel"
		}
		fmt.Fprintf(&b, "slot %s (row %d, %s): ", t.Slot, t.Row, column)
		switch t.Key {
		case No:
			b.WriteString("no key")
		case Yes:
			fmt.Fprintf(&b, "%s key, %s, PIN %s, touch %s", t.Algorithm, t.Origin, t.PINPolicy, t.TouchPolicy)
		default:
			b.WriteString("key not reported")
		}
		fmt.Fprintf(&b, "; certificate: %v\n", t.Certificate)
	}
	return b.String()
}

var columns = [4]string{port.PurposeX509Root, port.PurposeOpenPGPPrimary, port.PurposeSSHBreakGlass, port.PurposeBackupRecovery}

// Look reads the state of the card. It sends no secret and spends no try.
func (c *Card) Look(ctx context.Context) (State, error) {
	d, err := c.describe(ctx)
	if err != nil {
		return State{}, err
	}
	out := State{
		Serial: d.Serial, Firmware: d.Firmware,
		PIN:                  Secret{Factory: answerOf(d.PIN.Factory), TriesLeft: d.PIN.TriesLeft},
		PUK:                  Secret{Factory: answerOf(d.PUK.Factory), TriesLeft: d.PUK.TriesLeft},
		ManagementKeyFactory: answerOf(d.ManagementKey.Factory),
	}
	bySlot := map[string]yubikey.CardSlot{}
	for _, s := range d.Slots {
		bySlot[s.Slot] = s
	}
	// The slots are taken four at a time, one row each. A slot that the card did not describe is not reported.
	for i, name := range evidencepiv.Slots() {
		s := bySlot[name]
		cert, err := c.certificate(ctx, name)
		if err != nil {
			return State{}, err
		}
		state := SlotState{
			Slot: name, Row: i/4 + 1, Key: answerOf(s.Key), Algorithm: s.Algorithm,
			PINPolicy: s.PINPolicy, TouchPolicy: s.TouchPolicy, Origin: s.Origin, SPKI: slices.Clone(s.SPKI),
			Certificate: cert,
		}
		if state.Row == 1 {
			out.Other = append(out.Other, state)
			continue
		}
		state.Column = columns[i%4]
		out.Slots = append(out.Slots, state)
	}
	return out, nil
}

// certificate reads what the certificate object of a slot holds.
func (c *Card) certificate(ctx context.Context, slot string) (Certificate, error) {
	der, err := c.setup.ReadCertificate(ctx, slot)
	var ce *yubikey.CardError
	switch {
	case err == nil:
	case errors.Is(err, yubikey.ErrCardAbsent):
		return NoCertificate, nil
	case errors.As(err, &ce) && ce.Reason() == "certificate":
		return OtherCertificate, nil
	default:
		return NoCertificate, fmt.Errorf("rootcard: the certificate of slot %s cannot be read: %w", slot, named(err))
	}
	cert, err := x509.ParseCertificate(der)
	if err == nil && cert.Subject.String() == placeholderSubject(slot).String() {
		return Placeholder, nil
	}
	return OtherCertificate, nil
}

// pinned is the attestation as the card gave it, against the pinned set of the maker.
func pinned(leaf, signer []byte) ([]byte, []byte, *attest.Bundle, error) {
	b, err := yubico.Bundle()
	return leaf, signer, b, err
}
