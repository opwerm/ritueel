package rootcard

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"atoom.id/key/pivattest/pivtest"
	"atoom.id/key/yubikey"
	"atoom.id/key/yubikey/yubikeytest"
)

func TestOpenRefuses(t *testing.T) {
	old := ready()
	old.Firmware = [3]byte{5, 7, 3}
	factoryPINCard := ready()
	factoryPINCard.PIN = ""
	factoryPUKCard := ready()
	factoryPUKCard.PUK = ""
	factoryKeyCard := ready()
	factoryKeyCard.ManagementKey, factoryKeyCard.ManagementKeyTouch = nil, false

	for name, tc := range map[string]struct {
		card pivtest.Options
		job  Job
		want error
	}{
		"old firmware":                  {old, JobAdopt, ErrFirmware},
		"factory PIN at an adoption":    {factoryPINCard, JobAdopt, ErrFactory},
		"factory PIN at a signature":    {factoryPINCard, JobSign, ErrFactory},
		"factory PUK at a birth":        {factoryPUKCard, JobBirth, ErrFactory},
		"factory PUK at a signature":    {factoryPUKCard, JobSign, ErrFactory},
		"factory management key, birth": {factoryKeyCard, JobBirth, ErrFactory},
		"factory PUK at an adoption":    {factoryPUKCard, JobAdopt, nil},
		"factory key at an adoption":    {factoryKeyCard, JobAdopt, nil},
		// a set-up that stopped leaves such a card, and the check of its PIN is the way on
		"factory PUK at a check":   {factoryPUKCard, JobCheckPIN, nil},
		"factory key at a check":   {factoryKeyCard, JobCheckPIN, nil},
		"factory PIN at a check":   {factoryPINCard, JobCheckPIN, ErrFactory},
		"factory PUK at an unlock": {factoryPUKCard, JobUnblockPIN, ErrFactory},
		"a ready card":             {ready(), JobBirth, nil},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t, tc.card)
			c, err := Open(ctx, b.options(tc.job))
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if err == nil {
				_ = c.Close()
			}
			// The card is free: the driver of the refused or closed run no longer answers.
			setup, err := b.sim.Service().CardSetup()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := setup.Describe(ctx); err == nil {
				t.Error("the card is still open")
			}
		})
	}
}

func TestOpenRefusesACardThatCannotSay(t *testing.T) {
	// The metadata is asked for the PIN, the PUK and the management key, in this order.
	for n, name := range map[int]string{1: "PIN", 2: "PUK", 3: "management key"} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t, ready())
			b.after = func() { b.sim.Answer(yubikeytest.Point{Command: yubikeytest.GetMetadata, N: n}, 0x6D00, false) }
			_, err := Open(ctx, b.options(JobAdopt))
			if !errors.Is(err, ErrNotReported) || !strings.HasSuffix(err.Error(), "the "+name) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestOpenRefusesAnotherCardAndBadOptions(t *testing.T) {
	b := newBench(t, ready())
	o := b.options(JobAdopt)
	o.Serial = serial + 1
	if _, err := Open(ctx, o); !errors.Is(err, ErrWrongCard) {
		t.Errorf("another serial: %v", err)
	}
	for name, edit := range map[string]func(*Options){
		"no serial": func(o *Options) { o.Serial = 0 },
		"row 1":     func(o *Options) { o.Row = 1 },
		"row 7":     func(o *Options) { o.Row = 7 },
		"no job":    func(o *Options) { o.Job = 0 },
		"a new job": func(o *Options) { o.Job = JobChangePUK + 1 },
	} {
		o := b.options(JobAdopt)
		o.start = func(yubikey.Options) (*yubikey.Service, error) {
			t.Errorf("%s: the driver was started", name)
			return nil, errors.New("no")
		}
		edit(&o)
		if _, err := Open(ctx, o); !errors.Is(err, ErrOptions) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A start of the driver that fails: the error says what it is, in the words of this package.
func TestOpenSaysWhyTheDriverDidNotStart(t *testing.T) {
	older := ready()
	older.Firmware = [3]byte{5, 4, 3}
	other := ready()
	other.Serial = serial + 1
	for name, tc := range map[string]struct {
		card pivtest.Options
		want error
		not  error
	}{
		"no card with the serial":  {other, ErrNoCard, ErrFirmware},
		"below the driver's floor": {older, ErrFirmware, ErrNoCard},
	} {
		t.Run(name, func(t *testing.T) {
			o := Options{Serial: serial, Row: 2, Job: JobAdopt, start: func(o yubikey.Options) (*yubikey.Service, error) {
				sim, err := yubikeytest.Start(t, yubikeytest.Options{Card: tc.card, Service: &o})
				if err != nil {
					return nil, err
				}
				return sim.Service(), nil
			}}
			if _, err := Open(ctx, o); !errors.Is(err, tc.want) || errors.Is(err, tc.not) {
				t.Errorf("got %v, want %v", err, tc.want)
			}
		})
	}
}

// A card that goes and does not come back is not found by the next call.
func TestACardThatIsGone(t *testing.T) {
	b := newBench(t, ready())
	c := b.open(JobAdopt)
	b.sim.PullBefore(yubikeytest.Point{})
	if _, err := c.Look(ctx); !errors.Is(err, yubikey.ErrCardGone) {
		t.Fatal(err)
	}
	if _, err := c.Look(ctx); !errors.Is(err, ErrNoCard) {
		t.Error("the next call:", err)
	}
	_, err := c.ChangeManagementKey(ctx, oldKey, newKey)
	wantError(t, err, ErrNoCard, Unchanged, false, -1)
}

// A card that cannot be reached for another reason, as one that another program holds, is not "no card".
func TestOnlyASearchThatFoundNothingIsNoCard(t *testing.T) {
	for _, err := range []error{yubikey.ErrCardGone, yubikey.ErrCardOutcomeUnknown, errors.New("busy")} {
		if got := named(err); !errors.Is(got, err) || errors.Is(got, ErrNoCard) {
			t.Errorf("%v became %v", err, got)
		}
	}
}

// The rule refuses a write over an object and a removal, and a delete of another slot, before the card gets a
// command.
func TestNoJobWritesOverOrRemoves(t *testing.T) {
	b := newBench(t, ready())
	der := []byte("an object")
	for _, job := range []Job{JobAdopt, JobBirth, JobSign, JobSetPIN, JobCheckPIN, JobUnblockPIN, JobTestPIN, JobChangePIN, JobTestPUK, JobChangePUK} {
		c := b.open(job)
		asked := b.received(yubikeytest.AnyCommand)
		refused := map[string]error{
			"replace":                c.setup.WriteCertificate(ctx, yubikey.CardCertificateWrite{Slot: "83", Certificate: der, Replace: true}, oldKey),
			"remove":                 c.setup.WriteCertificate(ctx, yubikey.CardCertificateWrite{Slot: "83", Remove: true}, oldKey),
			"another slot":           c.setup.WriteCertificate(ctx, yubikey.CardCertificateWrite{Slot: "87", Certificate: der}, oldKey),
			"delete of another slot": c.setup.DeleteKey(ctx, "87", []byte("x"), oldKey),
		}
		for name, err := range refused {
			var ce *yubikey.CardError
			if !errors.As(err, &ce) || ce.Reason() != "caller" || ce.Sent() {
				t.Errorf("job %d, %s: %v", job, name, err)
			}
		}
		if b.received(yubikeytest.AnyCommand) != asked {
			t.Errorf("job %d: a refused call reached the card", job)
		}
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// The rule of each job, call by call.
func TestRuleOfEachJob(t *testing.T) {
	calls := []yubikey.CardCall{
		{Verb: "Describe"}, {Verb: "ReadCertificate", Slot: "9c"},
		{Verb: "ChangePin"}, {Verb: "UnblockPin"}, {Verb: "ReadUnacceptedAttestation", Slot: "83"},
		{Verb: "ChangePuk"}, {Verb: "CheckPuk"}, {Verb: "SetManagementKey"}, {Verb: "CheckManagementKey"},
		{Verb: "MakeKey", Purpose: "openpgp-primary"}, {Verb: "MakeKey", Purpose: "another"},
		{Verb: "WriteCertificate", Slot: "83"}, {Verb: "WriteCertificate", Slot: "87"}, {Verb: "WriteCertificate", Slot: "f9"},
		{Verb: "WriteCertificate", Slot: "83", Replace: true}, {Verb: "WriteCertificate", Slot: "83", Remove: true},
		{Verb: "DeleteKey", Slot: "83"}, {Verb: "DeleteKey", Slot: "82"},
		{Verb: "ChangePuk", LastTry: true}, {Verb: "CheckPuk", LastTry: true}, {Verb: "Describe", LastTry: true},
		{Verb: "ChangePin", LastTry: true}, {Verb: "UnblockPin", LastTry: true},
	}
	for job, want := range map[Job][]string{
		JobAdopt:  {"Describe", "ReadCertificate 9c", "ChangePuk", "CheckPuk", "SetManagementKey", "CheckManagementKey"},
		JobBirth:  {"Describe", "ReadCertificate 9c", "ReadUnacceptedAttestation 83", "CheckManagementKey", "MakeKey openpgp-primary", "WriteCertificate 83", "DeleteKey 83"},
		JobSign:   {"Describe", "ReadCertificate 9c"},
		JobSetPIN: {"Describe", "ReadCertificate 9c", "ChangePin"},

		JobCheckPIN:   {"Describe", "ReadCertificate 9c"},
		JobUnblockPIN: {"Describe", "ReadCertificate 9c", "UnblockPin"},

		JobTestPIN:   {"Describe", "ReadCertificate 9c"},
		JobChangePIN: {"Describe", "ReadCertificate 9c", "ChangePin"},
		JobTestPUK:   {"Describe", "ReadCertificate 9c", "CheckPuk"},
		JobChangePUK: {"Describe", "ReadCertificate 9c", "ChangePuk"},
	} {
		var got []string
		for _, c := range calls {
			if rule(job, "83")(ctx, c) == nil {
				got = append(got, strings.TrimSpace(c.Verb+" "+c.Slot+c.Purpose))
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("job %d allows %v, want %v", job, got, want)
		}
	}
}

// The driver holds the card to the rule: a step of another job sends nothing.
func TestAStepOfAnotherJobSendsNothing(t *testing.T) {
	b := newBench(t, ready())
	born := b.born()
	made, written, changed := b.received(yubikeytest.GenerateKey), b.received(yubikeytest.PutData), b.received(yubikeytest.ChangeReference)
	for _, job := range []Job{JobAdopt, JobSign} {
		c := b.open(job)
		_, out, err := c.MakeKey(ctx, oldKey)
		wantError(t, err, ErrJob, Unchanged, false, -1)
		if out != Unchanged {
			t.Error(out)
		}
		_, err = c.DeleteHalfBorn(ctx, "83", born.SPKI, [][]byte{}, oldKey)
		wantError(t, err, ErrJob, Unchanged, false, -1)
		if job == JobSign {
			_, err = c.ChangePUK(ctx, puk, newPUK)
			wantError(t, err, ErrJob, Unchanged, false, -1)
		}
	}
	c := b.open(JobBirth)
	_, err := c.ChangePUK(ctx, puk, newPUK)
	wantError(t, err, ErrJob, Unchanged, false, -1)
	_, err = c.ChangeManagementKey(ctx, oldKey, newKey)
	wantError(t, err, ErrJob, Unchanged, false, -1)
	wantError(t, c.Unlock(ctx, pin), ErrJob, Unchanged, false, -1)
	_, err = c.Signer(ctx, born.SPKI, func() {})
	wantError(t, err, ErrJob, Unchanged, false, -1)

	if b.received(yubikeytest.GenerateKey) != made || b.received(yubikeytest.PutData) != written ||
		b.received(yubikeytest.ChangeReference) != changed || b.received(yubikeytest.DeleteKey) != 0 ||
		b.received(yubikeytest.SetManagementKey) != 0 {
		t.Error("a refused call reached the card")
	}
}

func TestLookAfterClose(t *testing.T) {
	b := newBench(t, ready())
	c := b.open(JobSign)
	s, slot := look(t, c)
	if len(s.Slots) != 20 || slot.Column != "openpgp-primary" || slot.Row != 2 || slot.Key != No || slot.Certificate != NoCertificate {
		t.Errorf("%+v", slot)
	}
	if s.PIN.Factory != No || s.PUK.TriesLeft != 3 || s.ManagementKeyFactory != No {
		t.Errorf("%+v", s)
	}
	if text := s.String(); !strings.Contains(text, "slot 83 (row 2, openpgp-primary): no key; certificate: none") {
		t.Error(text)
	}
	if err := errors.Join(c.Close(), c.Close()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Look(ctx); !errors.Is(err, ErrEnded) {
		t.Errorf("after Close: %v", err)
	}
}

// Neither the card nor a copy of it prints what it remembers.
func TestACardPrintsNothingOfItself(t *testing.T) {
	c := newBench(t, ready()).open(JobAdopt)
	for _, got := range []string{fmt.Sprintf("%v %+v", c, c), fmt.Sprintf("%v %#v", *c, *c)} {
		if got != "rootcard.Card{} rootcard.Card{}" {
			t.Error(got)
		}
	}
}
