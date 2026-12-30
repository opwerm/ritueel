package rootcard

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"atoom.id/key/pivattest/pivtest"
	"atoom.id/key/yubikey"
	"atoom.id/key/yubikey/yubikeytest"
)

// called is the word of the person about the card of these tests.
var called = PersonCalledNew(serial)

// secretsSent counts the commands that carry or change a PIN, a PUK, a key or an object.
func (b *bench) secretsSent() (n int) {
	for _, c := range []yubikeytest.Command{yubikeytest.Verify, yubikeytest.ChangeReference, yubikeytest.ResetRetryCounter,
		yubikeytest.GenerateKey, yubikeytest.Authenticate, yubikeytest.PutData, yubikeytest.DeleteKey, yubikeytest.SetManagementKey} {
		n += b.received(c)
	}
	return n
}

// onlyThePIN says that nothing but the PIN of the card can have changed.
func (b *bench) onlyThePIN() {
	b.t.Helper()
	for _, c := range []yubikeytest.Command{yubikeytest.ResetRetryCounter, yubikeytest.GenerateKey, yubikeytest.Authenticate,
		yubikeytest.PutData, yubikeytest.DeleteKey, yubikeytest.SetManagementKey} {
		if n := b.received(c); n != 0 {
			b.t.Errorf("the card got the command %#x %d times", byte(c), n)
		}
	}
	if s := b.sim.State(); s.PUK.TriesLeft != 3 || !s.PUK.Factory || !s.ManagementKeyFactory {
		b.t.Errorf("the PUK or the management key changed: %+v", s)
	}
}

// spendPIN leaves the PIN with the number of tries.
func (b *bench) spendPIN(left int) {
	b.t.Helper()
	setup, err := b.raw().CardSetup()
	if err != nil {
		b.t.Fatal(err)
	}
	for range 3 - left {
		if err := setup.ChangePin(ctx, wrong, pin, true); !errors.Is(err, yubikey.ErrCardWrongSecret) {
			b.t.Fatalf("spending a try: %v", err)
		}
	}
}

// noPINInText says that an error holds none of the PINs.
func noPINInText(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	for _, text := range []string{err.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err)} {
		for _, p := range []string{string(pin), string(wrong), factoryPIN} {
			if strings.Contains(text, p) {
				t.Error("a text shows a PIN")
			}
		}
	}
}

// A new PIN is judged without a card, and the refusal says the limits and why.
func TestPINFits(t *testing.T) {
	for name, tc := range map[string]struct {
		pin  string
		want error
	}{
		"six":                  {"246813", nil},
		"eight, not digits":    {"a B-c_9!", nil},
		"none":                 {"", ErrPINLength},
		"four":                 {"2468", ErrPINLength},
		"five":                 {"24681", ErrPINLength},
		"nine":                 {"246813579", ErrPINLength},
		"an accent":            {"caf\u00e9bar", ErrPINCharacter},
		"a new line":           {"24681\n", ErrPINCharacter},
		"the filler of a card": {"246813\xff\xff", ErrPINCharacter},
		"the factory PIN":      {factoryPIN, ErrFactoryPIN},
	} {
		if err := PINFits([]byte(tc.pin)); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, part := range []string{"6 to 8", "the card accepts no other length", "no try is spent"} {
		if !strings.Contains(ErrPINLength.Error(), part) {
			t.Errorf("%q does not say %q", ErrPINLength, part)
		}
	}
}

func TestSetThePINOfANewCard(t *testing.T) {
	b := newBench(t, pivtest.Options{})
	c := b.open(JobSetPIN)
	out, err := c.SetPIN(ctx, called, pin)
	if err != nil || out != Changed {
		t.Fatal(out, err)
	}
	if s := b.sim.State(); !b.sim.PINIs(pin) || s.PIN.Factory || s.PIN.TriesLeft != 3 {
		t.Errorf("%+v", s.PIN)
	}
	if n := b.received(yubikeytest.ChangeReference); n != 1 {
		t.Errorf("the PIN was changed %d times", n)
	}
	b.onlyThePIN()
	// A second call finds a card that is not new, and the PIN is not sent again in this run.
	sent := b.secretsSent()
	_, err = c.SetPIN(ctx, called, pin)
	wantError(t, err, ErrNotNew, Unchanged, false, -1)
	if b.secretsSent() != sent {
		t.Error("a PIN was sent again")
	}
	_, _, err = c.ResumePIN(ctx, called, pin)
	wantError(t, err, ErrSentBefore, Unchanged, false, -1)
	// The one command more is the end of the verification, which carries no PIN.
	if b.secretsSent() > sent+1 {
		t.Error("a PIN was sent again")
	}
	// The driver holds no PIN after the job.
	if s, err := c.svc.Unlocker().Status(ctx); err != nil || !s.Locked {
		t.Errorf("the driver holds the PIN: %v, %v", !s.Locked, err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	// The next run finds that there is nothing to do, and the card is ready for its adoption.
	c = b.open(JobSetPIN)
	found, out, err := c.ResumePIN(ctx, called, pin)
	if found != FoundNew || out != Unchanged || err != nil || b.received(yubikeytest.ChangeReference) != 1 {
		t.Error(found, out, err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	b.open(JobAdopt)
}

// Everything that is known without the card is refused before the card is asked, in both ways.
func TestAPINSetUpRefusesBeforeTheCardIsAsked(t *testing.T) {
	for name, tc := range map[string]struct {
		said CalledNew
		pin  string
		want error
	}{
		"nobody called it new":   {CalledNew{}, string(pin), ErrNotCalledNew},
		"the word about another": {PersonCalledNew(serial + 1), string(pin), ErrNotCalledNew},
		"four characters":        {called, "2468", ErrPINLength},
		"nine characters":        {called, "246813579", ErrPINLength},
		"an accent":              {called, "caf\u00e9bar", ErrPINCharacter},
		"the factory PIN":        {called, factoryPIN, ErrFactoryPIN},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t, pivtest.Options{})
			c := b.open(JobSetPIN)
			asked := b.received(yubikeytest.AnyCommand)
			out, err := c.SetPIN(ctx, tc.said, []byte(tc.pin))
			wantError(t, err, tc.want, Unchanged, false, -1)
			found, out2, err2 := c.ResumePIN(ctx, tc.said, []byte(tc.pin))
			wantError(t, err2, tc.want, Unchanged, false, -1)
			if out != Unchanged || out2 != Unchanged || found != FoundUnknown {
				t.Error(out, out2, found)
			}
			if b.received(yubikeytest.AnyCommand) != asked || !b.sim.State().PIN.Factory {
				t.Error("the card was asked")
			}
			if strings.Contains(err.Error()+err2.Error(), tc.pin) {
				t.Error("a text shows the PIN")
			}
		})
	}
}

// A card with a PIN of its own is sent no factory PIN, whatever the person said.
func TestACardThatIsNotNewIsSentNoFactoryPIN(t *testing.T) {
	b := newBench(t, unadopted())
	c := b.open(JobSetPIN)
	before := b.secretsSent()
	out, err := c.SetPIN(ctx, called, []byte("975310"))
	wantError(t, err, ErrNotNew, Unchanged, false, -1)
	if out != Unchanged || b.secretsSent() != before || !b.sim.PINIs(pin) {
		t.Error("the card was sent something")
	}

	// To finish, the typed PIN goes once, and no factory PIN after its refusal.
	found, out, err := c.ResumePIN(ctx, called, wrong)
	noPINInText(t, err)
	wantError(t, err, ErrNeither, Unchanged, true, 2)
	if found != FoundNeither || out != Unchanged || !WrongSecret(err) {
		t.Error(found, out, err)
	}
	if n := b.received(yubikeytest.ChangeReference); n != 0 || b.sim.State().PIN.TriesLeft != 2 {
		t.Errorf("%d changes, %+v", n, b.sim.State().PIN)
	}
	// The next one is refused, also with the right PIN: three tries are the floor of every job of this package.
	_, _, err = c.ResumePIN(ctx, called, pin)
	wantError(t, err, ErrTriesLow, Unchanged, false, 2)
	if b.sim.State().PIN.TriesLeft != 2 {
		t.Error("a PIN was sent")
	}
	b.onlyThePIN()
}

func TestNoFactoryPINIsSentWithFewerThanThreeTries(t *testing.T) {
	for left := range 3 {
		b := newBench(t, pivtest.Options{})
		b.spendPIN(left)
		c := b.open(JobSetPIN)
		before := b.secretsSent()
		_, err := c.SetPIN(ctx, called, pin)
		wantError(t, err, ErrTriesLow, Unchanged, false, left)
		_, _, err = c.ResumePIN(ctx, called, pin)
		wantError(t, err, ErrTriesLow, Unchanged, false, left)
		if b.secretsSent() != before || b.sim.State().PIN.TriesLeft != left {
			t.Errorf("with %d tries a PIN was sent", left)
		}
	}
}

func TestACardThatDoesNotSayWhichPINItHas(t *testing.T) {
	for _, resume := range []bool{false, true} {
		b := newBench(t, pivtest.Options{})
		c := b.open(JobSetPIN)
		before := b.received(yubikeytest.ChangeReference)
		b.sim.Answer(yubikeytest.Point{Command: yubikeytest.GetMetadata}, 0x6D00, false)
		var err error
		if resume {
			_, _, err = c.ResumePIN(ctx, called, pin)
		} else {
			_, err = c.SetPIN(ctx, called, pin)
		}
		wantError(t, err, ErrNotReported, Unchanged, false, -1)
		if b.received(yubikeytest.ChangeReference) != before || !b.sim.State().PIN.Factory {
			t.Error("a PIN was sent")
		}
	}
}

// A card may hold a new PIN to a rule of its own. The factory PIN stays, and is not sent again in this run.
func TestACardWithARuleOfItsOwnForAPIN(t *testing.T) {
	b := newBench(t, pivtest.Options{})
	c := b.open(JobSetPIN)
	b.sim.Answer(yubikeytest.Point{Command: yubikeytest.ChangeReference}, 0x6985, false)
	out, err := c.SetPIN(ctx, called, pin)
	noPINInText(t, err)
	if !errors.Is(err, ErrPINRule) || out != Unchanged || !b.sim.State().PIN.Factory {
		t.Error(out, err)
	}
}

// The check of the new PIN fails after the card took the change: the text says that the PIN changed.
func TestTheCheckOfANewPINFails(t *testing.T) {
	b := newBench(t, pivtest.Options{})
	c := b.open(JobSetPIN)
	b.sim.Answer(yubikeytest.Point{Command: yubikeytest.Verify}, 0x6581, false)
	out, err := c.SetPIN(ctx, called, pin)
	noPINInText(t, err)
	if out != Changed || !errors.Is(err, ErrPINUnchecked) || !b.sim.PINIs(pin) {
		t.Error(out, err)
	}
}

// The factory PIN goes to the card once in a run, also when its first answer was lost.
func TestTheFactoryPINIsSentOnceInARun(t *testing.T) {
	b := newBench(t, pivtest.Options{})
	c := b.open(JobSetPIN)
	b.sim.PullBefore(yubikeytest.Point{Command: yubikeytest.ChangeReference})
	out, err := c.SetPIN(ctx, called, pin)
	noPINInText(t, err)
	if out != Unknown || !errors.Is(err, yubikey.ErrCardOutcomeUnknown) {
		t.Fatal(out, err)
	}
	b.sim.Insert()
	sent := b.received(yubikeytest.ChangeReference)
	_, err = c.SetPIN(ctx, called, pin)
	wantError(t, err, ErrSentBefore, Unchanged, false, -1)
	_, _, err = c.ResumePIN(ctx, called, pin)
	wantError(t, err, ErrSentBefore, Unchanged, false, -1)
	if b.received(yubikeytest.ChangeReference) != sent {
		t.Error("the factory PIN was sent again")
	}
}

// The job sets the PIN and does nothing else, and no other job sets it.
func TestTheJobOfThePINIsItsOwn(t *testing.T) {
	b := newBench(t, pivtest.Options{})
	c := b.open(JobSetPIN)
	before := b.secretsSent()
	_, err := c.ChangePUK(ctx, factory, newPUK)
	wantError(t, err, ErrJob, Unchanged, false, -1)
	_, err = c.ChangeManagementKey(ctx, oldKey, newKey)
	wantError(t, err, ErrJob, Unchanged, false, -1)
	_, _, err = c.MakeKey(ctx, oldKey)
	wantError(t, err, ErrJob, Unchanged, false, -1)
	wantError(t, c.Unlock(ctx, pin), ErrJob, Unchanged, false, -1)
	if b.secretsSent() != before {
		t.Error("a refused call reached the card")
	}

	b = newBench(t, ready())
	for _, job := range []Job{JobAdopt, JobBirth, JobSign} {
		c := b.open(job)
		before := b.secretsSent()
		_, err := c.SetPIN(ctx, called, pin)
		wantError(t, err, ErrJob, Unchanged, false, -1)
		_, _, err = c.ResumePIN(ctx, called, pin)
		wantError(t, err, ErrJob, Unchanged, false, -1)
		if b.secretsSent() != before {
			t.Errorf("job %d: a PIN was sent", job)
		}
	}
}

// pull is a place where the card is pulled out: before the command with the number at, or after it. at 0 is no pull.
type pull struct {
	at    int
	after bool
}

// The card is pulled out before and after every command of the first run. After each stop it has the factory PIN or the
// typed one, with all its tries, and nothing else can differ. So from one stop of each kind, the card is pulled out
// before and after every command of the run that finishes. The next run that is not cut ends with the typed PIN.
func TestAPINSetUpThatIsCutAnywhere(t *testing.T) {
	pulls := 0
	stops := map[bool]pull{} // whether the card has the typed PIN, and a first pull that leaves it so
	story := func(first, second pull) bool {
		b := newBench(t, pivtest.Options{})
		name := fmt.Sprintf("first %+v, second %+v", first, second)
		for i, p := range []pull{first, second} {
			if p.at == 0 {
				continue
			}
			c := b.open(JobSetPIN)
			changes := b.received(yubikeytest.ChangeReference)
			point := yubikeytest.Point{Command: yubikeytest.AnyCommand, N: p.at}
			if p.after {
				b.sim.PullAfter(point)
			} else {
				b.sim.PullBefore(point)
			}
			var out Outcome
			var err error
			if i == 0 {
				out, err = c.SetPIN(ctx, called, pin)
			} else {
				_, out, err = c.ResumePIN(ctx, called, pin)
			}
			noPINInText(t, err)
			if !b.sim.Pulled() {
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				return false
			}
			pulls++
			b.sim.Insert()
			_ = c.Close()
			has := b.sim.PINIs(pin)
			if s := b.sim.State().PIN; s.TriesLeft != 3 || s.Factory == has {
				t.Fatalf("%s: after run %d: %+v", name, i+1, s)
			}
			if i == 0 {
				stops[has] = p
			}
			if n := b.received(yubikeytest.ChangeReference) - changes; n > 1 {
				t.Fatalf("%s: run %d sent the factory PIN %d times", name, i+1, n)
			}
			// What the caller is told is never better than what the card has.
			if out == Changed && !has || i == 0 && out == Unchanged && has || err == nil && !has {
				t.Fatalf("%s: run %d says %v and %v, and the card has the new PIN: %v", name, i+1, out, err, has)
			}
		}
		c := b.open(JobSetPIN)
		had := b.sim.PINIs(pin)
		found, out, err := c.ResumePIN(ctx, called, pin)
		if err != nil || had && (found != FoundNew || out != Unchanged) || !had && (found != FoundCurrent || out != Changed) {
			t.Fatalf("%s: the last run: %v, %v, %v", name, found, out, err)
		}
		if s := b.sim.State().PIN; !b.sim.PINIs(pin) || s.TriesLeft != 3 {
			t.Fatalf("%s: at the end: %+v", name, s)
		}
		b.onlyThePIN()
		_ = c.Close()
		return true
	}
	for _, after := range []bool{false, true} {
		for at := 1; story(pull{at, after}, pull{}); at++ {
		}
	}
	if len(stops) != 2 {
		t.Fatalf("the stops left the card in %d states", len(stops))
	}
	alone := pulls
	for _, first := range []pull{stops[false], stops[true]} {
		for _, after := range []bool{false, true} {
			for at := 1; story(first, pull{at, after}); at++ {
			}
		}
	}
	t.Logf("%d pulls of the first run, %d in all", alone, pulls)
	if alone < 10 {
		t.Errorf("only %d pulls of the first run", alone)
	}
}
