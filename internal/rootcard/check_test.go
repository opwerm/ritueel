package rootcard

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"atoom.id/key/pivattest/pivtest"
	"atoom.id/key/yubikey/yubikeytest"
)

// tries is what the card says is left of its PIN.
func (b *bench) tries() int { return b.sim.State().PIN.TriesLeft }

// The PIN goes to a card with two tries or more, and a right one gives the card all of them again. With one try or none
// nothing is sent.
func TestCheckPINByTheTriesOfTheCard(t *testing.T) {
	for left := range 4 {
		b := newBench(t, ready())
		b.spendPIN(left)
		c := b.open(JobCheckPIN)
		err := c.CheckPIN(ctx, slices.Clone(pin))
		if left >= 2 {
			if err != nil || b.tries() != 3 {
				t.Errorf("%d tries: %v, %d left", left, err, b.tries())
			}
			continue
		}
		wantError(t, err, ErrCheckTries, Unchanged, false, left)
		// the right PIN would have given the card its tries again
		if b.tries() != left {
			t.Errorf("%d tries: a PIN was sent", left)
		}
	}
}

// A wrong PIN is sent once. After it the card has one try, and no card of a later run is sent a PIN.
func TestCheckPINWithAWrongPIN(t *testing.T) {
	b := newBench(t, ready())
	c := b.open(JobCheckPIN)
	err := c.CheckPIN(ctx, slices.Clone(wrong))
	noPINInText(t, err)
	wantError(t, err, nil, Unchanged, true, 2)
	if !WrongSecret(err) || b.tries() != 2 {
		t.Fatal(err, b.tries())
	}
	// one open card sends one PIN
	wantError(t, c.CheckPIN(ctx, slices.Clone(pin)), ErrSentBefore, Unchanged, false, -1)
	if b.tries() != 2 {
		t.Fatal("a second PIN was sent")
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}

	err = b.open(JobCheckPIN).CheckPIN(ctx, slices.Clone(wrong))
	noPINInText(t, err)
	wantError(t, err, nil, Unchanged, true, 1)
	err = b.open(JobCheckPIN).CheckPIN(ctx, slices.Clone(pin))
	wantError(t, err, ErrCheckTries, Unchanged, false, 1)
	if b.tries() != 1 {
		t.Error("a PIN was sent to a card with one try")
	}
}

func TestCheckPINRefusesBeforeTheCardIsAsked(t *testing.T) {
	for name, tc := range map[string]struct {
		pin  string
		want error
	}{
		"nothing":         {"", ErrPINLength},
		"five characters": {"24681", ErrPINLength},
		"nine characters": {"246813579", ErrPINLength},
		"the factory PIN": {factoryPIN, ErrFactoryPIN},
	} {
		b := newBench(t, ready())
		c := b.open(JobCheckPIN)
		asked := b.received(yubikeytest.AnyCommand)
		err := c.CheckPIN(ctx, []byte(tc.pin))
		wantError(t, err, tc.want, Unchanged, false, -1)
		if b.received(yubikeytest.AnyCommand) != asked {
			t.Errorf("%s: the card was asked", name)
		}
		if tc.pin != "" && strings.Contains(err.Error(), tc.pin) {
			t.Errorf("%s: a text shows the PIN", name)
		}
	}
}

func TestCheckPINOfACardThatIsPulled(t *testing.T) {
	// before the check: nothing is sent
	b := newBench(t, ready())
	c := b.open(JobCheckPIN)
	b.sim.PullBefore(yubikeytest.Point{Command: yubikeytest.AnyCommand})
	err := c.CheckPIN(ctx, slices.Clone(wrong))
	noPINInText(t, err)
	var e *Error
	if !errors.As(err, &e) || e.TryMayBeSpent || e.Outcome != Unchanged {
		t.Fatal(err)
	}
	b.sim.Insert()
	if b.tries() != 3 {
		t.Error("a try was spent")
	}

	// cut at each VERIFY, the one that carries the PIN too: the PIN is never sent twice, and a try that may be spent
	// is said
	unknown := false
	for n := 1; n <= 8; n++ {
		b = newBench(t, ready())
		c = b.open(JobCheckPIN)
		b.sim.PullAfter(yubikeytest.Point{Command: yubikeytest.Verify, N: n})
		err = c.CheckPIN(ctx, slices.Clone(wrong))
		noPINInText(t, err)
		b.sim.Insert()
		if b.tries() < 2 {
			t.Fatalf("cut %d: the PIN went twice", n)
		}
		if err == nil {
			t.Fatalf("cut %d: a wrong PIN was taken", n)
		}
		if b.tries() == 2 {
			if !errors.As(err, &e) || !e.TryMayBeSpent {
				t.Errorf("cut %d: a try was spent, and the error does not say it: %v", n, err)
			}
			unknown = unknown || !WrongSecret(err)
		}
	}
	if !unknown {
		t.Error("no cut lost the answer to the PIN")
	}
}

func TestCheckPINGoesToNoOtherCard(t *testing.T) {
	b := newBench(t, ready())
	c := b.open(JobCheckPIN)
	c.o.Serial++ // the card at the port is not the one that was asked for
	wantError(t, c.CheckPIN(ctx, slices.Clone(wrong)), ErrWrongCard, Unchanged, false, -1)
	if b.tries() != 3 {
		t.Error("another card was sent a PIN")
	}
}

// The job checks the PIN and does nothing else, and no other job checks it this way.
func TestTheJobOfTheCheckIsItsOwn(t *testing.T) {
	b := newBench(t, ready())
	c := b.open(JobCheckPIN)
	before := b.secretsSent()
	_, err := c.ChangePUK(ctx, puk, newPUK)
	wantError(t, err, ErrJob, Unchanged, false, -1)
	_, err = c.ChangeManagementKey(ctx, oldKey, newKey)
	wantError(t, err, ErrJob, Unchanged, false, -1)
	_, _, err = c.MakeKey(ctx, oldKey)
	wantError(t, err, ErrJob, Unchanged, false, -1)
	_, err = c.SetPIN(ctx, called, []byte("975310"))
	wantError(t, err, ErrJob, Unchanged, false, -1)
	wantError(t, c.Unlock(ctx, pin), ErrJob, Unchanged, false, -1)
	if b.secretsSent() != before {
		t.Error("something was sent")
	}
	for _, job := range []Job{JobAdopt, JobBirth, JobSign, JobSetPIN} {
		card := ready()
		if job == JobSetPIN {
			card = pivtest.Options{}
		}
		other := newBench(t, card)
		wantError(t, other.open(job).CheckPIN(ctx, slices.Clone(pin)), ErrJob, Unchanged, false, -1)
	}
}
