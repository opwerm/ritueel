package rootcard

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"atoom.id/key/pivattest/pivtest"
	"atoom.id/key/yubikey/yubikeytest"
)

var nextPIN = []byte("975310")

// locked is a bench with a card that holds a key and whose PIN has no try left.
func locked(t *testing.T) (*bench, Born) {
	t.Helper()
	b := newBench(t, ready())
	born := b.born()
	b.spendPIN(0)
	return b, born
}

// unblocks counts the commands that carry the PUK and the new PIN.
func (b *bench) unblocks() int { return b.received(yubikeytest.ResetRetryCounter) }

// noSecretInText says that an error holds no PIN and no PUK.
func noSecretInText(t *testing.T, err error) {
	t.Helper()
	noPINInText(t, err)
	if err == nil {
		return
	}
	for _, text := range []string{err.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err)} {
		for _, secret := range [][]byte{puk, newPUK, nextPIN} {
			if strings.Contains(text, string(secret)) {
				t.Error("a text shows a secret")
			}
		}
	}
}

// A locked card gets the new PIN, which is proven once, and all tries of both. Its keys, their certificates, the PUK and
// the management key are as they were.
func TestUnblockPINChangesThePINAlone(t *testing.T) {
	b, born := locked(t)
	c := b.open(JobUnblockPIN)
	before, slot := look(t, c)
	if before.PIN.TriesLeft != 0 || !bytes.Equal(slot.SPKI, born.SPKI) {
		t.Fatal("the card is not locked, or has no key")
	}
	checked := b.received(yubikeytest.Verify)
	others := map[yubikeytest.Command]int{}
	for _, x := range []yubikeytest.Command{yubikeytest.ChangeReference, yubikeytest.GenerateKey, yubikeytest.Authenticate, yubikeytest.PutData,
		yubikeytest.DeleteKey, yubikeytest.SetManagementKey} {
		others[x] = b.received(x)
	}
	givenPUK, givenPIN := slices.Clone(puk), slices.Clone(nextPIN)
	out, err := c.UnblockPIN(ctx, givenPUK, givenPIN)
	if err != nil || out != Changed {
		t.Fatal(out, err)
	}
	if b.unblocks() != 1 || b.received(yubikeytest.Verify) == checked {
		t.Errorf("%d unblocks, and the new PIN was proven: %v", b.unblocks(), b.received(yubikeytest.Verify) > checked)
	}
	if !bytes.Equal(givenPUK, puk) || !bytes.Equal(givenPIN, nextPIN) {
		t.Error("a value of the caller was written")
	}
	after, _ := look(t, c)
	if !reflect.DeepEqual(after.Slots, before.Slots) {
		t.Errorf("the slots changed:\n%v\n%v", before, after)
	}
	if after.PIN.TriesLeft != 3 || after.PUK.TriesLeft != 3 || !b.sim.PINIs(nextPIN) || !b.sim.PUKIs(puk) || !b.sim.ManagementKeyIs(oldKey) {
		t.Errorf("after the unblock: %v", after)
	}
	for x, n := range others {
		if b.received(x) != n {
			t.Errorf("the card got the command %#x", byte(x))
		}
	}

	// the key signs with the new PIN
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	signs := b.open(JobSign)
	if err := signs.Unlock(ctx, nextPIN); err != nil {
		t.Fatal(err)
	}
	if _, err := signs.Signer(ctx, born.SPKI, func() {}); err != nil {
		t.Fatal(err)
	}
}

// A PIN with a try left is not unblocked: nothing is sent.
func TestUnblockPINOnlyWithNoTryLeft(t *testing.T) {
	for left := 1; left <= 3; left++ {
		b := newBench(t, ready())
		b.spendPIN(left)
		out, err := b.open(JobUnblockPIN).UnblockPIN(ctx, puk, nextPIN)
		wantError(t, err, ErrPINNotBlocked, Unchanged, false, left)
		if out != Unchanged || b.unblocks() != 0 || b.tries() != left || !b.sim.PINIs(pin) {
			t.Errorf("%d tries: something was sent", left)
		}
	}
}

// The PUK needs all its three tries. A last try is never sent, and a blocked PUK is an error of its own.
func TestUnblockPINByTheTriesOfThePUK(t *testing.T) {
	for left, want := range map[int]error{2: ErrTriesLow, 1: ErrTriesLow, 0: ErrPUKBlocked} {
		b := newBench(t, ready())
		b.spendPIN(0)
		b.spendPUK(max(left, 1))
		if left == 0 {
			setup, err := b.raw().CardSetup()
			if err != nil {
				t.Fatal(err)
			}
			if err := setup.CheckPuk(ctx, []byte("00000000"), true); err == nil {
				t.Fatal("a wrong PUK was taken")
			}
		}
		out, err := b.open(JobUnblockPIN).UnblockPIN(ctx, puk, nextPIN)
		wantError(t, err, want, Unchanged, false, left)
		if out != Unchanged || b.unblocks() != 0 || b.tries() != 0 || b.sim.State().PUK.TriesLeft != left {
			t.Errorf("%d tries of the PUK: something was sent", left)
		}
	}
}

// A wrong PUK is sent once. After it the card has two tries of the PUK, so no later run sends one.
func TestUnblockPINWithAWrongPUK(t *testing.T) {
	b, _ := locked(t)
	c := b.open(JobUnblockPIN)
	out, err := c.UnblockPIN(ctx, newPUK, nextPIN)
	noSecretInText(t, err)
	wantError(t, err, nil, Unchanged, true, 2)
	if out != Unchanged || !WrongSecret(err) || b.unblocks() != 1 || b.tries() != 0 {
		t.Fatal(out, err)
	}
	// one open card sends one PUK, the right one too
	_, err = c.UnblockPIN(ctx, puk, nextPIN)
	wantError(t, err, ErrSentBefore, Unchanged, false, -1)
	_, err = b.open(JobUnblockPIN).UnblockPIN(ctx, puk, nextPIN)
	wantError(t, err, ErrTriesLow, Unchanged, false, 2)
	if b.unblocks() != 1 {
		t.Error("a second PUK was sent")
	}
}

func TestUnblockPINRefusesBeforeTheCardIsAsked(t *testing.T) {
	for name, tc := range map[string]struct {
		puk, pin string
		want     error
	}{
		"no PIN":            {string(puk), "", ErrPINLength},
		"five characters":   {string(puk), "97531", ErrPINLength},
		"nine characters":   {string(puk), "975310864", ErrPINLength},
		"an accent":         {string(puk), "97531é", ErrPINCharacter},
		"the factory PIN":   {string(puk), factoryPIN, ErrFactoryPIN},
		"no PUK":            {"", string(nextPIN), ErrPUKForm},
		"a short PUK":       {"13572", string(nextPIN), ErrPUKForm},
		"the factory PUK":   {string(factory), string(nextPIN), ErrPUKForm},
		"a PUK of 9 digits": {"135724680", string(nextPIN), ErrPUKForm},
	} {
		b := newBench(t, ready())
		b.spendPIN(0)
		c := b.open(JobUnblockPIN)
		asked := b.received(yubikeytest.AnyCommand)
		_, err := c.UnblockPIN(ctx, []byte(tc.puk), []byte(tc.pin))
		wantError(t, err, tc.want, Unchanged, false, -1)
		noSecretInText(t, err)
		if b.received(yubikeytest.AnyCommand) != asked {
			t.Errorf("%s: the card was asked", name)
		}
	}
}

// A card that refuses the new PIN under a rule of its own keeps its state, and the error says that it is the PIN.
func TestUnblockPINThatTheCardRefusesByARule(t *testing.T) {
	b, _ := locked(t)
	c := b.open(JobUnblockPIN)
	b.sim.Answer(yubikeytest.Point{Command: yubikeytest.ResetRetryCounter}, 0x6985, false)
	out, err := c.UnblockPIN(ctx, puk, nextPIN)
	noSecretInText(t, err)
	if out != Unchanged || !errors.Is(err, ErrPINRule) || b.tries() != 0 {
		t.Fatal(out, err)
	}
}

func TestUnblockPINGoesToNoOtherCard(t *testing.T) {
	b, _ := locked(t)
	c := b.open(JobUnblockPIN)
	c.o.Serial++ // the card at the port is not the one that was asked for
	_, err := c.UnblockPIN(ctx, puk, nextPIN)
	wantError(t, err, ErrWrongCard, Unchanged, false, -1)
	if b.unblocks() != 0 {
		t.Error("another card was sent a PUK")
	}
}

// The card is pulled out before and after every command of the job. The PUK is never sent twice, the outcome never says
// more than is so, and what the next run finds is one of two: a locked card, which it unlocks, or a card with the new PIN.
func TestUnblockPINOfACardThatIsPulled(t *testing.T) {
	seen := map[Outcome]bool{}
	whole := 0
	for _, after := range []bool{false, true} {
		for n := 1; ; n++ {
			b, born := locked(t)
			c := b.open(JobUnblockPIN)
			at := yubikeytest.Point{Command: yubikeytest.AnyCommand, N: n}
			if after {
				b.sim.PullAfter(at)
			} else {
				b.sim.PullBefore(at)
			}
			out, err := c.UnblockPIN(ctx, puk, nextPIN)
			if err == nil {
				if out != Changed || !b.sim.PINIs(nextPIN) {
					t.Fatalf("cut %d: %v with no error", n, out)
				}
				whole++
				break // the job ended before the cut, or with it
			}
			name := fmt.Sprintf("cut %d, after %v", n, after)
			noSecretInText(t, err)
			var e *Error
			if !errors.As(err, &e) || e.Outcome != out {
				t.Fatalf("%s: %v", name, err)
			}
			seen[out] = true
			b.sim.Insert()
			set := b.tries() != 0
			switch {
			case set != b.sim.PINIs(nextPIN), b.unblocks() > 1, !b.sim.PUKIs(puk):
				t.Fatalf("%s: tries %d, unblocks %d", name, b.tries(), b.unblocks())
			case set && out == Unchanged, !set && out == Changed:
				t.Errorf("%s: the card has the new PIN: %v, and the outcome is %v", name, set, out)
			case errors.Is(err, ErrPINUnchecked) != (out == Changed):
				t.Errorf("%s: %v: %v", name, out, err)
			}

			next := b.open(JobUnblockPIN)
			out, err = next.UnblockPIN(ctx, puk, nextPIN)
			if set {
				if out != Unchanged || !errors.Is(err, ErrPINNotBlocked) {
					t.Errorf("%s: the next run: %v %v", name, out, err)
				}
				if err := next.Close(); err != nil {
					t.Fatal(err)
				}
				if err := b.open(JobCheckPIN).CheckPIN(ctx, nextPIN); err != nil {
					t.Errorf("%s: the check of the new PIN: %v", name, err)
				}
			} else if err != nil || out != Changed {
				t.Errorf("%s: the next run: %v %v", name, out, err)
			}
			_ = next.Close()
			if _, slot := look(t, b.open(JobCheckPIN)); !bytes.Equal(slot.SPKI, born.SPKI) {
				t.Errorf("%s: the key changed", name)
			}
			if n > 60 {
				t.Fatal("the job never ends")
			}
		}
	}
	if whole != 2 || !seen[Unknown] || !seen[Unchanged] || !seen[Changed] {
		t.Errorf("outcomes seen: %v, whole runs %d", seen, whole)
	}
}

// The job unblocks the PIN and does nothing else, and no other job unblocks it.
func TestTheJobOfTheUnblockIsItsOwn(t *testing.T) {
	b, born := locked(t)
	c := b.open(JobUnblockPIN)
	before := b.secretsSent()
	_, err := c.ChangePUK(ctx, puk, newPUK)
	wantError(t, err, ErrJob, Unchanged, false, -1)
	_, err = c.ProvePUK(ctx, puk)
	wantError(t, err, ErrJob, Unchanged, false, -1)
	_, err = c.ChangeManagementKey(ctx, oldKey, newKey)
	wantError(t, err, ErrJob, Unchanged, false, -1)
	_, _, err = c.MakeKey(ctx, oldKey)
	wantError(t, err, ErrJob, Unchanged, false, -1)
	_, err = c.DeleteHalfBorn(ctx, c.Slot(), born.SPKI, [][]byte{}, oldKey)
	wantError(t, err, ErrJob, Unchanged, false, -1)
	wantError(t, c.CheckPIN(ctx, pin), ErrJob, Unchanged, false, -1)
	wantError(t, c.Unlock(ctx, pin), ErrJob, Unchanged, false, -1)
	if b.secretsSent() != before {
		t.Error("something was sent")
	}
	for _, job := range []Job{JobAdopt, JobBirth, JobSign, JobSetPIN, JobCheckPIN} {
		card := ready()
		if job == JobSetPIN {
			card = pivtest.Options{}
		}
		other := newBench(t, card)
		out, err := other.open(job).UnblockPIN(ctx, puk, nextPIN)
		wantError(t, err, ErrJob, Unchanged, false, -1)
		if out != Unchanged || other.unblocks() != 0 {
			t.Errorf("job %d unblocked a PIN", job)
		}
	}
}

// A card with the factory PUK was not adopted, and the job does not open it.
func TestTheUnblockOpensNoCardWithAFactoryValue(t *testing.T) {
	b := newBench(t, unadopted())
	b.spendPIN(0)
	if _, err := Open(ctx, b.options(JobUnblockPIN)); !errors.Is(err, ErrFactory) {
		t.Fatal(err)
	}
}
