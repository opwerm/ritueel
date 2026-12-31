package rootcard

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"atoom.id/key/yubikey"
	"atoom.id/key/yubikey/yubikeytest"
)

// untouched says that an adoption made, wrote and deleted nothing, and left the PIN.
func untouched(t *testing.T, b *bench) {
	t.Helper()
	if b.received(yubikeytest.GenerateKey)+b.received(yubikeytest.PutData)+b.received(yubikeytest.DeleteKey)+
		b.received(yubikeytest.ResetRetryCounter) != 0 {
		t.Error("an adoption wrote a key or an object, or unblocked the PIN")
	}
	if st := b.sim.State(); !b.sim.PINIs(pin) || st.PIN.TriesLeft != 3 {
		t.Error("the PIN is not as before")
	}
}

func TestAdoption(t *testing.T) {
	b := newBench(t, unadopted())
	c := b.open(JobAdopt)
	if out, err := c.ChangePUK(ctx, factory, newPUK); err != nil || out != Changed {
		t.Fatal(out, err)
	}
	sent := b.received(yubikeytest.ChangeReference)
	state, err := c.ProvePUK(ctx, newPUK)
	if err != nil || state != PUKProven || b.received(yubikeytest.ChangeReference) != sent+1 {
		t.Errorf("the proof of the new PUK: %v, %v", state, err)
	}
	if out, err := c.ChangeManagementKey(ctx, []byte("\x01\x02\x03\x04\x05\x06\x07\x08\x01\x02\x03\x04\x05\x06\x07\x08\x01\x02\x03\x04\x05\x06\x07\x08"), newKey); err != nil || out != Changed {
		t.Fatal(out, err)
	}
	if err := c.ProveManagementKey(ctx, newKey); err != nil {
		t.Fatal(err)
	}
	if !b.sim.PUKIs(newPUK) || !b.sim.ManagementKeyIs(newKey) {
		t.Error("the card does not have the new values")
	}
	untouched(t, b)
}

func TestProofOfAPUK(t *testing.T) {
	b := newBench(t, ready())
	c := b.open(JobAdopt)
	if state, err := c.ProvePUK(ctx, puk); err != nil || state != PUKProven {
		t.Fatal(state, err)
	}
	_, err := c.ProvePUK(ctx, puk)
	wantError(t, err, ErrSentBefore, Unchanged, false, -1)
	state, err := c.ProvePUK(ctx, wrong)
	if state != PUKRefused {
		t.Error(state)
	}
	wantError(t, err, yubikey.ErrCardWrongSecret, Unchanged, true, 2)
	if got := b.received(yubikeytest.ChangeReference); got != 2 {
		t.Errorf("%d commands", got)
	}
	// The right value brings the tries back. The package refuses it at two tries, so the test goes past the floor.
	c.sent = map[[32]byte]bool{}
	if state, err := c.checkPUK(ctx, puk); err != nil || state != PUKProven || b.sim.State().PUK.TriesLeft != 3 {
		t.Error(state, err, b.sim.State().PUK.TriesLeft)
	}
	if !b.sim.PUKIs(puk) {
		t.Error("the proof changed the PUK")
	}
}

func TestAWrongPUKIsSentOnce(t *testing.T) {
	b := newBench(t, ready())
	c := b.open(JobAdopt)
	out, err := c.ChangePUK(ctx, wrong, newPUK)
	if out != Unchanged {
		t.Error(out)
	}
	wantError(t, err, yubikey.ErrCardWrongSecret, Unchanged, true, 2)
	if !strings.Contains(err.Error(), "tries left: 2") || strings.Contains(err.Error(), string(wrong)) {
		t.Error(err)
	}
	_, err = c.ChangePUK(ctx, wrong, newPUK)
	// Two tries are left: a new run would be refused for that alone.
	wantError(t, err, ErrTriesLow, Unchanged, false, 2)
	_, err = c.changePUK(ctx, wrong, newPUK)
	wantError(t, err, ErrSentBefore, Unchanged, false, -1)
	if got := b.received(yubikeytest.ChangeReference); got != 1 {
		t.Errorf("%d commands", got)
	}
	untouched(t, b)
}

func TestNoPUKIsSentWithFewerThanThreeTries(t *testing.T) {
	for _, left := range []int{1, 2} {
		b := newBench(t, ready())
		b.spendPUK(left)
		c := b.open(JobAdopt)
		sent := b.received(yubikeytest.ChangeReference)
		_, err := c.ChangePUK(ctx, puk, newPUK)
		wantError(t, err, ErrTriesLow, Unchanged, false, left)
		_, err = c.ProvePUK(ctx, puk)
		wantError(t, err, ErrTriesLow, Unchanged, false, left)
		_, _, err = c.ResumePUK(ctx, newPUK, puk)
		wantError(t, err, ErrTriesLow, Unchanged, false, left)
		if b.received(yubikeytest.ChangeReference) != sent || b.sim.State().PUK.TriesLeft != left {
			t.Errorf("with %d tries a PUK was sent", left)
		}
	}
}

func TestAStoppedChangeOfThePUK(t *testing.T) {
	for name, tc := range map[string]struct {
		after   bool
		found   Found
		changed Outcome
		sends   int
	}{
		"pulled before": {false, FoundCurrent, Changed, 2},
		"pulled after":  {true, FoundNew, Unchanged, 1},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t, ready())
			c := b.open(JobAdopt)
			point := yubikeytest.Point{Command: yubikeytest.ChangeReference}
			if tc.after {
				b.sim.PullAfter(point)
			} else {
				b.sim.PullBefore(point)
			}
			out, err := c.ChangePUK(ctx, puk, newPUK)
			// The driver cannot tell the two apart: the command was given to the reader.
			if out != Unknown || !errors.Is(err, yubikey.ErrCardOutcomeUnknown) {
				t.Fatal(out, err)
			}
			b.sim.Insert()
			// The same run does not send the current value again.
			_, err = c.ChangePUK(ctx, puk, newPUK)
			wantError(t, err, ErrSentBefore, Unchanged, false, -1)
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}

			c = b.open(JobAdopt)
			sent := b.received(yubikeytest.ChangeReference)
			found, out, err := c.ResumePUK(ctx, newPUK, puk)
			if found != tc.found || out != tc.changed || err != nil {
				t.Fatal(found, out, err)
			}
			if got := b.received(yubikeytest.ChangeReference) - sent; got != tc.sends {
				t.Errorf("%d commands", got)
			}
			if !b.sim.PUKIs(newPUK) || b.sim.State().PUK.TriesLeft != 3 {
				t.Errorf("tries %d", b.sim.State().PUK.TriesLeft)
			}
			untouched(t, b)
		})
	}
}

// A change that stopped before it was sent is finished with no proof: the card says that it has the factory PUK. So an
// end of the program in the middle of the work spends no try.
func TestAStoppedChangeOfTheFactoryPUKSpendsNoTry(t *testing.T) {
	b := newBench(t, unadopted())
	c := b.open(JobAdopt)
	sent := b.received(yubikeytest.ChangeReference)
	found, out, err := c.ResumePUK(ctx, newPUK, factory)
	if found != FoundCurrent || out != Changed || err != nil {
		t.Fatal(found, out, err)
	}
	if got := b.received(yubikeytest.ChangeReference) - sent; got != 1 {
		t.Errorf("%d commands", got)
	}
	if !b.sim.PUKIs(newPUK) || b.sim.State().PUK.TriesLeft != 3 {
		t.Errorf("tries %d", b.sim.State().PUK.TriesLeft)
	}
	untouched(t, b)
}

func TestACardThatTakesNeitherPUK(t *testing.T) {
	b := newBench(t, ready())
	c := b.open(JobAdopt)
	found, _, err := c.ResumePUK(ctx, newPUK, wrong)
	if found != FoundNeither {
		t.Error(found)
	}
	wantError(t, err, ErrNeither, Unchanged, true, 1)
	if got := b.received(yubikeytest.ChangeReference); got != 2 {
		t.Errorf("%d commands", got)
	}
	_, _, err = c.ResumePUK(ctx, newPUK, wrong)
	wantError(t, err, ErrTriesLow, Unchanged, false, 1)
}

// A proof with no answer says nothing: the current PUK is not sent after it.
func TestAStoppedProofSendsNothingMore(t *testing.T) {
	b := newBench(t, ready())
	c := b.open(JobAdopt)
	// The card answers the proof with a failure that says nothing about the value, and stays in the reader.
	b.sim.Answer(yubikeytest.Point{Command: yubikeytest.ChangeReference}, 0x6581, false)
	found, out, err := c.ResumePUK(ctx, newPUK, puk)
	if found != FoundUnknown || out != Unchanged || err == nil {
		t.Fatal(found, out, err)
	}
	if !b.sim.PUKIs(puk) || b.sim.State().PUK.TriesLeft != 3 {
		t.Error("the current PUK was sent after a proof with no answer")
	}
}

// A run that sent the current PUK does not spend a try on the proof of the new one: it could not finish the change.
// The card that is opened again finishes it.
func TestNoProofWhenTheCurrentPUKWasSent(t *testing.T) {
	b := newBench(t, ready())
	c := b.open(JobAdopt)
	b.sim.PullBefore(yubikeytest.Point{Command: yubikeytest.ChangeReference})
	if out, err := c.ChangePUK(ctx, puk, newPUK); out != Unknown {
		t.Fatal(out, err)
	}
	b.sim.Insert()
	sent := b.received(yubikeytest.ChangeReference)
	_, _, err := c.ResumePUK(ctx, newPUK, puk)
	wantError(t, err, ErrSentBefore, Unchanged, false, -1)
	if b.received(yubikeytest.ChangeReference) != sent || b.sim.State().PUK.TriesLeft != 3 {
		t.Error("a PUK was sent")
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	c = b.open(JobAdopt)
	if found, out, err := c.ResumePUK(ctx, newPUK, puk); err != nil || found != FoundCurrent || out != Changed {
		t.Fatal(found, out, err)
	}
}

// Values that no change can use are refused before the proof spends a try.
func TestNoProofOfValuesThatCannotBeSet(t *testing.T) {
	b := newBench(t, ready())
	c := b.open(JobAdopt)
	for name, v := range map[string][2][]byte{
		"factory":                    {factory, puk},
		"the same":                   {puk, puk},
		"short":                      {[]byte("12345"), puk},
		"long":                       {[]byte("123456789"), puk},
		"not printable":              {[]byte("1234567\x07"), puk},
		"no current":                 {newPUK, nil},
		"current ends in the filler": {newPUK, []byte("1234567\xff")},
	} {
		if _, _, err := c.ResumePUK(ctx, v[0], v[1]); !errors.Is(err, ErrPUKForm) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if b.received(yubikeytest.ChangeReference) != 0 || b.sim.State().PUK.TriesLeft != 3 {
		t.Error("a PUK was sent")
	}
}

// Every call that sends a management key says which refusal it was.
func TestARefusedManagementKeyHasOneReason(t *testing.T) {
	calls := map[string]struct {
		job  Job
		call func(c *Card, key []byte) error
	}{
		"change": {JobAdopt, func(c *Card, key []byte) error {
			_, err := c.ChangeManagementKey(ctx, key, newKey)
			return err
		}},
		"make": {JobBirth, func(c *Card, key []byte) error {
			_, _, err := c.MakeKey(ctx, key)
			return err
		}},
		"placeholder": {JobBirth, func(c *Card, key []byte) error {
			_, err := c.WritePlaceholder(ctx, key)
			return err
		}},
		"delete": {JobBirth, func(c *Card, key []byte) error {
			born, _, err := c.MakeKey(ctx, oldKey)
			if err != nil {
				return err
			}
			_, err = c.DeleteHalfBorn(ctx, "83", born.SPKI, [][]byte{}, key)
			return err
		}},
	}
	for name, tc := range calls {
		t.Run(name, func(t *testing.T) {
			b := newBench(t, ready())
			c := b.open(tc.job)
			if err := tc.call(c, badKey); !errors.Is(err, ErrWrongKey) || errors.Is(err, ErrNoTouch) {
				t.Error("a wrong key:", err)
			}
			b = newBench(t, ready())
			c = b.open(tc.job)
			if name == "delete" {
				born := b.born()
				c = b.open(tc.job)
				b.sim.NoTouch()
				_, err := c.DeleteHalfBorn(ctx, "83", born.SPKI, [][]byte{}, oldKey)
				if !errors.Is(err, ErrNoTouch) {
					t.Error("no touch:", err)
				}
				return
			}
			b.sim.NoTouch()
			if err := tc.call(c, oldKey); !errors.Is(err, ErrNoTouch) || errors.Is(err, ErrWrongKey) {
				t.Error("no touch:", err)
			}
		})
	}
}

func TestTheDigestedBufferIsWiped(t *testing.T) {
	for _, value := range [][]byte{puk, newKey, make([]byte, 100)} {
		buf := block(make([]byte, 32), kindKey, value)
		if len(buf)%64 != 0 {
			t.Fatalf("%d bytes are not whole blocks: the hash keeps a copy of the rest", len(buf))
		}
		sumAndWipe(buf)
		if !bytes.Equal(buf, make([]byte, len(buf))) {
			t.Fatal("the buffer is not wiped")
		}
	}
	// A value and the same value with a zero after it are not the same value.
	if sumAndWipe(block(nil, kindPUK, []byte("a"))) == sumAndWipe(block(nil, kindPUK, []byte("a\x00"))) {
		t.Error("two values have one digest")
	}
}

func TestTheManagementKey(t *testing.T) {
	b := newBench(t, ready())
	c := b.open(JobAdopt)
	out, err := c.ChangeManagementKey(ctx, badKey, newKey)
	if out != Unchanged {
		t.Error(out)
	}
	if !errors.Is(err, yubikey.ErrCardNoTouch) {
		t.Error(err)
	}
	asked := b.received(yubikeytest.Authenticate)
	_, err = c.ChangeManagementKey(ctx, badKey, newKey)
	wantError(t, err, ErrSentBefore, Unchanged, false, -1)
	wantError(t, c.ProveManagementKey(ctx, badKey), ErrSentBefore, Unchanged, false, -1)
	if b.received(yubikeytest.Authenticate) != asked {
		t.Error("a refused key was sent again")
	}

	b.step = 0
	b.sim.NoTouch()
	out, err = c.ChangeManagementKey(ctx, oldKey, newKey)
	if out != Unchanged || !errors.Is(err, yubikey.ErrCardNoTouch) {
		t.Error(out, err)
	}
	b.sim.Touch()
	_, err = c.ChangeManagementKey(ctx, oldKey, newKey)
	wantError(t, err, ErrSentBefore, Unchanged, false, -1)
	if !b.sim.ManagementKeyIs(oldKey) || b.received(yubikeytest.SetManagementKey) != 0 {
		t.Error("the key was changed")
	}
	untouched(t, b)
}

func TestAMissedTouchEndsTheSearchForTheKey(t *testing.T) {
	b := newBench(t, ready())
	c := b.open(JobAdopt)
	b.sim.NoTouch()
	asked := b.received(yubikeytest.Authenticate)
	found, err := c.FindManagementKey(ctx, newKey, oldKey)
	if found != FoundUnknown {
		t.Error(found)
	}
	wantError(t, err, ErrNoTouch, Unchanged, false, -1)
	// One authentication is two commands.
	if got := b.received(yubikeytest.Authenticate) - asked; got > 2 {
		t.Errorf("%d commands: the second key was sent", got)
	}
}

func TestAStoppedChangeOfTheManagementKey(t *testing.T) {
	for name, tc := range map[string]struct {
		after bool
		found Found
	}{"pulled before": {false, FoundCurrent}, "pulled after": {true, FoundNew}} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t, ready())
			c := b.open(JobAdopt)
			point := yubikeytest.Point{Command: yubikeytest.SetManagementKey}
			if tc.after {
				b.sim.PullAfter(point)
			} else {
				b.sim.PullBefore(point)
			}
			out, err := c.ChangeManagementKey(ctx, oldKey, newKey)
			if out != Unknown || !errors.Is(err, yubikey.ErrCardOutcomeUnknown) {
				t.Fatal(out, err)
			}
			b.sim.Insert()
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
			c = b.open(JobAdopt)
			if found, err := c.FindManagementKey(ctx, newKey, oldKey); err != nil || found != tc.found {
				t.Fatal(found, err)
			}
			untouched(t, b)
		})
	}
}

func TestFindingTheManagementKey(t *testing.T) {
	b := newBench(t, ready())
	c := b.open(JobAdopt)
	found, err := c.FindManagementKey(ctx, newKey, badKey)
	if found != FoundNeither {
		t.Error(found)
	}
	wantError(t, err, ErrNeither, Unchanged, false, -1)

	b = newBench(t, unadopted())
	c = b.open(JobAdopt)
	if found, err := c.FindManagementKey(ctx, newKey, oldKey); err != nil || found != FoundFactory {
		t.Fatal(found, err)
	}
	if b.received(yubikeytest.Authenticate) != 0 {
		t.Error("a key was sent to a card with the factory key")
	}
}
