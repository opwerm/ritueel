package rootcard

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"atoom.id/key/pivattest/pivtest"
	"atoom.id/key/yubikey"
	"atoom.id/key/yubikey/yubikeytest"
)

var (
	handPINNew = []byte("975310")
	handPUKNew = []byte("86429753")
	handWrong  = []byte("55555555")
	notKept    = NotKeptByRitueel(serial)
	alone      = PINAloneOf(serial, 3, false)
)

// aloneOf is the word for the card that c is open for: a USB-C key that is not of the FIPS series.
func aloneOf(c *Card) PINAlone { return PINAloneOf(c.o.Serial, 3, false) }

// has reports whether a value is not free to be sent.
func (m *PINMemory) has(serial uint32, kind byte, value []byte) bool {
	mark := m.mark(serial, kind, value)
	return mark == markRefused || mark == markDoubtful
}

// handCase is one act by hand on a card of ready().
type handCase struct {
	name string
	job  Job
	puk  bool
	// do is the act with current as the value that the card judges.
	do      func(c *Card, m *PINMemory, current []byte) (PINReport, error)
	right   []byte
	newer   []byte // nil for a test
	command yubikeytest.Command
}

var handCases = []handCase{
	{name: "test the PIN", job: JobTestPIN, right: pin, command: yubikeytest.Verify,
		do: func(c *Card, m *PINMemory, v []byte) (PINReport, error) {
			return c.TestPINByHand(ctx, m, aloneOf(c), v)
		}},
	{name: "change the PIN", job: JobChangePIN, right: pin, newer: handPINNew, command: yubikeytest.ChangeReference,
		do: func(c *Card, m *PINMemory, v []byte) (PINReport, error) {
			return c.ChangePINByHand(ctx, m, aloneOf(c), v, handPINNew)
		}},
	{name: "test the PUK", job: JobTestPUK, puk: true, right: puk, command: yubikeytest.ChangeReference,
		do: func(c *Card, m *PINMemory, v []byte) (PINReport, error) {
			return c.TestPUKByHand(ctx, m, aloneOf(c), v)
		}},
	{name: "change the PUK", job: JobChangePUK, puk: true, right: puk, newer: handPUKNew, command: yubikeytest.ChangeReference,
		do: func(c *Card, m *PINMemory, v []byte) (PINReport, error) {
			return c.ChangePUKByHand(ctx, m, aloneOf(c), v, handPUKNew, notKept)
		}},
}

// sentOfAll are the counts of every command that carries a secret or changes the card.
func (b *bench) sentOfAll() map[yubikeytest.Command]int {
	out := map[yubikeytest.Command]int{}
	for _, c := range []yubikeytest.Command{yubikeytest.Verify, yubikeytest.ChangeReference, yubikeytest.ResetRetryCounter,
		yubikeytest.GenerateKey, yubikeytest.Authenticate, yubikeytest.PutData, yubikeytest.DeleteKey, yubikeytest.SetManagementKey} {
		out[c] = b.received(c)
	}
	return out
}

// onlyCommand says that of the commands that matter only the one of the act reached the card since before, and that the
// management key is as it was. n is how often, or -1 for "some": a verification is more than one VERIFY. closes is how
// often the simulated driver was started anew since before: it ends a verification when the run before it closes, with a
// VERIFY that carries no PIN.
func (b *bench) onlyCommand(before map[yubikeytest.Command]int, command yubikeytest.Command, n, closes int) {
	b.t.Helper()
	for c, now := range b.sentOfAll() {
		got := now - before[c]
		if c == yubikeytest.Verify {
			if c == command && n < 0 {
				if got <= closes {
					b.t.Errorf("the card got no verification: %d VERIFY", got)
				}
				continue
			}
			got -= closes
		}
		switch {
		case c != command || n == 0:
			if got != 0 {
				b.t.Errorf("the card got the command %#x %d times", byte(c), got)
			}
		case n < 0:
			if got == 0 {
				b.t.Errorf("the card did not get the command %#x", byte(c))
			}
		case got != n:
			b.t.Errorf("the card got the command %#x %d times, want %d", byte(c), got, n)
		}
	}
	if !b.sim.State().ManagementKeyFactory && !b.sim.ManagementKeyIs(oldKey) {
		b.t.Error("the management key changed")
	}
}

func times(h handCase) int {
	if h.job == JobTestPIN {
		return -1
	}
	return 1
}

// spend leaves the PIN or the PUK with the number of tries, as another program would.
func (b *bench) spend(puk bool, left int) {
	b.t.Helper()
	setup, err := b.raw().CardSetup()
	if err != nil {
		b.t.Fatal(err)
	}
	for range 3 - left {
		if puk {
			err = setup.CheckPuk(ctx, []byte("00000000"), true)
		} else {
			err = setup.ChangePin(ctx, []byte("00000000"), []byte("11111111"), true)
		}
		if err == nil {
			b.t.Fatal("the card took a wrong value")
		}
	}
}

func (b *bench) triesOf(h handCase) int {
	if h.puk {
		return b.sim.State().PUK.TriesLeft
	}
	return b.sim.State().PIN.TriesLeft
}

func (b *bench) holds(h handCase, v []byte) bool {
	if h.puk {
		return b.sim.PUKIs(v)
	}
	return b.sim.PINIs(v)
}

// asBefore says that the card has the PIN and the PUK of ready().
func (b *bench) asBefore() {
	b.t.Helper()
	if !b.sim.PINIs(pin) || !b.sim.PUKIs(puk) || !b.sim.ManagementKeyIs(oldKey) {
		b.t.Error("a value of the card changed")
	}
}

func noHandSecretInText(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	for _, text := range []string{err.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err)} {
		for _, s := range [][]byte{pin, puk, handPINNew, handPUKNew, handWrong, oldKey, []byte(factoryPIN), factoryPUK} {
			if strings.Contains(text, string(s)) {
				t.Errorf("a text shows a secret: %s", text)
			}
		}
	}
}

func TestByHandRightAndWrong(t *testing.T) {
	for _, h := range handCases {
		t.Run(h.name, func(t *testing.T) {
			b, m := newBench(t, ready()), new(PINMemory)
			before := b.sentOfAll()
			r, err := h.do(b.open(h.job), m, h.right)
			want := PINReport{Before: 3, After: 3, Total: 3, Outcome: Unchanged}
			if h.newer != nil {
				want.Outcome = Changed
			}
			if err != nil || r != want {
				t.Fatalf("%+v, %v", r, err)
			}
			b.onlyCommand(before, h.command, times(h), 1)
			if h.newer != nil {
				if !b.holds(h, h.newer) {
					t.Error("the card does not have the new value")
				}
			} else {
				b.asBefore()
			}

			b = newBench(t, ready())
			before = b.sentOfAll()
			c := b.open(h.job)
			r, err = h.do(c, m, handWrong)
			wantError(t, err, yubikey.ErrCardWrongSecret, Unchanged, true, 2)
			noHandSecretInText(t, err)
			if !WrongSecret(err) || r != (PINReport{Before: 3, After: 2, Total: 3, Outcome: Unchanged}) {
				t.Errorf("%+v, %v", r, err)
			}
			b.onlyCommand(before, h.command, times(h), 1)
			b.asBefore()
			// The act ends the work with the card.
			before = b.sentOfAll()
			if _, err := h.do(c, m, h.right); !errors.Is(err, ErrEnded) {
				t.Errorf("a second act on one card: %v", err)
			}
			// The same value is not sent again, also by another run of the act.
			_, err = h.do(b.open(h.job), m, handWrong)
			wantError(t, err, ErrSentBefore, Unchanged, false, 2)
			b.onlyCommand(before, h.command, 0, 1)
			// The right one is, and gives the tries back.
			if r, err := h.do(b.open(h.job), m, h.right); err != nil || r.After != 3 || r.Before != 2 {
				t.Errorf("%+v, %v", r, err)
			}
		})
	}
}

func TestByHandNeverSendsALastTry(t *testing.T) {
	for _, h := range handCases {
		for left := 0; left <= 3; left++ {
			t.Run(fmt.Sprintf("%s, %d tries", h.name, left), func(t *testing.T) {
				b := newBench(t, ready())
				b.spend(h.puk, left)
				before := b.sentOfAll()
				r, err := h.do(b.open(h.job), new(PINMemory), handWrong)
				if r.Before != left || r.Total != 3 {
					t.Errorf("%+v", r)
				}
				switch {
				case left >= 2:
					if !WrongSecret(err) || r.After != left-1 || b.triesOf(h) != left-1 {
						t.Errorf("%+v, %v", r, err)
					}
					return
				case left == 1:
					wantError(t, err, ErrLastTry, Unchanged, false, 1)
				case h.puk:
					wantError(t, err, ErrPUKBlocked, Unchanged, false, 0)
				default:
					wantError(t, err, ErrPINBlocked, Unchanged, false, 0)
				}
				b.onlyCommand(before, h.command, 0, 1)
				if b.triesOf(h) != left || r.After != left || r.TakeOut {
					t.Errorf("%+v", r)
				}
			})
		}
	}
}

// A test of the PIN puts three VERIFY commands on the wire: the end of an earlier verification, the one with the PIN,
// and the end of the verification. A second VERIFY with the right PIN would show nowhere else.
func TestByHandThePINIsVerifiedOnce(t *testing.T) {
	b := newBench(t, ready())
	c := b.open(JobTestPIN)
	before := b.received(yubikeytest.Verify)
	if _, err := c.TestPINByHand(ctx, new(PINMemory), alone, pin); err != nil {
		t.Fatal(err)
	}
	if n := b.received(yubikeytest.Verify) - before; n != 3 {
		t.Errorf("%d VERIFY commands", n)
	}
}

// A card that does not say what it has is sent nothing.
func TestByHandACardThatDoesNotSay(t *testing.T) {
	for _, h := range handCases {
		t.Run(h.name, func(t *testing.T) {
			b := newBench(t, ready())
			c := b.open(h.job)
			n := 1
			if h.puk {
				n = 2
			}
			b.sim.Answer(yubikeytest.Point{Command: yubikeytest.GetMetadata, N: n}, 0x6D00, false)
			before := b.sentOfAll()
			_, err := h.do(c, new(PINMemory), h.right)
			if !errors.Is(err, ErrNotReported) && !errors.Is(err, ErrLastTry) {
				t.Fatalf("got %v", err)
			}
			b.onlyCommand(before, h.command, 0, 0)
		})
	}
}

func TestByHandAnotherCard(t *testing.T) {
	for _, h := range handCases {
		t.Run(h.name, func(t *testing.T) {
			b := newBench(t, ready())
			o := b.options(h.job)
			o.Serial = serial + 1
			if _, err := Open(ctx, o); !errors.Is(err, ErrWrongCard) {
				t.Errorf("another card: %v", err)
			}
			// The act holds the card to the number itself, in the claim that sends.
			c := b.open(h.job)
			c.o.Serial = serial + 1
			before := b.sentOfAll()
			var err error
			if h.job == JobChangePUK {
				_, err = c.ChangePUKByHand(ctx, new(PINMemory), aloneOf(c), h.right, handPUKNew, NotKeptByRitueel(serial+1))
			} else {
				_, err = h.do(c, new(PINMemory), h.right)
			}
			wantError(t, err, ErrWrongCard, Unchanged, false, -1)
			b.onlyCommand(before, h.command, 0, 0)
		})
	}
}

// A connection that goes at any command of an act: what the report says is true of the card, and no last try is near.
func TestByHandTheCardIsPulledAtEachCommand(t *testing.T) {
	for _, h := range handCases {
		for _, after := range []bool{false, true} {
			for _, value := range []string{"right", "wrong"} {
				t.Run(fmt.Sprintf("%s, %s, pulled after: %v", h.name, value, after), func(t *testing.T) {
					unanswered := 0
					for n := 1; ; n++ {
						if n > 200 {
							t.Fatal("the act never ended without a pull")
						}
						b, m := newBench(t, ready()), new(PINMemory)
						c := b.open(h.job)
						current := h.right
						if value == "wrong" {
							current = handWrong
						}
						point := yubikeytest.Point{Command: yubikeytest.AnyCommand, N: n}
						if after {
							b.sim.PullAfter(point)
						} else {
							b.sim.PullBefore(point)
						}
						sent := b.received(h.command)
						r, err := h.do(c, m, current)
						pulled := b.sim.Pulled()
						noHandSecretInText(t, err)
						isNew := h.newer != nil && b.holds(h, h.newer)
						if r.Outcome == Unchanged && isNew || r.Outcome == Changed && !isNew {
							t.Errorf("command %d: the report says %v, and the new value is there: %v", n, r.Outcome, isNew)
						}
						if !isNew && !b.holds(h, h.right) {
							t.Errorf("command %d: the card has neither value", n)
						}
						if b.triesOf(h) < 2 {
							t.Errorf("command %d: %d tries", n, b.triesOf(h))
						}
						if errors.Is(err, ErrUnanswered) || errors.Is(err, ErrChangeUnknown) {
							unanswered++
							if errors.Is(err, ErrChangeUnknown) != (h.newer != nil) || r.Outcome != map[bool]Outcome{true: Unknown, false: Unchanged}[h.newer != nil] {
								t.Errorf("command %d: %+v, %v", n, r, err)
							}
							if r.After != -1 || !r.TakeOut {
								t.Errorf("command %d: a lost card: %+v", n, r)
							}
							var e *Error
							if !errors.As(err, &e) || !e.TryMayBeSpent {
								t.Errorf("command %d: %v", n, err)
							}
							// The typed value is not free after a lost answer: a test keeps it refused, and a change doubtful.
							kind := byte(kindPIN)
							if h.puk {
								kind = kindPUK
							}
							mark := markRefused
							if h.newer != nil {
								mark = markDoubtful
							}
							if got := m.mark(serial, kind, current); got != mark {
								t.Errorf("command %d: what is remembered after a lost answer: %d", n, got)
							}
						}
						if !pulled {
							break
						}
						if b.received(h.command) == sent && r.TakeOut && r.After >= 0 {
							t.Errorf("command %d: nothing was sent, and the card is to be taken out", n)
						}
					}
					if unanswered == 0 {
						t.Error("no pull lost an answer")
					}
				})
			}
		}
	}
}

// The words of the card in the place of an answer.
func TestByHandOtherAnswers(t *testing.T) {
	for name, tc := range map[string]struct {
		act     int
		sw      uint16
		carried bool
		want    error
		outcome Outcome
		keeps   bool // the typed value stays remembered
	}{
		"a rule for the new PIN":        {1, 0x6985, false, ErrPINRule, Unchanged, false},
		"a rule for the new PUK":        {3, 0x6985, false, ErrPUKRule, Unchanged, false},
		"no such instruction, change":   {1, 0x6D00, false, ErrChangeRefused, Unchanged, false},
		"blocked, change":               {1, 0x6983, false, ErrSaysBlocked, Unchanged, true},
		"a word that says nothing":      {1, 0x6F00, true, ErrChangeUnknown, Unknown, true},
		"a word that says nothing, PUK": {3, 0x6F00, true, ErrChangeUnknown, Unknown, true},
		"blocked, test of the PUK":      {2, 0x6983, false, ErrSaysBlocked, Unchanged, true},
		"a rule at a test of the PUK":   {2, 0x6985, false, ErrNotChecked, Unchanged, true},
		"no answer to a test of it":     {2, 0x6F00, true, ErrUnanswered, Unchanged, true},
	} {
		t.Run(name, func(t *testing.T) {
			h := handCases[tc.act]
			b, m := newBench(t, ready()), new(PINMemory)
			c := b.open(h.job)
			b.sim.Answer(yubikeytest.Point{Command: h.command}, tc.sw, tc.carried)
			r, err := h.do(c, m, h.right)
			if !errors.Is(err, tc.want) || r.Outcome != tc.outcome {
				t.Fatalf("%+v, %v", r, err)
			}
			noHandSecretInText(t, err)
			kind := byte(kindPIN)
			if h.puk {
				kind = kindPUK
			}
			if m.has(serial, kind, h.right) != tc.keeps {
				t.Errorf("remembered: %v", !tc.keeps)
			}
		})
	}
	// A verification that the card answers with neither a yes nor a no. The first VERIFY of the act that carries the PIN
	// is found by trying them in turn.
	h := handCases[0]
	found := false
	for n := 1; n < 8; n++ {
		b, m := newBench(t, ready()), new(PINMemory)
		c := b.open(h.job)
		b.sim.Answer(yubikeytest.Point{Command: yubikeytest.Verify, N: n}, 0x6A80, false)
		r, err := h.do(c, m, h.right)
		if errors.Is(err, ErrNotChecked) {
			found = true
			if r.Outcome != Unchanged || !m.has(serial, kindPIN, pin) {
				t.Errorf("%+v, %v", r, err)
			}
		}
	}
	if !found {
		t.Error("no VERIFY was the one of the PIN")
	}
}

// A card that the person may still have to take out: the end of the verification failed.
func TestByHandTakeOutWhenTheVerificationIsNotEnded(t *testing.T) {
	seen := false
	for n := 2; n < 10; n++ {
		b := newBench(t, ready())
		c := b.open(JobTestPIN)
		b.sim.Answer(yubikeytest.Point{Command: yubikeytest.Verify, N: n}, 0x6F00, false)
		r, err := c.TestPINByHand(ctx, new(PINMemory), alone, pin)
		if err == nil && r.TakeOut && r.After >= 0 {
			seen = true
		}
	}
	if !seen {
		t.Error("a failed end of the verification is not told")
	}
}

func TestByHandWithoutTheCard(t *testing.T) {
	long := []byte("ccccccbcgujhcclbdrtbgkvtlhtnvejllrfdlgirlteh") // the form of what a touched YubiKey types
	for name, tc := range map[string]struct {
		act                  int
		current, replacement string
		want                 error
	}{
		"test, short":               {0, "12345", "", ErrPINLength},
		"test, long":                {0, "123456789", "", ErrPINLength},
		"test, typed by a YubiKey":  {0, string(long), "", ErrPINLength},
		"test, empty":               {0, "", "", ErrPINLength},
		"test, the filler":          {0, "12345\xff", "", ErrPINCharacter},
		"test, the factory PIN":     {0, factoryPIN, "", ErrFactoryPIN},
		"test the factory PUK":      {2, "12345678", "", ErrFactoryPUK},
		"test the PUK, short":       {2, "1234", "", ErrPINLength},
		"change, short old":         {1, "12345", "975310", ErrPINLength},
		"change, the factory old":   {1, factoryPIN, "975310", ErrFactoryPIN},
		"change, short new":         {1, "246813", "97531", ErrPINLength},
		"change, long new":          {1, "246813", "975310975", ErrPINLength},
		"change, no new":            {1, "246813", "", ErrPINLength},
		"change, an accent":         {1, "246813", "caf\u00e9bar", ErrPINCharacter},
		"change to the factory":     {1, "246813", factoryPIN, ErrFactoryPIN},
		"change to the same":        {1, "246813", "246813", ErrSameValue},
		"YubiKey text as the new":   {1, "246813", string(long), ErrPINLength},
		"empty and factory new":     {1, "", factoryPIN, ErrFactoryPIN},
		"PUK, factory old":          {3, "12345678", "86429753", ErrFactoryPUK},
		"PUK, factory new":          {3, "13572468", "12345678", ErrPUKForm},
		"PUK, same":                 {3, "13572468", "13572468", ErrSameValue},
		"PUK, empty and factory":    {3, "", "12345678", ErrSameValue},
		"PUK, short new":            {3, "13572468", "86429", ErrPUKForm},
		"PUK, long new":             {3, "13572468", "864297531", ErrPUKForm},
		"PUK, new not printable":    {3, "13572468", "8642975\n", ErrPUKForm},
		"PUK, old of a wrong form":  {3, "1357", "86429753", ErrPINLength},
		"PUK, old with the filler":  {3, "1357246\xff", "86429753", ErrPINCharacter},
		"change, old with a filler": {1, "24681\xff", "975310", ErrPINCharacter},
	} {
		t.Run(name, func(t *testing.T) {
			h := handCases[tc.act]
			b := newBench(t, ready())
			c := b.open(h.job)
			before := b.received(yubikeytest.AnyCommand)
			current, replacement := []byte(tc.current), []byte(tc.replacement)
			var r PINReport
			var err error
			switch h.job {
			case JobTestPIN:
				r, err = c.TestPINByHand(ctx, new(PINMemory), alone, current)
			case JobTestPUK:
				r, err = c.TestPUKByHand(ctx, new(PINMemory), alone, current)
			case JobChangePIN:
				r, err = c.ChangePINByHand(ctx, new(PINMemory), alone, current, replacement)
			default:
				r, err = c.ChangePUKByHand(ctx, new(PINMemory), alone, current, replacement, notKept)
			}
			wantError(t, err, tc.want, Unchanged, false, -1)
			if r != (PINReport{Before: -1, After: -1, Total: -1, Outcome: Unchanged}) {
				t.Errorf("%+v", r)
			}
			// The driver ends its session with no command that the card counts here.
			if n := b.received(yubikeytest.AnyCommand) - before; n != 0 {
				t.Errorf("the card got %d commands", n)
			}
		})
	}
}

// The factory value is sent only by an empty answer, and only to a card that says that it has it.
func TestByHandTheFactoryValue(t *testing.T) {
	b, m := newBench(t, pivtest.Options{ManagementKey: oldKey}), new(PINMemory)
	for _, h := range handCases {
		before := b.sentOfAll()
		_, err := h.do(b.open(h.job), m, handWrong)
		wantError(t, err, ErrStillFactory, Unchanged, false, 3)
		b.onlyCommand(before, h.command, 0, 1)
	}
	before := b.sentOfAll()
	r, err := b.open(JobChangePIN).ChangePINByHand(ctx, m, alone, nil, handPINNew)
	if err != nil || r.Outcome != Changed || !b.sim.PINIs(handPINNew) {
		t.Fatal(r, err)
	}
	b.onlyCommand(before, yubikeytest.ChangeReference, 1, 1)
	before = b.sentOfAll()
	r, err = b.open(JobChangePUK).ChangePUKByHand(ctx, m, alone, []byte{}, handPUKNew, notKept)
	if err != nil || r.Outcome != Changed || !b.sim.PUKIs(handPUKNew) {
		t.Fatal(r, err)
	}
	b.onlyCommand(before, yubikeytest.ChangeReference, 1, 1)
	before = b.sentOfAll()
	_, err = b.open(JobChangePIN).ChangePINByHand(ctx, m, alone, nil, pin)
	wantError(t, err, ErrNotFactory, Unchanged, false, 3)
	_, err = b.open(JobChangePUK).ChangePUKByHand(ctx, m, alone, nil, puk, notKept)
	wantError(t, err, ErrNotFactory, Unchanged, false, 3)
	b.onlyCommand(before, yubikeytest.ChangeReference, 0, 2)
}

func TestByHandAKeptPUKIsNotChanged(t *testing.T) {
	b := newBench(t, ready())
	for name, said := range map[string]NotKept{"nobody said": {}, "of another card": NotKeptByRitueel(serial + 1), "of card 0": NotKeptByRitueel(0)} {
		c := b.open(JobChangePUK)
		before := b.received(yubikeytest.AnyCommand)
		_, err := c.ChangePUKByHand(ctx, new(PINMemory), alone, puk, handPUKNew, said)
		wantError(t, err, ErrKept, Unchanged, false, -1)
		if b.received(yubikeytest.AnyCommand) != before {
			t.Errorf("%s: the card got a command", name)
		}
	}
	b.asBefore()
	// A kept PUK may be tested.
	if _, err := b.open(JobTestPUK).TestPUKByHand(ctx, new(PINMemory), alone, puk); err != nil {
		t.Error(err)
	}
}

// The guard: a card that is open for an act by hand does that act and nothing else.
func TestByHandTheJobsSendNothingElse(t *testing.T) {
	b := newBench(t, ready())
	born := b.born()
	m := new(PINMemory)
	for _, job := range []Job{JobTestPIN, JobChangePIN, JobTestPUK, JobChangePUK} {
		c := b.open(job)
		before := b.sentOfAll()
		_, err := c.ChangePUK(ctx, puk, handPUKNew)
		wantError(t, err, ErrJob, Unchanged, false, -1)
		_, err = c.ProvePUK(ctx, puk)
		wantError(t, err, ErrJob, Unchanged, false, -1)
		_, _, err = c.ResumePUK(ctx, handPUKNew, puk)
		wantError(t, err, ErrJob, Unchanged, false, -1)
		_, err = c.ChangeManagementKey(ctx, oldKey, newKey)
		wantError(t, err, ErrJob, Unchanged, false, -1)
		wantError(t, c.ProveManagementKey(ctx, oldKey), ErrJob, Unchanged, false, -1)
		_, _, err = c.MakeKey(ctx, oldKey)
		wantError(t, err, ErrJob, Unchanged, false, -1)
		_, err = c.DeleteHalfBorn(ctx, "83", born.SPKI, [][]byte{}, oldKey)
		wantError(t, err, ErrJob, Unchanged, false, -1)
		_, err = c.UnblockPIN(ctx, puk, handPINNew)
		wantError(t, err, ErrJob, Unchanged, false, -1)
		_, err = c.SetPIN(ctx, called, handPINNew)
		wantError(t, err, ErrJob, Unchanged, false, -1)
		wantError(t, c.CheckPIN(ctx, pin), ErrJob, Unchanged, false, -1)
		wantError(t, c.Unlock(ctx, pin), ErrJob, Unchanged, false, -1)
		// The act of another job, which does not end the work.
		for _, h := range handCases {
			if h.job != job {
				_, err = h.do(c, m, h.right)
				wantError(t, err, ErrJob, Unchanged, false, -1)
			}
		}
		b.onlyCommand(before, yubikeytest.Verify, 0, 0)
		if _, err := c.Look(ctx); err != nil {
			t.Errorf("job %d: %v", job, err)
		}
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
	}
	b.asBefore()
}

func TestByHandTheMemoryOfTheRun(t *testing.T) {
	b, m := newBench(t, pivtest.Options{PIN: string(pin), PUK: string(puk), ManagementKey: oldKey}), new(PINMemory)
	// A value that was refused as the PIN is not refused as the PUK.
	_, err := b.open(JobTestPIN).TestPINByHand(ctx, m, alone, handWrong)
	if !WrongSecret(err) {
		t.Fatal(err)
	}
	if _, err := b.open(JobTestPUK).TestPUKByHand(ctx, m, alone, handWrong); !WrongSecret(err) {
		t.Error(err)
	}
	// Refused at a test, it is not sent as the old value of a change.
	_, err = b.open(JobChangePIN).ChangePINByHand(ctx, m, alone, handWrong, handPINNew)
	wantError(t, err, ErrSentBefore, Unchanged, false, 2)
	// Refused at a test, then chosen as the new value: it is right after the change.
	if _, err := b.open(JobChangePIN).ChangePINByHand(ctx, m, alone, pin, handWrong); err != nil {
		t.Fatal(err)
	}
	if _, err := b.open(JobTestPIN).TestPINByHand(ctx, m, alone, handWrong); err != nil {
		t.Error("the new PIN cannot be tested:", err)
	}
	for _, text := range []string{fmt.Sprintf("%v %+v %#v %s", m, m, m, m), fmt.Sprintf("%v %#v", struct{ M *PINMemory }{m}, struct{ M *PINMemory }{m})} {
		if strings.Contains(text, "seen") || strings.Contains(text, "salt") {
			t.Error(text)
		}
	}
	// Two runs do not share a salt.
	other := new(PINMemory)
	other.set(serial, kindPIN, pin, markRefused)
	m.set(serial, kindPIN, pin, markRefused)
	if m.digest(serial, kindPIN, pin) == other.digest(serial, kindPIN, pin) {
		t.Error("two memories have one digest")
	}
	if m.digest(serial, kindPIN, pin) == m.digest(serial+1, kindPIN, pin) {
		t.Error("two cards have one digest")
	}
	m.Wipe()
	before := b.sentOfAll()
	for _, memory := range []*PINMemory{m, nil} {
		_, err := b.open(JobTestPIN).TestPINByHand(ctx, memory, alone, pin)
		wantError(t, err, ErrOptions, Unchanged, false, -1)
	}
	b.onlyCommand(before, yubikeytest.Verify, 0, 2)
}

// A panic between the card and the program leaves the value remembered.
func TestByHandAPanicKeepsTheValue(t *testing.T) {
	b, m := newBench(t, ready()), new(PINMemory)
	c := b.open(JobChangePUK)
	b.allow = func(_ context.Context, call yubikey.CardCall) error {
		if call.Verb == "ChangePuk" {
			panic("the reader")
		}
		return nil
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("no panic")
			}
		}()
		_, _ = c.ChangePUKByHand(ctx, m, alone, puk, handPUKNew, notKept)
	}()
	if !m.has(serial, kindPUK, puk) {
		t.Error("the value is not remembered")
	}
}

// A call that the caller gave up before the send spends nothing and remembers nothing.
func TestByHandACallThatWasGivenUp(t *testing.T) {
	for _, h := range handCases[1:] {
		b, m := newBench(t, ready()), new(PINMemory)
		c := b.open(h.job)
		gone, cancel := context.WithCancel(ctx)
		b.allow = func(allowCtx context.Context, call yubikey.CardCall) error {
			if call.Verb == "ChangePin" || call.Verb == "ChangePuk" || call.Verb == "CheckPuk" {
				cancel()
			}
			return nil
		}
		before := b.sentOfAll()
		var r PINReport
		var err error
		switch h.job {
		case JobChangePIN:
			r, err = c.ChangePINByHand(gone, m, alone, pin, handPINNew)
		case JobTestPUK:
			r, err = c.TestPUKByHand(gone, m, alone, puk)
		default:
			r, err = c.ChangePUKByHand(gone, m, alone, puk, handPUKNew, notKept)
		}
		if !errors.Is(err, context.Canceled) || r.Outcome != Unchanged || r.TakeOut {
			t.Errorf("%s: %+v, %v", h.name, r, err)
		}
		if m.has(serial, kindPIN, pin) || m.has(serial, kindPUK, puk) {
			t.Errorf("%s: a value that was not sent is remembered", h.name)
		}
		b.onlyCommand(before, h.command, 0, 0)
		cancel()
	}
}
