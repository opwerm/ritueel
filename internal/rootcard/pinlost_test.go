package rootcard

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"

	"atoom.id/key/yubikey"
	"atoom.id/key/yubikey/yubikeytest"
)

// The changes of handCases: of the PIN and of the PUK.
var handChanges = []handCase{handCases[1], handCases[3]}

func kindOf(h handCase) byte {
	if h.puk {
		return kindPUK
	}
	return kindPIN
}

// lost sends a change with current and loses its answer: the card is pulled after the command, so nothing can be read,
// or it answers with a word that says nothing and can still be read. The card carries the command out in both.
func lost(b *bench, h handCase, m *PINMemory, current []byte, pulled bool) (PINReport, error) {
	b.t.Helper()
	c := b.open(h.job)
	point := yubikeytest.Point{Command: yubikeytest.ChangeReference, N: 1}
	if pulled {
		b.sim.PullAfter(point)
	} else {
		b.sim.Answer(point, 0x6F00, true)
	}
	r, err := h.do(c, m, current)
	_ = c.Close()
	if pulled {
		b.sim.Insert()
	}
	return r, err
}

// A wrong old value whose answer is lost costs one try, and no run of the act costs the second one without a yes of the
// person: the last try stays, and the right value is taken where it has a try to spare.
func TestByHandALostAnswerToAWrongValue(t *testing.T) {
	for _, h := range handChanges {
		for _, pulled := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, pulled: %v", h.name, pulled), func(t *testing.T) {
				b, m := newBench(t, ready()), new(PINMemory)
				r, err := lost(b, h, m, handWrong, pulled)
				after := 2
				if pulled {
					after = -1
				}
				if !errors.Is(err, ErrChangeUnknown) || errors.Is(err, ErrOldMayBeWrong) == pulled || r.Outcome != Unknown || r.After != after {
					t.Errorf("%+v, %v", r, err)
				}
				noHandSecretInText(t, err)
				if b.triesOf(h) != 2 {
					t.Fatalf("%d tries", b.triesOf(h))
				}
				before := b.sentOfAll()
				_, err = h.do(b.open(h.job), m, handWrong)
				wantError(t, err, ErrDoubtful, Unchanged, false, 2)
				b.onlyCommand(before, h.command, 0, 1)
				r, err = h.do(b.open(h.job), m, h.right)
				if err != nil || r.Outcome != Changed || r.After != 3 || !b.holds(h, h.newer) {
					t.Errorf("the right value: %+v, %v", r, err)
				}
			})
		}

		t.Run(h.name+", from two tries", func(t *testing.T) {
			b, m := newBench(t, ready()), new(PINMemory)
			b.spend(h.puk, 2)
			if _, err := lost(b, h, m, handWrong, true); !errors.Is(err, ErrChangeUnknown) {
				t.Fatal(err)
			}
			before := b.sentOfAll()
			for _, value := range [][]byte{handWrong, h.right} {
				_, err := h.do(b.open(h.job), m, value)
				wantError(t, err, ErrLastTry, Unchanged, false, 1)
			}
			b.onlyCommand(before, h.command, 0, 2)
			if b.triesOf(h) != 1 {
				t.Errorf("%d tries", b.triesOf(h))
			}
		})

		t.Run(h.name+", with a yes", func(t *testing.T) {
			b, m := newBench(t, ready()), new(PINMemory)
			if _, err := lost(b, h, m, handWrong, true); !errors.Is(err, ErrChangeUnknown) {
				t.Fatal(err)
			}
			// A yes for the other secret or for another card is not a yes for this value.
			m.PersonSaysSendAgain(serial, !h.puk, handWrong)
			m.PersonSaysSendAgain(serial+1, h.puk, handWrong)
			_, err := h.do(b.open(h.job), m, handWrong)
			wantError(t, err, ErrDoubtful, Unchanged, false, 2)
			m.PersonSaysSendAgain(serial, h.puk, handWrong)
			if _, err := h.do(b.open(h.job), m, handWrong); !WrongSecret(err) {
				t.Fatal(err)
			}
			// The card refused it: no yes sends it again.
			m.PersonSaysSendAgain(serial, h.puk, handWrong)
			before := b.sentOfAll()
			_, err = h.do(b.open(h.job), m, handWrong)
			wantError(t, err, ErrLastTry, Unchanged, false, 1)
			_, err = h.do(b.open(h.job), m, h.right)
			wantError(t, err, ErrLastTry, Unchanged, false, 1)
			b.onlyCommand(before, h.command, 0, 2)
			if b.triesOf(h) != 1 || m.mark(serial, kindOf(h), handWrong) != markRefused {
				t.Errorf("%d tries", b.triesOf(h))
			}
		})
	}
}

// A lost answer is always unknown, whatever the tries say: they add a hint and no more.
func TestByHandALostAnswerIsAlwaysUnknown(t *testing.T) {
	hints := []error{ErrOldMayBeWrong, ErrChangeNotMade, ErrChangeLikely}
	for _, h := range handChanges {
		for name, tc := range map[string]struct {
			tries   int
			wrong   bool
			carried bool
			hint    error
			after   int
		}{
			"two to three": {2, false, true, ErrChangeLikely, 3},
			"three to two": {3, true, true, ErrOldMayBeWrong, 2},
			"two to one":   {2, true, true, ErrOldMayBeWrong, 1},
			"three, three": {3, false, true, nil, 3},
			"two, two":     {2, false, false, ErrChangeNotMade, 2},
		} {
			t.Run(h.name+", "+name, func(t *testing.T) {
				b, m := newBench(t, ready()), new(PINMemory)
				b.spend(h.puk, tc.tries)
				current := h.right
				if tc.wrong {
					current = handWrong
				}
				c := b.open(h.job)
				b.sim.Answer(yubikeytest.Point{Command: yubikeytest.ChangeReference, N: 1}, 0x6F00, tc.carried)
				r, err := h.do(c, m, current)
				if r.Before != tc.tries || r.After != tc.after || r.Outcome != Unknown {
					t.Errorf("%+v, %v", r, err)
				}
				// The card said no number with this answer: the report has them.
				wantError(t, err, ErrChangeUnknown, Unknown, true, -1)
				noHandSecretInText(t, err)
				for _, hint := range hints {
					if errors.Is(err, hint) != errors.Is(hint, tc.hint) {
						t.Errorf("the hint %v: %v", hint, err)
					}
				}
				for _, value := range [][]byte{current, h.newer} {
					if got := m.mark(serial, kindOf(h), value); got != markDoubtful {
						t.Errorf("remembered %d", got)
					}
				}
			})
		}
	}
}

// A right old value whose change never arrived is doubtful too: it needs a yes, and then works.
func TestByHandARightValueAfterALostAnswer(t *testing.T) {
	for _, h := range handChanges {
		t.Run(h.name, func(t *testing.T) {
			b, m := newBench(t, ready()), new(PINMemory)
			c := b.open(h.job)
			b.sim.Answer(yubikeytest.Point{Command: yubikeytest.ChangeReference, N: 1}, 0x6F00, false)
			if _, err := h.do(c, m, h.right); !errors.Is(err, ErrChangeUnknown) {
				t.Fatal(err)
			}
			_, err := h.do(b.open(h.job), m, h.right)
			wantError(t, err, ErrDoubtful, Unchanged, false, 3)
			m.PersonSaysSendAgain(serial, h.puk, h.right)
			if r, err := h.do(b.open(h.job), m, h.right); err != nil || r.Outcome != Changed {
				t.Errorf("%+v, %v", r, err)
			}
		})
	}
}

// A refusal that counted a try may be a refusal of the old value: it stays doubtful.
func TestByHandARefusalThatCountedATry(t *testing.T) {
	for _, h := range handChanges {
		t.Run(h.name, func(t *testing.T) {
			b, m := newBench(t, ready()), new(PINMemory)
			c := b.open(h.job)
			b.sim.Answer(yubikeytest.Point{Command: yubikeytest.ChangeReference, N: 1}, 0x6985, true)
			r, err := h.do(c, m, handWrong)
			rule := ErrPINRule
			if h.puk {
				rule = ErrPUKRule
			}
			if !errors.Is(err, rule) || r.Before != 3 || r.After != 2 {
				t.Fatalf("%+v, %v", r, err)
			}
			_, err = h.do(b.open(h.job), m, handWrong)
			wantError(t, err, ErrDoubtful, Unchanged, false, 2)
		})
	}
}

// The driver reads the tries again for some refusals only. The number that the act reads itself counts too.
func TestByHandATryCountedWithAnyRefusal(t *testing.T) {
	for _, h := range handChanges {
		t.Run(h.name, func(t *testing.T) {
			b, m := newBench(t, ready()), new(PINMemory)
			c := b.open(h.job)
			b.sim.Answer(yubikeytest.Point{Command: yubikeytest.ChangeReference, N: 1}, 0x6D00, true)
			r, err := h.do(c, m, handWrong)
			var e *Error
			if !errors.Is(err, ErrChangeRefused) || !errors.As(err, &e) || !e.TryMayBeSpent || r.Before != 3 || r.After != 2 {
				t.Fatalf("%+v, %v", r, err)
			}
			_, err = h.do(b.open(h.job), m, handWrong)
			wantError(t, err, ErrDoubtful, Unchanged, false, 2)
		})
	}
}

// A new value that the card refused at a test is not free after a change to it that was not answered: it is doubtful,
// and sent only after the person's own yes.
func TestByHandALostAnswerNeverFreesARefusedValue(t *testing.T) {
	b, m := newBench(t, ready()), new(PINMemory)
	if _, err := b.open(JobTestPIN).TestPINByHand(ctx, m, alone, handPINNew); !WrongSecret(err) {
		t.Fatal(err)
	}
	// The right PIN gives the tries back, so that a second send of the refused value would be possible.
	if _, err := b.open(JobTestPIN).TestPINByHand(ctx, m, alone, pin); err != nil {
		t.Fatal(err)
	}
	// The old value is wrong, so nothing changes, and the card can still be read.
	if _, err := lost(b, handCases[1], m, handWrong, false); !errors.Is(err, ErrOldMayBeWrong) {
		t.Fatal(err)
	}
	before := b.sentOfAll()
	tries := b.sim.State().PIN.TriesLeft
	_, err := b.open(JobTestPIN).TestPINByHand(ctx, m, alone, handPINNew)
	wantError(t, err, ErrDoubtful, Unchanged, false, tries)
	b.onlyCommand(before, yubikeytest.Verify, 0, 1)
	if b.sim.State().PIN.TriesLeft != tries {
		t.Error("a try was spent")
	}
}

// After a change that went through without an answer, the new value can be tested with a yes.
func TestByHandTheNewValueAfterALostAnswer(t *testing.T) {
	b, m := newBench(t, ready()), new(PINMemory)
	if _, err := lost(b, handCases[1], m, pin, true); !errors.Is(err, ErrChangeUnknown) {
		t.Fatal(err)
	}
	_, err := b.open(JobTestPIN).TestPINByHand(ctx, m, alone, handPINNew)
	wantError(t, err, ErrDoubtful, Unchanged, false, 3)
	m.PersonSaysSendAgain(serial, false, handPINNew)
	if _, err := b.open(JobTestPIN).TestPINByHand(ctx, m, alone, handPINNew); err != nil {
		t.Error("the new PIN cannot be tested:", err)
	}
}

// The words of a lost answer advise no test of a value when a try is gone: the card may be unreadable then, and the
// words are all that the person has.
func TestByHandTheAdviceWithFewerTries(t *testing.T) {
	for _, h := range handChanges {
		t.Run(h.name, func(t *testing.T) {
			b, m := newBench(t, ready()), new(PINMemory)
			b.spend(h.puk, 2)
			c := b.open(h.job)
			b.sim.PullBefore(yubikeytest.Point{Command: yubikeytest.ChangeReference, N: 1})
			r, err := h.do(c, m, h.right)
			if !errors.Is(err, ErrChangeUnknown) || r.After != -1 {
				t.Fatalf("%+v, %v", r, err)
			}
			for _, words := range []string{"Only when all its tries are left, test the new value first", "When fewer are left",
				"stop and read the paper", "Send no value that you are not certain of",
				"only when the PIN has no try left", "There is no such way for a PUK"} {
				if !strings.Contains(err.Error(), words) {
					t.Errorf("the advice does not say %q: %v", words, err)
				}
			}
			if strings.Contains(err.Error(), "use the PUK way") {
				t.Error(err)
			}
		})
	}
}

// A fault in the program is an error with a fixed text, and the report says what is safe to say.
func TestByHandAPanicIsAnError(t *testing.T) {
	for verb, h := range map[string]handCase{"ChangePin": handCases[1], "CheckPuk": handCases[2], "ChangePuk": handCases[3]} {
		t.Run(h.name, func(t *testing.T) {
			b, m := newBench(t, ready()), new(PINMemory)
			c := b.open(h.job)
			b.allow = func(_ context.Context, call yubikey.CardCall) error {
				if call.Verb == verb {
					panic("the reader " + string(h.right) + " " + string(h.newer))
				}
				return nil
			}
			r, err := h.do(c, m, h.right)
			outcome, mark := Unchanged, markRefused
			if h.newer != nil {
				outcome, mark = Unknown, markDoubtful
			}
			wantError(t, err, ErrFault, outcome, true, -1)
			noHandSecretInText(t, err)
			if r.Outcome != outcome || r.After != -1 || !r.TakeOut || r.Before != 3 {
				t.Errorf("%+v", r)
			}
			if got := m.mark(serial, kindOf(h), h.right); got != mark {
				t.Errorf("remembered %d", got)
			}
			if h.newer != nil && m.mark(serial, kindOf(h), h.newer) != markDoubtful {
				t.Error("the new value is free")
			}
		})
	}
}

// doubtful leaves the right value of a change doubtful, on a card that did not change.
func doubtful(b *bench, h handCase, m *PINMemory) {
	b.t.Helper()
	c := b.open(h.job)
	b.sim.Answer(yubikeytest.Point{Command: yubikeytest.ChangeReference, N: 1}, 0x6F00, false)
	if _, err := h.do(c, m, h.right); !errors.Is(err, ErrChangeUnknown) {
		b.t.Fatal(err)
	}
}

// A yes is good for one send, also when the card did not judge the value.
func TestByHandAYesIsUsedUpByASendThatWasNotJudged(t *testing.T) {
	for _, h := range handChanges {
		t.Run(h.name, func(t *testing.T) {
			b, m := newBench(t, ready()), new(PINMemory)
			doubtful(b, h, m)
			m.PersonSaysSendAgain(serial, h.puk, h.right)
			c := b.open(h.job)
			b.sim.Answer(yubikeytest.Point{Command: yubikeytest.ChangeReference, N: 1}, 0x6D00, false)
			if _, err := h.do(c, m, h.right); !errors.Is(err, ErrChangeRefused) {
				t.Fatal(err)
			}
			_, err := h.do(b.open(h.job), m, h.right)
			wantError(t, err, ErrDoubtful, Unchanged, false, 3)
		})
	}
}

// A call that was not sent takes neither the yes nor the doubt.
func TestByHandAYesAndADoubtOutliveACallThatWasNotSent(t *testing.T) {
	for _, h := range handChanges {
		t.Run(h.name, func(t *testing.T) {
			b, m := newBench(t, ready()), new(PINMemory)
			doubtful(b, h, m)
			m.PersonSaysSendAgain(serial, h.puk, h.right)
			c := b.open(h.job)
			gone, cancel := context.WithCancel(ctx)
			defer cancel()
			b.allow = func(_ context.Context, call yubikey.CardCall) error {
				if call.Verb == "ChangePin" || call.Verb == "ChangePuk" {
					cancel()
				}
				return nil
			}
			var err error
			if h.puk {
				_, err = c.ChangePUKByHand(gone, m, alone, h.right, h.newer, notKept)
			} else {
				_, err = c.ChangePINByHand(gone, m, alone, h.right, h.newer)
			}
			if !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			if got := m.mark(serial, kindOf(h), h.right); got != markAllowed {
				t.Errorf("remembered %d", got)
			}
		})
	}
}

// givenUpAfter is a context that the caller has given up once the card got a number of VERIFY commands.
type givenUpAfter struct {
	context.Context
	b *bench
	n int
}

func (g givenUpAfter) Err() error {
	if g.b.received(yubikeytest.Verify) >= g.n {
		return context.Canceled
	}
	return nil
}

func (g givenUpAfter) Done() <-chan struct{} {
	done := make(chan struct{})
	if g.Err() != nil {
		close(done)
	}
	return done
}

// The verification of a test is ended also when the caller gives the call up right after the send. The driver takes a
// call with a context that is done by chance, so the act is run often.
func TestByHandTheVerificationIsEndedForACallThatWasGivenUp(t *testing.T) {
	for range 24 {
		b := newBench(t, ready())
		c := b.open(JobTestPIN)
		before := b.received(yubikeytest.Verify)
		r, err := c.TestPINByHand(givenUpAfter{Context: ctx, b: b, n: before + 2}, new(PINMemory), alone, pin)
		if n := b.received(yubikeytest.Verify) - before; err != nil || r.TakeOut || r.After != 3 || n != 3 {
			t.Fatalf("%+v, %v, %d VERIFY commands", r, err, n)
		}
	}
}

func TestPINMemoryWipeClears(t *testing.T) {
	m := new(PINMemory)
	m.set(serial, kindPIN, pin, markRefused)
	st := m.state
	m.Wipe()
	if st.salt != [32]byte{} || len(st.seen) != 0 || m.state != nil {
		t.Error("the memory is not cleared")
	}
	m.PersonSaysSendAgain(serial, false, pin)
	m.set(serial, kindPIN, pin, markNone)
	if m.mark(serial, kindPIN, pin) != markRefused || m.state != nil {
		t.Error("a wiped memory is used again")
	}
}

// An error that is not the driver's says nothing about the card: after a send it counts as not answered.
func TestByHandAnErrorThatIsNotTheDrivers(t *testing.T) {
	for _, change := range []bool{true, false} {
		t.Run(fmt.Sprintf("change: %v", change), func(t *testing.T) {
			b, m := newBench(t, ready()), new(PINMemory)
			job, want, outcome := JobTestPUK, ErrUnanswered, Unchanged
			if change {
				job, want, outcome = JobChangePUK, ErrChangeUnknown, Unknown
			}
			a := handAct{op: "an act", job: job, s: handPUK, alone: alone, current: puk, change: change,
				judge: func() error { return nil },
				send:  func(context.Context, []byte) error { return errors.New("something else") },
			}
			if change {
				a.replacement = handPUKNew
			}
			r, err := b.open(job).byHand(ctx, m, a)
			wantError(t, err, want, outcome, true, -1)
			if r.Outcome != outcome || !m.has(serial, kindPUK, puk) {
				t.Errorf("%+v, %v", r, err)
			}
		})
	}
}

// Without the word that the PIV PIN stands alone no act sends anything.
func TestByHandThePINThatIsNotAlone(t *testing.T) {
	words := map[string]struct {
		word PINAlone
		want error
	}{
		"no word":              {PINAlone{}, ErrPINNotAlone},
		"of another card":      {PINAloneOf(serial+1, 3, false, 0), ErrPINNotAlone},
		"of card 0":            {PINAloneOf(0, 3, false, 0), ErrPINNotAlone},
		"a form not known":     {PINAloneOf(serial, 0, false, 0), ErrPINNotAlone},
		"a Bio key, USB-A":     {PINAloneOf(serial, 6, false, 0), ErrPINNotAlone},
		"a Bio key, USB-C":     {PINAloneOf(serial, 7, false, 0), ErrPINNotAlone},
		"a later form":         {PINAloneOf(serial, 8, false, 0), ErrPINNotAlone},
		"FIPS":                 {PINAloneOf(serial, 3, true, 0), ErrFIPS},
		"FIPS capable":         {PINAloneOf(serial, 3, false, 2), ErrFIPS},
		"FIPS of another card": {PINAloneOf(serial+1, 3, true, 0), ErrPINNotAlone},
	}
	for name, w := range words {
		for _, h := range handCases {
			t.Run(name+", "+h.name, func(t *testing.T) {
				b := newBench(t, ready())
				c := b.open(h.job)
				before := b.received(yubikeytest.AnyCommand)
				var err error
				switch h.job {
				case JobTestPIN:
					_, err = c.TestPINByHand(ctx, new(PINMemory), w.word, pin)
				case JobTestPUK:
					_, err = c.TestPUKByHand(ctx, new(PINMemory), w.word, puk)
				case JobChangePIN:
					_, err = c.ChangePINByHand(ctx, new(PINMemory), w.word, pin, handPINNew)
				default:
					_, err = c.ChangePUKByHand(ctx, new(PINMemory), w.word, puk, handPUKNew, notKept)
				}
				wantError(t, err, w.want, Unchanged, false, -1)
				if n := b.received(yubikeytest.AnyCommand) - before; n != 0 {
					t.Errorf("the card got %d commands", n)
				}
			})
		}
	}
	for form := byte(1); form <= 5; form++ {
		if err := PINAloneOf(serial, form, false, 0).holds(serial); err != nil {
			t.Errorf("form %d: %v", form, err)
		}
	}
}

// A key that can be made FIPS is refused like one of the FIPS series.
func TestByHandFIPSCapableIsRefused(t *testing.T) {
	for _, capable := range []uint16{1, 0x0200, 0x8000} {
		if err := PINAloneOf(serial, 3, false, capable).holds(serial); !errors.Is(err, ErrFIPS) {
			t.Errorf("%#x: %v", capable, err)
		}
	}
}

// The two words print no digit of the serial number.
func TestByHandTheWordsPrintNoDigit(t *testing.T) {
	const number = 7654321
	said, word := NotKeptByRitueel(number), PINAloneOf(number, 3, false, 0)
	shown := func() map[string]bool { // the verbs that show the number of values made anew
		said, word := NotKeptByRitueel(number), PINAloneOf(number, 3, false, 0)
		holder := struct {
			S NotKept
			W PINAlone
			s NotKept
			w PINAlone
		}{said, word, said, word}
		found := map[string]bool{}
		for i, v := range []any{said, &said, word, &word, holder, &holder} {
			for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%d", "%x"} {
				text := fmt.Sprintf(verb, v)
				for _, whole := range []string{"7654321", "765", "4321", "74cbb1", "74CBB1"} {
					if strings.Contains(text, whole) {
						found[fmt.Sprintf("%s of value %d shows %s", verb, i, whole)] = true
					}
				}
			}
		}
		return found
	}
	// an address that is printed can hold the same digits by chance, but not each time
	found := shown()
	for range 20 {
		again := shown()
		maps.DeleteFunc(found, func(what string, _ bool) bool { return !again[what] })
	}
	for what := range found {
		t.Error(what)
	}
	for _, v := range []any{said, word} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			if got := fmt.Sprintf(verb, v); !strings.HasSuffix(got, "(not shown)") || strings.ContainsAny(got, "0123456789") {
				t.Errorf("%s: %q", verb, got)
			}
		}
	}
}

// Only the four jobs of the acts by hand are by hand, and only an adoption makes the calls of an adoption.
func TestByHandTheJobsAreNamed(t *testing.T) {
	var byHand []Job
	for job := range JobChangePUK + 10 {
		if byHandJob(job) {
			byHand = append(byHand, job)
		}
	}
	if fmt.Sprint(byHand) != fmt.Sprint([]Job{JobTestPIN, JobChangePIN, JobTestPUK, JobChangePUK}) {
		t.Error(byHand)
	}
	b := newBench(t, ready())
	c := b.open(JobChangePIN)
	c.o.Job = JobChangePUK + 1 // a job that does not exist yet
	before := b.received(yubikeytest.AnyCommand)
	_, err := c.ChangePUK(ctx, puk, handPUKNew)
	wantError(t, err, ErrJob, Unchanged, false, -1)
	if b.received(yubikeytest.AnyCommand) != before {
		t.Error("the card got a command")
	}
}
