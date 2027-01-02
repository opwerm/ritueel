package rootcard

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"atoom.id/key/yubikey"
)

// This file is the test and the change of the PIN or the PUK of one card by the person who holds it, outside of any
// ceremony. The card may be one that ritueel did not set up. The management key and the keys are
// not touched: the rule of each job allows the one call of its act, and the reads.

// HandTries is the least number of tries at an act by hand: a last try is never sent.
const HandTries = CheckTries

var (
	// ErrLastTry marks a PIN or a PUK with one try left, or whose card does not say how many. Nothing was sent.
	ErrLastTry = errors.New("rootcard: the card has one try left, or does not say how many, and a last try is never sent: nothing was sent")
	// ErrPINBlocked marks a PIN with no try left. Nothing was sent.
	ErrPINBlocked = errors.New("rootcard: the PIN of the card is blocked, and nothing was sent")
	// ErrStillFactory marks a typed value for a card that says that it has the factory value: it can only be wrong.
	// Nothing was sent.
	ErrStillFactory = errors.New("rootcard: the card says that it still has the factory value: it is not tested, and it is changed with an empty answer")
	// ErrNotFactory marks an empty answer for a card that does not have the factory value. Nothing was sent.
	ErrNotFactory = errors.New("rootcard: the card does not have the factory value, so the current one has to be typed: nothing was sent")
	// ErrFactoryPUK marks a factory PUK that was typed. It is not sent.
	ErrFactoryPUK = errors.New("rootcard: the factory PUK is not sent")
	// ErrSameValue marks an old and a new value that are equal. Nothing was sent.
	ErrSameValue = errors.New("rootcard: the old and the new value are the same, and nothing was sent")
	// ErrKept marks a change of a PUK of which nobody said, for this card, that no sealed file keeps it: such a file
	// would no longer open the card. Nothing was sent.
	ErrKept = errors.New("rootcard: nobody said that the PUK of this card is in no sealed file, and it is not changed by hand")
	// ErrPUKRule marks a new PUK that the card refused under a rule of its own.
	ErrPUKRule = errors.New("rootcard: the card refused the new PUK under a rule of its own")
	// ErrUnanswered marks a test that was sent and not answered: a try may be spent. The value on the card is as it
	// was.
	ErrUnanswered = errors.New("rootcard: the value was sent and not answered: a try may be spent, the value on the card is unchanged, and the tries that the card says tell more")
	// ErrNotChecked marks a test that the card answered with neither a yes nor a no.
	ErrNotChecked = errors.New("rootcard: the card answered and did not check the value")
	// ErrChangeRefused marks a change that the card answered with a refusal that is not one of the value. Nothing
	// changed.
	ErrChangeRefused = errors.New("rootcard: the card refused the change")
	// ErrChangeUnknown marks a change that was sent and not answered. Nothing shows whether the card has the old value
	// or the new one: the number of tries is a hint and no proof, because no card is known to keep its tries and its
	// value in step when a change is cut. Its text is the advice to the person, and holds without the number of tries.
	ErrChangeUnknown = errors.New("rootcard: the change was sent and not answered: nothing shows whether the card has the " +
		"old value or the new one. Read the tries that the card says now. Only when all its tries are left, test the new " +
		"value first. When fewer are left, also after that test: stop and read the paper. Send no value that you are not " +
		"certain of. ritueel can set a new PIN with the PUK only when the PIN has no try left; do not use up tries to get " +
		"there. There is no such way for a PUK")
	// ErrOldMayBeWrong is a hint that goes with [ErrChangeUnknown]: the card says fewer tries than before.
	ErrOldMayBeWrong = errors.New("rootcard: the card says fewer tries than before: most likely nothing changed, and " +
		"the old value that was typed may be wrong")
	// ErrChangeNotMade is a hint that goes with [ErrChangeUnknown]: the card says the same tries as before, and not all
	// of them.
	ErrChangeNotMade = errors.New("rootcard: the card says the same tries as before, and not all of them: most likely " +
		"nothing changed")
	// ErrChangeLikely is a hint that goes with [ErrChangeUnknown]: the card says all its tries, and had fewer before.
	ErrChangeLikely = errors.New("rootcard: the card says all its tries, and had fewer before: most likely the new value " +
		"is there")
	// ErrDoubtful marks a value that was part of a change that was not answered: nothing shows whether the card takes
	// it. It is sent again only after [PINMemory.PersonSaysSendAgain] for this value. Nothing was sent.
	ErrDoubtful = errors.New("rootcard: this value was part of a change that was not answered, and nothing shows that the " +
		"card takes it: it is sent again only when the person says so for this value, and nothing was sent")
	// ErrFault marks an act that a fault of the program stopped. The text of the fault is not kept: it could hold a
	// value.
	ErrFault = errors.New("rootcard: a fault of the program stopped the act: take the card out")
	// ErrSaysBlocked marks a value that was sent and that the card answered with "blocked".
	ErrSaysBlocked = errors.New("rootcard: the card says that it is blocked")
)

// PINReport is what a test or a change by hand says, with its error or without one. It holds no secret.
type PINReport struct {
	// Before and After are the tries of the PIN or the PUK of the act, as the card said them before and after it, and
	// Total is the number that the card has when all are left. Each is -1 when not known: an act that is refused
	// without the card reads none, and after a lost card none can be read.
	Before, After, Total int
	// Outcome is what became of the value on the card. A test leaves it [Unchanged]. A change that was sent and not
	// answered is always [Unknown] ([ErrChangeUnknown]).
	Outcome Outcome
	// TakeOut is true when a value was sent and it could not be shown that the card forgot it: it may still hold the
	// PIN as verified until it is taken out. It can be true with no error.
	TakeOut bool
}

// handSecret is what differs between the PIN and the PUK.
type handSecret struct {
	kind    byte
	factory string
	typed   error // the factory value was typed
	blocked error
	rule    error // the card's own rule refused a new value
	state   func(yubikey.CardDescription) yubikey.CardSecretState
}

var (
	handPIN = handSecret{kind: kindPIN, factory: factoryPIN, typed: ErrFactoryPIN, blocked: ErrPINBlocked, rule: ErrPINRule,
		state: func(d yubikey.CardDescription) yubikey.CardSecretState { return d.PIN }}
	handPUK = handSecret{kind: kindPUK, factory: string(factoryPUK), typed: ErrFactoryPUK, blocked: ErrPUKBlocked, rule: ErrPUKRule,
		state: func(d yubikey.CardDescription) yubikey.CardSecretState { return d.PUK }}
)

// oldFits judges a value that the card should have already. Another program may have set it, so any byte is allowed,
// except the one that fills a value up on the wire at its end.
func oldFits(value []byte) error {
	switch {
	case len(value) < minPINLen || len(value) > maxPINLen:
		return ErrPINLength
	case value[len(value)-1] == 0xFF:
		return ErrPINCharacter
	}
	return nil
}

// handAct is one act by hand.
type handAct struct {
	op  string
	job Job
	s   handSecret
	// alone is the word that the PIV PIN of the card stands alone.
	alone PINAlone
	// current is the value that the card has to accept. Empty in a change: the factory value, and only for a card that
	// says that it has it.
	current []byte
	// replacement is the new value of a change, and nil for a test.
	replacement []byte
	change      bool
	// judge is what is judged without the card.
	judge func() error
	send  func(ctx context.Context, current []byte) error
}

// TestPINByHand asks the card whether pin is its PIN. It is for [JobTestPIN] only. It sends one verification and then
// ends it. alone is the word that the PIN of this card stands alone ([PINAloneOf]); without it the call is
// [ErrPINNotAlone] or [ErrFIPS], and nothing is sent. The card needs [HandTries] tries ([ErrLastTry],
// [ErrPINBlocked]). A card that says that it has the factory PIN is sent nothing ([ErrStillFactory]). Without the card
// it refuses a length that no card takes ([ErrPINLength]) and the factory PIN ([ErrFactoryPIN]). A value that the card
// refused, or a test that it did not answer, is not sent again in this run ([ErrSentBefore]); a value of a change that
// was not answered only when the person says so ([ErrDoubtful]).
//
// A refusal of the card is one that [WrongSecret] knows. A verification that was not answered is [ErrUnanswered].
//
// The call ends the work with the card and closes it. The PIN is the caller's: the caller wipes it. Errors are an
// [*Error].
func (c *Card) TestPINByHand(ctx context.Context, memory *PINMemory, alone PINAlone, pin []byte) (PINReport, error) {
	return c.byHand(ctx, memory, handAct{op: "test the PIN", job: JobTestPIN, s: handPIN, current: pin, alone: alone,
		judge: func() error { return testFits(handPIN, pin) },
		send: func(ctx context.Context, current []byte) error {
			return c.svc.Unlocker().Unlock(ctx, current, yubikey.PINHoldOperation)
		}})
}

// TestPUKByHand is [Card.TestPINByHand] for the PUK, for [JobTestPUK] only. It may test a PUK that a sealed file holds.
//
// The card has no command that only checks a PUK. The driver sends the change of the PUK from the value to itself. A
// right value gives the PUK all its tries, a wrong one spends one. When the answer is lost, the PUK of the card is the
// one that it was: both values of the command are the same, so no other can be there. Only the try is not known.
func (c *Card) TestPUKByHand(ctx context.Context, memory *PINMemory, alone PINAlone, puk []byte) (PINReport, error) {
	return c.byHand(ctx, memory, handAct{op: "test the PUK", job: JobTestPUK, s: handPUK, current: puk, alone: alone,
		judge: func() error { return testFits(handPUK, puk) },
		send: func(ctx context.Context, current []byte) error {
			return c.setup.CheckPuk(ctx, current, false)
		}})
}

func testFits(s handSecret, value []byte) error {
	if err := oldFits(value); err != nil {
		return err
	}
	if string(value) == s.factory {
		return s.typed
	}
	return nil
}

// ChangePINByHand changes the PIN from current to replacement, with one command of the card. It is for [JobChangePIN]
// only. The card needs [HandTries] tries ([ErrLastTry], [ErrPINBlocked]).
//
// current is the PIN that the person typed, or empty: the factory PIN (record 0003, rule 14), which is sent only to a
// card that says that it has it ([ErrNotFactory]). Such a card is sent no typed PIN ([ErrStillFactory]). Without the
// card it refuses: a current PIN of a length that no card has, the factory PIN typed as the current one
// ([ErrFactoryPIN]), a new PIN that does not fit ([PINFits]) and two equal ones ([ErrSameValue]).
//
// A refusal of the current PIN is one that [WrongSecret] knows, and that value is not sent again in this run. A new
// PIN that a rule of the card refuses is [ErrPINRule].
//
// A change that was sent and not answered is always [Unknown] with [ErrChangeUnknown]. The tries that the card says
// after it only add a hint: [ErrOldMayBeWrong], [ErrChangeNotMade] or [ErrChangeLikely]. Both typed values are doubtful
// from then on ([ErrDoubtful]), also a new one that the card had refused before. The new PIN is not sent a second time
// to check it.
//
// The call ends the work with the card and closes it. Both values are the caller's: the caller wipes them. Errors are
// an [*Error].
func (c *Card) ChangePINByHand(ctx context.Context, memory *PINMemory, alone PINAlone, current, replacement []byte) (PINReport, error) {
	return c.byHand(ctx, memory, handAct{op: "change the PIN", job: JobChangePIN, s: handPIN, alone: alone,
		current: current, replacement: replacement, change: true,
		judge: func() error {
			if err := currentFits(handPIN, current); err != nil {
				return err
			}
			if err := PINFits(replacement); err != nil {
				return err
			}
			return differ(handPIN, current, replacement)
		},
		send: func(ctx context.Context, current []byte) error {
			return c.setup.ChangePin(ctx, current, replacement, false)
		}})
}

// ChangePUKByHand is [Card.ChangePINByHand] for the PUK, for [JobChangePUK] only, with [ErrPUKForm] and [ErrPUKRule]
// for the new value. It needs the word of the caller that ritueel keeps the PUK of this card in no sealed file
// ([NotKeptByRitueel]); without it the call is [ErrKept].
func (c *Card) ChangePUKByHand(ctx context.Context, memory *PINMemory, alone PINAlone, current, replacement []byte,
	said NotKept) (PINReport, error) {
	return c.byHand(ctx, memory, handAct{op: "change the PUK", job: JobChangePUK, s: handPUK, alone: alone,
		current: current, replacement: replacement, change: true,
		judge: func() error {
			if !said.of(c.o.Serial) {
				return ErrKept
			}
			if err := currentFits(handPUK, current); err != nil {
				return err
			}
			if err := differ(handPUK, current, replacement); err != nil {
				return err
			}
			// The rule of a new PUK is the one of an adoption. It needs a current value of a right length.
			known := current
			if len(known) == 0 {
				known = factoryPUK
			}
			if !pukFits(replacement, known) {
				return ErrPUKForm
			}
			return nil
		},
		send: func(ctx context.Context, current []byte) error {
			return c.setup.ChangePuk(ctx, current, replacement, false)
		}})
}

// currentFits judges the current value of a change, where empty means the factory one.
func currentFits(s handSecret, current []byte) error {
	if len(current) == 0 {
		return nil
	}
	return testFits(s, current)
}

// differ refuses a new value that is the current one, also when the current one is the factory value by an empty
// answer.
func differ(s handSecret, current, replacement []byte) error {
	// No string of the value is made: such a copy could not be wiped.
	known := current
	if len(known) == 0 {
		known = []byte(s.factory)
	}
	if bytes.Equal(replacement, known) {
		return ErrSameValue
	}
	return nil
}

// byHand is what every act by hand has in common: the job, what is judged without the card, the serial number and the
// tries, the floor, the memory of the run, the one send, and the end of the work.
func (c *Card) byHand(ctx context.Context, memory *PINMemory, a handAct) (report PINReport, err error) {
	report = PINReport{Before: -1, After: -1, Total: -1, Outcome: Unchanged}
	if c.o.Job != a.job {
		return report, refused(a.op, ErrJob)
	}
	var sent bool
	var notEnded error // the verification of a test could not be ended
	defer func() {
		// A fault is turned into an error here, and its value is dropped: it could hold a secret.
		if recover() != nil {
			e := refused(a.op, ErrFault)
			if sent {
				e.TryMayBeSpent, report.After = true, -1
				if a.change {
					e.Outcome, e.err = Unknown, fmt.Errorf("%w: %w", ErrFault, ErrChangeUnknown)
					memory.set(c.o.Serial, a.s.kind, a.replacement, markDoubtful)
				}
			}
			report.Outcome, err = e.Outcome, e
		}
		closed := c.Close()
		// After a success a failed close is told by TakeOut alone, so that every error is an [*Error].
		if closed != nil && err != nil {
			err = errors.Join(err, closed)
		}
		report.TakeOut = sent && (report.After < 0 || notEnded != nil || closed != nil)
	}()
	no := func(reason error) (PINReport, error) {
		e := refused(a.op, reason)
		e.TriesLeft = report.Before
		return report, e
	}
	if c.closed {
		return no(ErrEnded)
	}
	if memory == nil || memory.ended() {
		return no(fmt.Errorf("%w: no memory of the run", ErrOptions))
	}
	if err := a.alone.holds(c.o.Serial); err != nil {
		return no(err)
	}
	if err := a.judge(); err != nil {
		return no(err)
	}
	// The card is held to its serial number here, and the session of the driver stays with that one device until the
	// send; a new session would look for the same number again.
	d, err := c.describe(ctx)
	if err != nil {
		return no(err)
	}
	state := a.s.state(d)
	report.Before, report.After, report.Total = state.TriesLeft, state.TriesLeft, state.TriesTotal
	current := a.current
	switch {
	case state.Factory != yubikey.CardYes && state.Factory != yubikey.CardNo:
		return no(ErrNotReported)
	case len(current) == 0 && state.Factory != yubikey.CardYes:
		return no(ErrNotFactory)
	case len(current) != 0 && state.Factory == yubikey.CardYes:
		return no(ErrStillFactory)
	case state.TriesLeft == 0:
		return no(a.s.blocked)
	case state.TriesLeft < HandTries:
		return no(ErrLastTry)
	}
	if len(current) == 0 {
		current = []byte(a.s.factory)
	}
	serial := c.o.Serial
	prior := memory.mark(serial, a.s.kind, current)
	switch {
	case prior == markRefused:
		return no(ErrSentBefore)
	// A card that says that it has the factory value shows that an empty answer sends the right one.
	case prior == markDoubtful && len(a.current) != 0:
		return no(ErrDoubtful)
	}
	// The value is noted before it is sent, so that it is remembered also when the send panics. That of a change is
	// doubtful and not refused: nobody knows then what the card made of it.
	before := markRefused
	if a.change {
		before = markDoubtful
	}
	memory.set(serial, a.s.kind, current, before)
	// unjudged puts back what was known of a value that the card did not judge. A yes of the person is used up.
	unjudged := func() {
		if prior == markAllowed {
			memory.set(serial, a.s.kind, current, markDoubtful)
			return
		}
		memory.set(serial, a.s.kind, current, prior)
	}
	// From here on the number of before says nothing of the card.
	sent, report.After = true, -1
	failed := a.send(ctx, current)
	if a.job == JobTestPIN {
		if e := c.svc.Unlocker().Lock(context.WithoutCancel(ctx)); e != nil {
			notEnded = e
		}
	}
	if d, e := c.describe(context.WithoutCancel(ctx)); e == nil {
		report.After = a.s.state(d).TriesLeft
	}
	if failed == nil {
		memory.set(serial, a.s.kind, current, markNone)
		if a.change {
			// The new value may have been refused at a test before. It is right now.
			memory.set(serial, a.s.kind, a.replacement, markNone)
			report.Outcome = Changed
		}
		return report, nil
	}
	e := fromCard(a.op, failed)
	var ce *yubikey.CardError
	known := errors.As(failed, &ce)
	switch {
	case known && !ce.Sent():
		sent = false
		memory.set(serial, a.s.kind, current, prior)
	case !known || errors.Is(failed, yubikey.ErrCardOutcomeUnknown):
		e.TryMayBeSpent = true
		if !a.change {
			e.Outcome, e.err = Unchanged, fmt.Errorf("%w: %w", ErrUnanswered, e.err)
			break
		}
		// The new value is doubtful too, and never free: the card may have refused it before.
		memory.set(serial, a.s.kind, a.replacement, markDoubtful)
		// The tries give a hint for the words, and settle nothing.
		var hint error
		switch {
		case report.After < 0:
		case report.After < report.Before:
			hint = ErrOldMayBeWrong
		case report.Before < report.Total && report.After == report.Total:
			hint = ErrChangeLikely
		case report.After == report.Before && report.Before < report.Total:
			hint = ErrChangeNotMade
		}
		e.Outcome = Unknown
		if hint == nil {
			e.err = fmt.Errorf("%w: %w", ErrChangeUnknown, e.err)
		} else {
			e.err = fmt.Errorf("%w: %w: %w", ErrChangeUnknown, hint, e.err)
		}
	case errors.Is(failed, yubikey.ErrCardWrongSecret):
		memory.set(serial, a.s.kind, current, markRefused)
	case errors.Is(failed, yubikey.ErrCardBlocked):
		e.err = fmt.Errorf("%w: %w", ErrSaysBlocked, e.err)
	case !a.change:
		e.Outcome, e.err = Unchanged, fmt.Errorf("%w: %w", ErrNotChecked, e.err)
	default:
		// The card said that it did not carry the change out. A try that it counted says that it may have judged the
		// current value; that it did not is known only when no try was counted. The driver reads the tries again for
		// some refusals only, so the numbers of before and after count too, also when one of them could not be read.
		if report.After != report.Before {
			e.TryMayBeSpent = true
		}
		if !e.TryMayBeSpent {
			unjudged()
		}
		reason := ErrChangeRefused
		if errors.Is(failed, yubikey.ErrCardValue) {
			reason = a.s.rule
		}
		e.err = fmt.Errorf("%w: %w", reason, e.err)
	}
	report.Outcome = e.Outcome
	return report, e
}
