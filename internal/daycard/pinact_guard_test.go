package daycard_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// tampered is a reader that does something of its own to the commands with the instruction ins and the parameter p2,
// after skip of them passed.
type tampered struct {
	openpgpapp.Transport
	ins, p2 byte
	skip    int
	does    func(forward func() ([]byte, error)) ([]byte, error)
}

func (m *tampered) Transmit(command []byte, budget time.Duration) ([]byte, error) {
	if len(command) > 3 && command[1] == m.ins && command[3] == m.p2 {
		if m.skip--; m.skip < 0 {
			return m.does(func() ([]byte, error) { return m.Transport.Transmit(command, budget) })
		}
	}
	return m.Transport.Transmit(command, budget)
}

func tamper(ins, p2 byte, skip int, does func(func() ([]byte, error)) ([]byte, error)) func(openpgpapp.Transport) openpgpapp.Transport {
	return func(w openpgpapp.Transport) openpgpapp.Transport {
		return &tampered{Transport: w, ins: ins, p2: p2, skip: skip, does: does}
	}
}

// answers is a card that answers with the status word and does nothing.
func answers(sw uint16) func(func() ([]byte, error)) ([]byte, error) {
	return func(func() ([]byte, error)) ([]byte, error) { return []byte{byte(sw >> 8), byte(sw)}, nil }
}

// panics is a reader that fails badly after the card took the command.
func panics(forward func() ([]byte, error)) ([]byte, error) {
	_, _ = forward()
	panic("test: the reader fails")
}

// recovered runs a work as a caller that recovers does.
func recovered(work func()) (caught bool) {
	defer func() { caught = recover() != nil }()
	work()
	return false
}

// sentBefore says that the value is not sent again, by a test of it.
func sentBefore(t *testing.T, h hand, c *openpgpcardtest.Card, m *daycard.PINMemory, pin string) {
	t.Helper()
	d, from := byHand(t, c, m, nil)
	if _, err := h.test(d, pin); !errors.Is(err, daycard.ErrSentBefore) || len(sent(c, from)) != 0 {
		t.Errorf("%s: sent again: %v, %q", h.name, err, sent(c, from))
	}
}

func TestAPanicOfTheReaderDoesNotLoseTheMemory(t *testing.T) {
	for _, h := range hands {
		for name, tc := range map[string]struct {
			ins  byte
			skip int
			work func(*daycard.PINAct)
			kept string
		}{
			"test":          {0x20, 0, func(d *daycard.PINAct) { _, _ = h.test(d, handWrong) }, handWrong},
			"old":           {0x20, 0, func(d *daycard.PINAct) { _, _ = h.change(d, handWrong, h.next) }, handWrong},
			"at the change": {0x24, 0, func(d *daycard.PINAct) { _, _ = h.change(d, handWrong, h.next) }, handWrong},
			"the new one":   {0x20, 1, func(d *daycard.PINAct) { _, _ = h.change(d, h.right, h.next) }, h.next},
		} {
			c, m := h.card(3), new(daycard.PINMemory)
			d, _ := byHand(t, c, m, tamper(tc.ins, h.p2, tc.skip, panics))
			if name == "at the change" {
				// The change command is reached only with an old PIN that the card takes.
				tc.work = func(d *daycard.PINAct) { _, _ = h.change(d, h.right, h.next) }
				tc.kept = h.right
			}
			if !recovered(func() { tc.work(d) }) {
				t.Fatalf("%s, %s: no panic", h.name, name)
			}
			sentBefore(t, h, c, m, tc.kept)
		}
	}
}

func TestANewPINThatTheCardTookAndRefusesIsNotSentAgain(t *testing.T) {
	for _, h := range hands {
		c, m := h.card(3), new(daycard.PINMemory)
		d, _ := byHand(t, c, m, tamper(0x24, h.p2, 0, answers(0x9000)))
		r, err := h.change(d, h.right, h.next)
		if !errors.Is(err, h.unchecked) || r.Outcome != daycard.PINChanged || r.After != 2 {
			t.Errorf("%s: %+v, %v", h.name, r, err)
		}
		sentBefore(t, h, c, m, h.next)
	}
}

// A try is spent by someone else between the read of the act and the read of the card layer: no last try is sent.
func TestNoLastTryWhenTheCountFallsBetweenTwoReads(t *testing.T) {
	for _, h := range hands {
		for name, tc := range map[string]struct {
			read   int // which read of the PW status bytes finds one try, from 0: Check, the act, then the layer
			change bool
			sent   int
		}{
			"test":             {2, false, 0},
			"change":           {2, true, 0},
			"check of the new": {3, true, 2},
		} {
			c, m := h.card(3), new(daycard.PINMemory)
			d, from := byHand(t, c, m, tamper(0xCA, 0xC4, tc.read, func(forward func() ([]byte, error)) ([]byte, error) {
				if h.admin {
					c.SetTries(3, 0, 1)
				} else {
					c.SetTries(1, 0, 3)
				}
				return forward()
			}))
			var err error
			if tc.change {
				_, err = h.change(d, h.right, h.next)
			} else {
				_, err = h.test(d, h.right)
			}
			if !errors.Is(err, openpgpapp.ErrLastTry) || len(sent(c, from)) != tc.sent {
				t.Errorf("%s, %s: %v, %q", h.name, name, err, sent(c, from))
			}
			// Nothing was sent of that value, so it may be sent when there are tries again.
			pin := h.right
			if tc.sent > 0 {
				pin = h.next
			}
			c.SetTries(3, 0, 3)
			d, _ = byHand(t, c, m, nil)
			if _, err := h.test(d, pin); err != nil {
				t.Errorf("%s, %s, later: %v", h.name, name, err)
			}
		}
	}
}

func TestAnAnswerThatIsNoYesAndNoNo(t *testing.T) {
	for _, h := range hands {
		for sw, want := range map[uint16]error{0x6983: openpgpapp.ErrPINBlocked, 0x6A80: daycard.ErrPINNotChecked, 0x6D00: daycard.ErrPINNotChecked} {
			c, m := h.card(3), new(daycard.PINMemory)
			d, _ := byHand(t, c, m, tamper(0x20, h.p2, 0, answers(sw)))
			r, err := h.test(d, handWrong)
			// After 6D00 the layer ends the session, so the card cannot be shown to be left.
			if !errors.Is(err, want) || errors.Is(err, daycard.ErrPINUnanswered) || r.TakeOut != (r.After < 0) {
				t.Errorf("%s, %04X: %+v, %v", h.name, sw, r, err)
			}
			sentBefore(t, h, c, m, handWrong)
		}
		for _, sw := range []uint16{0x6983, 0x6985, 0x6A80, 0x6D00, 0x6581} {
			c := h.card(3)
			d, _ := byHand(t, c, new(daycard.PINMemory), tamper(0x24, h.p2, 0, answers(sw)))
			r, err := h.change(d, h.right, h.next)
			refused := sw != 0x6581
			if errors.Is(err, daycard.ErrPINChangeRefused) != refused || errors.Is(err, h.unknown) == refused ||
				(r.Outcome == daycard.PINUnchanged) != refused || errors.Is(err, h.oldWrong) {
				t.Errorf("%s, change %04X: %+v, %v", h.name, sw, r, err)
			}
		}
	}
}

// The verification of the old PIN announces more of an answer, and the fetch of it is lost: no change was sent.
func TestALostFetchAfterTheOldPINIsNotASentChange(t *testing.T) {
	for _, h := range hands {
		c, m := h.card(3), new(daycard.PINMemory)
		announced := false
		d, from := byHand(t, c, m, func(w openpgpapp.Transport) openpgpapp.Transport {
			more := tamper(0x20, h.p2, 0, func(func() ([]byte, error)) ([]byte, error) {
				announced = true
				return []byte{0x61, 0x10}, nil
			})(w)
			// Only the fetch after the verification is lost: the reads of the card fetch too.
			return tamper(0xC0, 0x00, 0, func(forward func() ([]byte, error)) ([]byte, error) {
				if !announced {
					return forward()
				}
				return nil, errCut
			})(more)
		})
		r, err := h.change(d, h.right, h.next)
		if !errors.Is(err, daycard.ErrPINUnanswered) || errors.Is(err, h.unknown) || r.Outcome != daycard.PINUnchanged ||
			slices.Contains(sent(c, from), h.put) {
			t.Errorf("%s: %+v, %v", h.name, r, err)
		}
		sentBefore(t, h, c, m, h.right)
	}
}

func TestAValueThatAChangeMayHaveMadeRightMayBeSent(t *testing.T) {
	for _, h := range hands {
		c, m := h.card(3), new(daycard.PINMemory)
		d, _ := byHand(t, c, m, nil)
		_, _ = h.test(d, h.next)
		d, _ = byHand(t, c, m, func(w openpgpapp.Transport) openpgpapp.Transport {
			return &lossy{Transport: w, ins: 0x24, p2: h.p2, delivered: true}
		})
		if _, err := h.change(d, h.right, h.next); !errors.Is(err, h.unknown) {
			t.Fatalf("%s: %v", h.name, err)
		}
		d, _ = byHand(t, c, m, nil)
		if _, err := h.test(d, h.next); err != nil {
			t.Errorf("%s: %v", h.name, err)
		}
	}
}

func TestWhatOnePINRefusedSaysNothingOfTheOther(t *testing.T) {
	u, a := hands[0], hands[1]
	c, m := u.card(3), new(daycard.PINMemory)
	d, _ := byHand(t, c, m, nil)
	_, _ = u.test(d, handWrong)
	d, from := byHand(t, c, m, nil)
	if _, err := a.test(d, handWrong); !errors.Is(err, openpgpapp.ErrWrongPIN) || len(sent(c, from)) != 1 {
		t.Error(err)
	}
}

func TestAnActNeedsACheckAndAMemory(t *testing.T) {
	c := hands[0].card(3)
	open := func() *openpgpapp.Session {
		s, err := openpgpapp.Open(c.Transport(), 1, openpgpapp.Options{})
		must(t, err)
		return s
	}
	from := len(c.Log())
	d := daycard.NewPINAct(open(), new(daycard.PINMemory))
	if _, err := d.TestUserPIN(secret(handUser)); !errors.Is(err, daycard.ErrOrder) || len(sent(c, from)) != 0 {
		t.Error(err)
	}
	wiped := new(daycard.PINMemory)
	wiped.Wipe()
	for _, m := range []*daycard.PINMemory{nil, wiped} {
		d := daycard.NewPINAct(open(), m)
		if _, err := d.Check(1); !errors.Is(err, openpgpapp.ErrBadArgument) {
			t.Error(err)
		}
		_ = d.Done()
	}
}

func TestAFactoryAdminPINIsSentOnlyForAnEmptyAnswer(t *testing.T) {
	c, m := openpgpcardtest.New(openpgpcardtest.Options{}), new(daycard.PINMemory)
	change := func(old daycard.CurrentPIN) error {
		d, _ := byHand(t, c, m, nil)
		_, err := d.ChangeAdminPIN(old, secret(handNewAdmin), daycard.NotKeptByRitueel(1))
		return err
	}
	typed := secret(openpgpcardtest.FactoryAdminPIN)
	from := len(c.Log())
	if err := change(daycard.KnownPIN(typed)); !errors.Is(err, daycard.ErrFactoryPIN) || len(sent(c, from)) != 0 || typed.Len() != 0 {
		t.Error(err)
	}
	must(t, change(daycard.EmptyAnswer()))
	// The card has a PIN of its own now: the factory one is refused once and not sent again.
	if err := change(daycard.EmptyAnswer()); !errors.Is(err, daycard.ErrOldPINWrong) {
		t.Error(err)
	}
	from = len(c.Log())
	if err := change(daycard.EmptyAnswer()); !errors.Is(err, daycard.ErrSentBefore) || len(sent(c, from)) != 0 {
		t.Error(err)
	}
}

var errPower = errors.New("test: the power stays")

func TestACardThatMayStayVerifiedIsSaidSo(t *testing.T) {
	for _, h := range hands {
		c := h.card(3)
		var broken bool
		d, _ := byHand(t, c, new(daycard.PINMemory), func(w openpgpapp.Transport) openpgpapp.Transport {
			return &lateNoPower{Transport: w, broken: &broken}
		})
		broken = true
		r, err := h.test(d, h.right)
		if !errors.Is(err, errPower) || !r.TakeOut {
			t.Errorf("%s, no power off: %+v, %v", h.name, r, err)
		}
		// Only the last read of the tries is lost: no error, and the card stays verified.
		c = h.card(3)
		d, _ = byHand(t, c, new(daycard.PINMemory), tamper(0xCA, 0xC4, 3, func(func() ([]byte, error)) ([]byte, error) { return nil, errCut }))
		r, err = h.test(d, h.right)
		if sign, _, admin := c.Verified(); err != nil || r.After != -1 || !r.TakeOut || !(sign || admin) {
			t.Errorf("%s, the last read: %+v, %v", h.name, r, err)
		}
	}
}

// lateNoPower cannot take the power away once broken is set: the opening of a session takes it away too.
type lateNoPower struct {
	openpgpapp.Transport
	broken *bool
}

func (l *lateNoPower) PowerOff(budget time.Duration) error {
	if *l.broken {
		return errPower
	}
	return l.Transport.PowerOff(budget)
}

func TestTheMemoryPrintsAFixedWordAndIsWiped(t *testing.T) {
	h := hands[0]
	c, m := h.card(3), new(daycard.PINMemory)
	d, _ := byHand(t, c, m, nil)
	_, _ = h.test(d, handWrong)
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%d"} {
		if got := fmt.Sprintf(verb, m); got != "daycard.PINMemory(not shown)" {
			t.Errorf("%s: %s", verb, got)
		}
		if got := fmt.Sprintf(verb, struct{ M *daycard.PINMemory }{m}); strings.Contains(got, "salt") {
			t.Errorf("%s: %s", verb, got)
		}
	}
	d, from := byHand(t, c, m, nil)
	m.Wipe()
	m.Wipe()
	// A memory that was wiped during a work lets nothing pass.
	if _, err := h.test(d, handWrong); !errors.Is(err, daycard.ErrSentBefore) || len(sent(c, from)) != 0 {
		t.Error(err)
	}
}
