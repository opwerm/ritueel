package daycard_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// The PINs of the card of these tests, and the ones that a person types instead.
const (
	handUser     = "qx7Kw2-tz9"
	handAdmin    = "Admin-9k2Lm"
	handNewUser  = "nu4 Pq8vv"
	handNewAdmin = "newAdmin-55x"
	handWrong    = "wrong-Zz17"
)

// hand is one of the two PINs in these tests.
type hand struct {
	name        string
	admin       bool
	right, next string
	oldWrong    error
	unknown     error
	unchecked   error
	verify, put string // the lines of the log of an accepted verification and change
	refused     string // and of a refused verification
	p2          byte
}

var hands = []hand{
	{
		name: "user", right: handUser, next: handNewUser, oldWrong: daycard.ErrOldUserPINWrong,
		unknown: daycard.ErrUserPINChangeUnknown, unchecked: daycard.ErrUserPINUnchecked,
		verify: "00200081 Lc 10: 9000", put: "00240081 Lc 19: 9000", refused: "00200081 Lc 10: 6982", p2: 0x81,
	},
	{
		name: "admin", admin: true, right: handAdmin, next: handNewAdmin, oldWrong: daycard.ErrOldPINWrong,
		unknown: daycard.ErrChangeUnknown, unchecked: daycard.ErrNewPINUnchecked,
		verify: "00200083 Lc 11: 9000", put: "00240083 Lc 23: 9000", refused: "00200083 Lc 10: 6982", p2: 0x83,
	},
}

func (h hand) card(tries byte) *openpgpcardtest.Card {
	c := openpgpcardtest.New(openpgpcardtest.Options{UserPIN: handUser, AdminPIN: handAdmin})
	if h.admin {
		c.SetTries(3, 0, tries)
	} else {
		c.SetTries(tries, 0, 3)
	}
	return c
}

func (h hand) test(d *daycard.PINAct, pin string) (daycard.PINReport, error) {
	if h.admin {
		return d.TestAdminPIN(secret(pin))
	}
	return d.TestUserPIN(secret(pin))
}

func (h hand) change(d *daycard.PINAct, old, next string) (daycard.PINReport, error) {
	if h.admin {
		return d.ChangeAdminPIN(daycard.KnownPIN(secret(old)), secret(next), daycard.NotKeptByRitueel(1))
	}
	return d.ChangeUserPIN(secret(old), secret(next))
}

// has says which PIN the card has and how many tries. The model is asked, and the tries are put back.
func (h hand) has(t testing.TB, c *openpgpcardtest.Card) (pin string, tries int) {
	t.Helper()
	s, err := openpgpapp.Open(c.Transport(), 1, openpgpapp.Options{})
	must(t, err)
	defer func() { _ = s.Close() }()
	left, err := s.PINTries()
	must(t, err)
	ref, n := openpgpapp.PINSignature, left.User
	if h.admin {
		ref, n = openpgpapp.PINAdmin, left.Admin
	}
	for _, p := range []string{h.right, h.next} {
		c.SetTries(3, 0, 3)
		if s.VerifyPIN(ref, secret(p), openpgpapp.PINOptions{}) == nil {
			pin = p
		}
	}
	if h.admin {
		c.SetTries(3, 0, byte(n))
	} else {
		c.SetTries(byte(n), 0, 3)
	}
	return pin, n
}

// byHand is a checked work on the card, and the length of the log after the check.
func byHand(t testing.TB, c *openpgpcardtest.Card, m *daycard.PINMemory, through func(openpgpapp.Transport) openpgpapp.Transport) (*daycard.PINAct, int) {
	t.Helper()
	var w openpgpapp.Transport = c.Transport()
	if through != nil {
		w = through(w)
	}
	s, err := openpgpapp.Open(w, 1, openpgpapp.Options{})
	must(t, err)
	d := daycard.NewPINAct(s, m)
	t.Cleanup(func() { _ = d.Done() })
	_, err = d.Check(1)
	must(t, err)
	return d, len(c.Log())
}

// noHandPIN says that a text holds none of the PINs that were typed.
func noHandPIN(t testing.TB, err error) {
	t.Helper()
	if err == nil {
		return
	}
	for _, text := range []string{err.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err)} {
		for _, pin := range []string{handUser, handAdmin, handNewUser, handNewAdmin, handWrong} {
			if strings.Contains(text, pin) {
				t.Error("a text shows a PIN")
			}
		}
	}
}

// unverified says that no verification is left on the card and that it has no power.
func unverified(t testing.TB, c *openpgpcardtest.Card) {
	t.Helper()
	if sign, user, admin := c.Verified(); sign || user || admin || c.Powered() {
		t.Error("the card is still verified or powered")
	}
}

func TestATestOfAPIN(t *testing.T) {
	for _, h := range hands {
		for _, tries := range []byte{2, 3, 5, 10} {
			c := h.card(tries)
			d, from := byHand(t, c, new(daycard.PINMemory), nil)
			r, err := h.test(d, h.right)
			// The model gives back three tries after a right PIN, whatever it had.
			if err != nil || r != (daycard.PINReport{Before: int(tries), After: 3, Outcome: daycard.PINUnchanged}) {
				t.Errorf("%s, right with %d: %+v, %v", h.name, tries, r, err)
			}
			if got := sent(c, from); !slices.Equal(got, []string{h.verify}) {
				t.Errorf("%s, right: %q", h.name, got)
			}
			unverified(t, c)

			c = h.card(tries)
			d, from = byHand(t, c, new(daycard.PINMemory), nil)
			r, err = h.test(d, handWrong)
			var wrong *daycard.WrongPINError
			if !errors.Is(err, daycard.ErrPINRefused) || !errors.Is(err, openpgpapp.ErrWrongPIN) ||
				!errors.As(err, &wrong) || wrong.Left != int(tries)-1 ||
				r.Before != int(tries) || r.After != int(tries)-1 {
				t.Errorf("%s, wrong with %d: %+v, %v", h.name, tries, r, err)
			}
			if got := sent(c, from); !slices.Equal(got, []string{h.refused}) {
				t.Errorf("%s, wrong: %q", h.name, got)
			}
			noHandPIN(t, err)
			unverified(t, c)
		}
	}
}

// The one name that the brief of this work gave: no test and no change sends a PIN to a card with one try or none.
func TestNoOtherActSendsALastTry(t *testing.T) {
	for _, h := range hands {
		for tries := byte(0); tries <= 2; tries++ {
			for _, pin := range []string{h.right, handWrong} {
				for name, work := range map[string]func(*daycard.PINAct) (daycard.PINReport, error){
					"test":   func(d *daycard.PINAct) (daycard.PINReport, error) { return h.test(d, pin) },
					"change": func(d *daycard.PINAct) (daycard.PINReport, error) { return h.change(d, pin, h.next) },
				} {
					c := h.card(tries)
					d, from := byHand(t, c, new(daycard.PINMemory), nil)
					r, err := work(d)
					got := sent(c, from)
					if tries < 2 {
						if !errors.Is(err, daycard.ErrTriesLow) || len(got) != 0 ||
							r != (daycard.PINReport{Before: int(tries), After: int(tries), Outcome: daycard.PINUnchanged}) {
							t.Errorf("%s, %s with %d: %+v, %v, %q", h.name, name, tries, r, err, got)
						}
						continue
					}
					if len(got) == 0 {
						t.Errorf("%s, %s with two: nothing sent, %v", h.name, name, err)
					}
					if _, left := h.has(t, c); left < 1 {
						t.Errorf("%s, %s with two: the PIN is blocked", h.name, name)
					}
				}
			}
		}
	}
}

func TestARefusedPINIsNotSentAgain(t *testing.T) {
	for _, h := range hands {
		c, m := h.card(3), new(daycard.PINMemory)
		d, _ := byHand(t, c, m, nil)
		_, err := h.test(d, handWrong)
		if !errors.Is(err, openpgpapp.ErrWrongPIN) {
			t.Fatal(err)
		}
		for name, work := range map[string]func(*daycard.PINAct) (daycard.PINReport, error){
			"test":   func(d *daycard.PINAct) (daycard.PINReport, error) { return h.test(d, handWrong) },
			"change": func(d *daycard.PINAct) (daycard.PINReport, error) { return h.change(d, handWrong, h.next) },
		} {
			d, from := byHand(t, c, m, nil)
			r, err := work(d)
			if !errors.Is(err, daycard.ErrSentBefore) || len(sent(c, from)) != 0 || r.Before != 2 || r.After != 2 {
				t.Errorf("%s, %s: %+v, %v", h.name, name, r, err)
			}
		}
		// A right PIN is not remembered, and may be typed again.
		for range 2 {
			d, _ := byHand(t, c, m, nil)
			if _, err := h.test(d, h.right); err != nil {
				t.Errorf("%s: %v", h.name, err)
			}
		}
		// Another card of the run is not judged by what this one refused.
		other := openpgpcardtest.New(openpgpcardtest.Options{Serial: "00000002", UserPIN: handWrong, AdminPIN: handWrong})
		s, err := openpgpapp.Open(other.Transport(), 2, openpgpapp.Options{})
		must(t, err)
		d = daycard.NewPINAct(s, m)
		_, err = d.Check(2)
		must(t, err)
		if _, err := h.test(d, handWrong); err != nil {
			t.Errorf("%s, another card: %v", h.name, err)
		}
		// A value that was refused and is then set as the new PIN may be sent.
		d, _ = byHand(t, c, m, nil)
		if _, err := h.change(d, h.right, handWrong); err != nil {
			t.Fatalf("%s: %v", h.name, err)
		}
		d, _ = byHand(t, c, m, nil)
		if _, err := h.test(d, handWrong); err != nil {
			t.Errorf("%s, the new PIN: %v", h.name, err)
		}
	}
}

func TestAChangeOfAPIN(t *testing.T) {
	for _, h := range hands {
		c := h.card(2)
		d, from := byHand(t, c, new(daycard.PINMemory), nil)
		r, err := h.change(d, h.right, h.next)
		if err != nil || r != (daycard.PINReport{Before: 2, After: 3, Outcome: daycard.PINChanged}) {
			t.Errorf("%s: %+v, %v", h.name, r, err)
		}
		if got := sent(c, from); len(got) != 3 || got[1] != h.put {
			t.Errorf("%s: %q", h.name, got)
		}
		unverified(t, c)
		if pin, _ := h.has(t, c); pin != h.next {
			t.Errorf("%s: the card has not the new PIN", h.name)
		}

		c = h.card(3)
		d, from = byHand(t, c, new(daycard.PINMemory), nil)
		r, err = h.change(d, handWrong, h.next)
		var wrong *daycard.WrongPINError
		if !errors.Is(err, h.oldWrong) || !errors.As(err, &wrong) || wrong.Left != 2 ||
			r != (daycard.PINReport{Before: 3, After: 2, Outcome: daycard.PINUnchanged}) {
			t.Errorf("%s, wrong old: %+v, %v", h.name, r, err)
		}
		if got := sent(c, from); !slices.Equal(got, []string{h.refused}) {
			t.Errorf("%s, wrong old: %q", h.name, got)
		}
		noHandPIN(t, err)
		if pin, _ := h.has(t, c); pin != h.right {
			t.Errorf("%s: the card lost its PIN", h.name)
		}
	}
}

// A lost answer, before and after the card carried the command out.
func TestALostAnswerAtATestOrAChange(t *testing.T) {
	for _, h := range hands {
		for _, delivered := range []bool{false, true} {
			lose := func(ins byte, skip int) func(openpgpapp.Transport) openpgpapp.Transport {
				return func(w openpgpapp.Transport) openpgpapp.Transport {
					return &lossy{Transport: w, ins: ins, p2: h.p2, skip: skip, delivered: delivered}
				}
			}
			unknownAfter := daycard.PINReport{Before: 3, After: -1, Outcome: daycard.PINUnchanged, TakeOut: true}

			// The verification of a test, right and wrong.
			for _, pin := range []string{h.right, handWrong} {
				c, m := h.card(3), new(daycard.PINMemory)
				d, _ := byHand(t, c, m, lose(0x20, 0))
				r, err := h.test(d, pin)
				if !errors.Is(err, daycard.ErrPINUnanswered) || !errors.Is(err, openpgpapp.ErrSessionDead) || r != unknownAfter {
					t.Errorf("%s, test, delivered %v: %+v, %v", h.name, delivered, r, err)
				}
				noHandPIN(t, err)
				d, from := byHand(t, c, m, nil)
				if _, err := h.test(d, pin); !errors.Is(err, daycard.ErrSentBefore) || len(sent(c, from)) != 0 {
					t.Errorf("%s, again, delivered %v: %v", h.name, delivered, err)
				}
			}

			// The verification of the old PIN in a change: the change was not sent.
			c := h.card(3)
			d, from := byHand(t, c, new(daycard.PINMemory), lose(0x20, 0))
			r, err := h.change(d, h.right, h.next)
			if !errors.Is(err, daycard.ErrPINUnanswered) || errors.Is(err, h.unknown) || r != unknownAfter {
				t.Errorf("%s, old, delivered %v: %+v, %v", h.name, delivered, r, err)
			}
			if got := sent(c, from); slices.Contains(got, h.put) {
				t.Errorf("%s: the change was sent: %q", h.name, got)
			}

			// The change itself: unknown, whatever the card did.
			c = h.card(3)
			d, _ = byHand(t, c, new(daycard.PINMemory), lose(0x24, 0))
			r, err = h.change(d, h.right, h.next)
			if !errors.Is(err, h.unknown) || r != (daycard.PINReport{Before: 3, After: -1, Outcome: daycard.PINUnknown, TakeOut: true}) {
				t.Errorf("%s, change, delivered %v: %+v, %v", h.name, delivered, r, err)
			}
			noHandPIN(t, err)
			want := h.right
			if delivered {
				want = h.next
			}
			if pin, _ := h.has(t, c); pin != want {
				t.Errorf("%s, change, delivered %v: the model has another PIN", h.name, delivered)
			}

			// The check of the new PIN: changed.
			c = h.card(3)
			m := new(daycard.PINMemory)
			d, _ = byHand(t, c, m, lose(0x20, 1))
			r, err = h.change(d, h.right, h.next)
			if !errors.Is(err, h.unchecked) || r != (daycard.PINReport{Before: 3, After: -1, Outcome: daycard.PINChanged, TakeOut: true}) {
				t.Errorf("%s, check, delivered %v: %+v, %v", h.name, delivered, r, err)
			}
			noHandPIN(t, err)
			// The answer was lost, not refused: the new PIN may be tested.
			d, _ = byHand(t, c, m, nil)
			if _, err := h.test(d, h.next); err != nil {
				t.Errorf("%s, the new PIN after a lost check: %v", h.name, err)
			}
		}
	}
}

// The card is pulled out before each command of a test and of a change.
func TestACardPulledAtATestOrAChange(t *testing.T) {
	for _, h := range hands {
		for name, work := range map[string]func(*daycard.PINAct) (daycard.PINReport, error){
			"test":   func(d *daycard.PINAct) (daycard.PINReport, error) { return h.test(d, h.right) },
			"change": func(d *daycard.PINAct) (daycard.PINReport, error) { return h.change(d, h.right, h.next) },
		} {
			for at := 0; at < 20; at++ {
				c := h.card(3)
				var reader *openpgpcardtest.Transport
				d, from := byHand(t, c, new(daycard.PINMemory), func(w openpgpapp.Transport) openpgpapp.Transport {
					reader = w.(*openpgpcardtest.Transport)
					return w
				})
				reader.UnplugAfter(at)
				r, err := work(d)
				noHandPIN(t, err)
				unverified(t, c)
				changed := slices.Contains(sent(c, from), h.put)
				if changed && r.Outcome == daycard.PINUnchanged || !changed && r.Outcome == daycard.PINChanged {
					t.Errorf("%s, %s, pulled after %d: %+v, %v", h.name, name, at, r, err)
				}
			}
		}
	}
}

func TestWhatIsRefusedBeforeAPINIsSent(t *testing.T) {
	long := strings.Repeat("x", 128)
	type work = func(*daycard.PINAct) (daycard.PINReport, error)
	test := func(h hand, pin string) work {
		return func(d *daycard.PINAct) (daycard.PINReport, error) { return h.test(d, pin) }
	}
	change := func(h hand, old, next string) work {
		return func(d *daycard.PINAct) (daycard.PINReport, error) { return h.change(d, old, next) }
	}
	u, a := hands[0], hands[1]
	for name, tc := range map[string]struct {
		work work
		want error
	}{
		"user, 5":                    {test(u, "13579"), openpgpapp.ErrPINLength},
		"user, 128":                  {test(u, long), openpgpapp.ErrPINLength},
		"admin, 7":                   {test(a, "1357913"), openpgpapp.ErrPINLength},
		"user, factory":              {test(u, openpgpcardtest.FactoryUserPIN), daycard.ErrFactoryPIN},
		"admin, factory":             {test(a, openpgpcardtest.FactoryAdminPIN), daycard.ErrFactoryPIN},
		"user, new 5":                {change(u, u.right, "13579"), daycard.ErrUserPINLength},
		"user, new 128":              {change(u, u.right, long), daycard.ErrUserPINLength},
		"user, new factory":          {change(u, u.right, openpgpcardtest.FactoryUserPIN), daycard.ErrFactoryPIN},
		"user, new accent":           {change(u, u.right, "caf\u00e9-bar"), daycard.ErrUserPINCharacter},
		"user, same":                 {change(u, u.right, u.right), daycard.ErrSameUserPIN},
		"user, old 5":                {change(u, "13579", u.next), openpgpapp.ErrPINLength},
		"admin, new 7":               {change(a, a.right, "1357913"), openpgpapp.ErrPINLength},
		"admin, new factory":         {change(a, a.right, openpgpcardtest.FactoryAdminPIN), daycard.ErrFactoryPIN},
		"admin, new factory six":     {change(a, a.right, openpgpcardtest.FactoryUserPIN+"78"), daycard.ErrFactoryPIN},
		"admin, new tab":             {change(a, a.right, "abcd\tefgh"), daycard.ErrAdminPINCharacter},
		"admin, same":                {change(a, a.right, a.right), daycard.ErrSamePIN},
		"user, factory of the admin": {test(u, openpgpcardtest.FactoryAdminPIN), daycard.ErrFactoryPIN},
		"user, old 128":              {change(u, long, u.next), openpgpapp.ErrPINLength},
		"admin, old 128":             {change(a, long, a.next), openpgpapp.ErrPINLength},
		"admin, old factory typed":   {change(a, openpgpcardtest.FactoryAdminPIN, a.next), daycard.ErrFactoryPIN},
		"user, typed by a key":       {test(u, touched), daycard.ErrTypedByAYubiKey},
		"admin, typed by a key":      {test(a, touched), daycard.ErrTypedByAYubiKey},
		"user, typed after digits":   {test(u, "1234"+touched), daycard.ErrTypedByAYubiKey},
		"user, old typed by a key":   {change(u, touched, u.next), daycard.ErrTypedByAYubiKey},
		"user, new typed by a key":   {change(u, u.right, touched), daycard.ErrTypedByAYubiKey},
		"admin, old typed by a key":  {change(a, touched, a.next), daycard.ErrTypedByAYubiKey},
		"admin, new typed by a key":  {change(a, a.right, touched), daycard.ErrTypedByAYubiKey},
		"admin, nobody's word": {func(d *daycard.PINAct) (daycard.PINReport, error) {
			return d.ChangeAdminPIN(daycard.KnownPIN(secret(handAdmin)), secret(handNewAdmin), daycard.NotKept{})
		}, daycard.ErrAdminPINKept},
		"admin, the word for another card": {func(d *daycard.PINAct) (daycard.PINReport, error) {
			return d.ChangeAdminPIN(daycard.KnownPIN(secret(handAdmin)), secret(handNewAdmin), daycard.NotKeptByRitueel(2))
		}, daycard.ErrAdminPINKept},
	} {
		c := openpgpcardtest.New(openpgpcardtest.Options{UserPIN: handUser, AdminPIN: handAdmin})
		d, from := byHand(t, c, new(daycard.PINMemory), nil)
		asked := len(c.Log())
		r, err := tc.work(d)
		if !errors.Is(err, tc.want) || len(c.Log()) != asked ||
			r != (daycard.PINReport{Before: -1, After: -1, Outcome: daycard.PINUnchanged}) {
			t.Errorf("%s: %+v, %v, %q", name, r, err, sent(c, from))
		}
		noHandPIN(t, err)
		unverified(t, c)
		if _, err := d.TestUserPIN(secret(handUser)); !errors.Is(err, daycard.ErrEnded) {
			t.Errorf("%s, then a call: %v", name, err)
		}
	}
}

func TestACardThatWantsAHashedPINIsSentNone(t *testing.T) {
	for _, h := range hands {
		for _, change := range []bool{false, true} {
			c := openpgpcardtest.New(openpgpcardtest.Options{UserPIN: handUser, AdminPIN: handAdmin, KDF: []byte{0x81, 0x01, 0x03}})
			d, from := byHand(t, c, new(daycard.PINMemory), nil)
			var r daycard.PINReport
			var err error
			if change {
				r, err = h.change(d, h.right, h.next)
			} else {
				r, err = h.test(d, h.right)
			}
			if !errors.Is(err, openpgpapp.ErrPINFormat) || len(sent(c, from)) != 0 || r.Outcome != daycard.PINUnchanged {
				t.Errorf("%s, change %v: %+v, %v", h.name, change, r, err)
			}
		}
	}
}

func TestTheSecretsAreWiped(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{UserPIN: handUser, AdminPIN: handAdmin})
	d, _ := byHand(t, c, new(daycard.PINMemory), nil)
	old, next := secret(handUser), secret(handNewUser)
	_, err := d.ChangeUserPIN(old, next)
	must(t, err)
	pin := secret(handNewUser)
	_, err = d.TestUserPIN(pin)
	if !errors.Is(err, daycard.ErrEnded) || old.Len()+next.Len()+pin.Len() != 0 {
		t.Error(err)
	}
}

// touched is what a touched key could type.
const touched = "ccccccbcdefghijklnrtuvcbdefghijklnrtuvcbdefg"

func TestTypedByAYubiKey(t *testing.T) {
	const code = touched
	for entry, want := range map[string]bool{
		code:               true,
		"1" + code:         true,
		"my pin: " + code:  true,
		"123456789" + code: false,
		"1234" + code[:43]: false,
		"1234" + code[:32]: false,
		code + "1":         false,
		"correct horse battery staple, and a few more words": false,
		"thequickbrownfoxjumpsoverthelazydogagain":           false,
		code[:32]:                     true,
		strings.ToUpper(code):         true,
		code[:31]:                     false,
		code[:43] + "a":               false,
		code[:43] + " ":               false,
		strings.Repeat("12345678", 5): false,
		"":                            false,
	} {
		if got := daycard.TypedByAYubiKey(secret(entry)); got != want {
			t.Errorf("%q: %v", entry, got)
		}
	}
}
