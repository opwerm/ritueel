package daycard_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// The new Admin PIN of these tests, and one that no card has.
const (
	newPIN   = "m4tq8rxw2kd9hs3vbn7pfy6c"
	otherPIN = "wr5nc2hj8m"
)

var errNoAsk = errors.New("test: nobody was to be asked")

// The lines of the log of the model, without the reads.
const (
	verifyOld     = "00200083 Lc 8: 9000"  // adminPIN and the factory PIN are 8 and 8 characters
	verifyOldNot  = "00200083 Lc 8: 6982"  //
	verifyNew     = "00200083 Lc 24: 9000" // newPIN
	verifyNewNot  = "00200083 Lc 24: 6982" //
	changeOldNew  = "00240083 Lc 32: 9000"
	changeRefused = "00240083 Lc 32: 6A80"
)

// sent is every command that reached the card and neither selects nor reads: the VERIFYs, the changes and any write.
func sent(c *openpgpcardtest.Card, from int) (lines []string) {
	for _, l := range c.Log()[from:] {
		if l.INS != 0xA4 && l.INS != 0xCA && l.INS != 0xC0 && l.INS != 0xF1 {
			lines = append(lines, l.String())
		}
	}
	return lines
}

// lossy loses the exchange of the command with the instruction ins: the card gets it when delivered.
type lossy struct {
	openpgpapp.Transport
	ins, p2   byte
	skip      int // how many such commands pass first
	delivered bool
}

func (l *lossy) Transmit(command []byte, budget time.Duration) ([]byte, error) {
	if len(command) > 3 && command[1] == l.ins && command[3] == l.p2 {
		if l.skip--; l.skip < 0 {
			if l.delivered {
				_, _ = l.Transport.Transmit(command, budget)
			}
			return nil, errCut
		}
	}
	return l.Transport.Transmit(command, budget)
}

// setup is a checked set-up work on the card, and the length of the log after the check.
func setup(t testing.TB, c *openpgpcardtest.Card, through func(openpgpapp.Transport) openpgpapp.Transport) (*daycard.Setup, int) {
	t.Helper()
	var w openpgpapp.Transport = c.Transport()
	if through != nil {
		w = through(w)
	}
	s, err := openpgpapp.Open(w, 1, openpgpapp.Options{})
	must(t, err)
	d := daycard.NewSetup(s)
	t.Cleanup(func() { _ = d.Done() })
	_, err = d.Check(1)
	must(t, err)
	return d, len(c.Log())
}

// held is a card with the Admin PIN pin and the given tries of it.
func held(pin string, tries byte) *openpgpcardtest.Card {
	c := openpgpcardtest.New(openpgpcardtest.Options{AdminPIN: pin})
	c.SetTries(3, 0, tries)
	return c
}

// has says that the card takes the Admin PIN, without spending a try of the test.
func has(t testing.TB, c *openpgpcardtest.Card, pin string) {
	t.Helper()
	c.SetTries(3, 0, 3)
	s, err := openpgpapp.Open(c.Transport(), 1, openpgpapp.Options{})
	must(t, err)
	defer func() { _ = s.Close() }()
	if err := s.VerifyPIN(openpgpapp.PINAdmin, secret(pin), openpgpapp.PINOptions{}); err != nil {
		t.Errorf("the card does not have the PIN: %v", err)
	}
}

func triesLeft(t testing.TB, c *openpgpcardtest.Card) int {
	t.Helper()
	s, err := openpgpapp.Open(c.Transport(), 1, openpgpapp.Options{ReadOnly: true})
	must(t, err)
	defer func() { _ = s.Close() }()
	tries, err := s.PINTries()
	must(t, err)
	return tries.Admin
}

func current(text string) daycard.CurrentPIN {
	if text == "" {
		return daycard.EmptyAnswer()
	}
	return daycard.KnownPIN(secret(text))
}

func noPINIn(t testing.TB, err error) {
	t.Helper()
	if err == nil {
		return
	}
	for _, pin := range []string{adminPIN, newPIN, otherPIN, openpgpcardtest.FactoryAdminPIN} {
		if strings.Contains(err.Error(), pin) {
			t.Error("a text shows a PIN")
		}
	}
}

func TestTheCheckOfASetUpReadsOnly(t *testing.T) {
	for tries := byte(0); tries <= 3; tries++ {
		c := held(adminPIN, tries)
		c.SetTries(0, 0, tries) // the user PIN is none of this work
		s, err := openpgpapp.Open(c.Transport(), 1, openpgpapp.Options{ReadOnly: true})
		must(t, err)
		d := daycard.NewSetup(s)
		st, err := d.Check(1)
		must(t, err)
		if st.Serial != 1 || st.Firmware.String() != "5.8.0" || st.Tries.Admin != int(tries) || len(sent(c, 0)) != 0 {
			t.Errorf("%+v, %v", st, sent(c, 0))
		}
		must(t, d.Done())
		must(t, d.Done())
		if c.Powered() {
			t.Error("the card keeps its power")
		}
	}
}

func TestTheCheckOfASetUpRefuses(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{Firmware: [3]byte{5, 7, 3}})
	s, err := openpgpapp.Open(c.Transport(), 1, openpgpapp.Options{})
	must(t, err)
	d := daycard.NewSetup(s)
	defer func() { _ = d.Done() }()
	for want, serial := range map[error]openpgpapp.Serial{
		daycard.ErrFirmwareOld:    1,
		openpgpapp.ErrWrongSerial: 2,
		openpgpapp.ErrBadSerial:   0,
	} {
		if _, err := d.Check(serial); !errors.Is(err, want) {
			t.Error(err)
		}
		// A card that failed its check gets no PIN.
		old, next := secret(adminPIN), secret(newPIN)
		err := d.Change(daycard.KnownPIN(old), next, daycard.MinTries)
		if !errors.Is(err, daycard.ErrOrder) && !errors.Is(err, daycard.ErrEnded) {
			t.Error(err)
		}
		if old.Len() != 0 || next.Len() != 0 || len(sent(c, 0)) != 0 {
			t.Errorf("%v", sent(c, 0))
		}
		d = daycard.NewSetup(s)
	}
}

// Every count of tries, on the first set-up and on setting up again, with each floor.
func TestChange(t *testing.T) {
	const factory = openpgpcardtest.FactoryAdminPIN
	for name, tc := range map[string]struct {
		card, old string // old "" is the empty answer
		floor     int
		right     bool
	}{
		"the empty answer, floor 2": {factory, "", 2, true},
		"the empty answer, floor 3": {factory, "", 3, true},
		"a typed PIN":               {adminPIN, adminPIN, 2, true},
		"a wrong typed PIN":         {adminPIN, otherPIN, 2, false},
		"a wrong empty answer":      {adminPIN, "", 2, false},
		"a wrong PIN, floor 3":      {adminPIN, otherPIN, 3, false},
	} {
		for tries := 0; tries <= 3; tries++ {
			c := held(tc.card, byte(tries))
			d, from := setup(t, c, nil)
			old, next := secret(tc.old), secret(newPIN)
			given := daycard.KnownPIN(old)
			if tc.old == "" {
				given = daycard.EmptyAnswer()
			}
			err := d.Change(given, next, tc.floor)
			noPINIn(t, err)
			oldLine := len(tc.old)
			if tc.old == "" {
				oldLine = len(factory)
			}
			var want []string
			switch {
			case tries < tc.floor:
				if !errors.Is(err, daycard.ErrTriesLow) {
					t.Errorf("%s, %d tries: %v", name, tries, err)
				}
			case tc.right:
				want = []string{verifyOld, changeOldNew, verifyNew}
				if err != nil {
					t.Errorf("%s, %d tries: %v", name, tries, err)
				}
			default:
				want = []string{(openpgpcardtest.Command{INS: 0x20, P2: 0x83, Lc: oldLine, SW: 0x6982}).String()}
				var wrong *daycard.WrongPINError
				if !errors.Is(err, daycard.ErrOldPINWrong) || !errors.Is(err, openpgpapp.ErrWrongPIN) || !errors.As(err, &wrong) ||
					wrong.Left != tries-1 || errors.Is(err, daycard.ErrChangeUnknown) || errors.Is(err, daycard.ErrNeitherPIN) {
					t.Errorf("%s, %d tries: %v", name, tries, err)
				}
			}
			if got := sent(c, from); !slices.Equal(got, want) {
				t.Errorf("%s, %d tries: %q", name, tries, got)
			}
			if old.Len() != 0 || next.Len() != 0 {
				t.Errorf("%s: a PIN was not wiped", name)
			}
			// The work has ended, and nothing is sent again.
			n := len(c.Log())
			if err := d.Change(current(tc.card), secret(newPIN), 2); !errors.Is(err, daycard.ErrEnded) || len(c.Log()) != n {
				t.Errorf("%s, again: %v", name, err)
			}
			if _, err := d.Check(1); !errors.Is(err, daycard.ErrEnded) {
				t.Errorf("%s, a check: %v", name, err)
			}
			if tries >= tc.floor && tc.right {
				has(t, c, newPIN)
			}
		}
	}
}

func TestChangeRefusesBeforeAnythingIsSent(t *testing.T) {
	const factory = openpgpcardtest.FactoryAdminPIN
	for name, tc := range map[string]struct {
		old   daycard.CurrentPIN
		next  string
		floor int
		want  error
	}{
		"a typed factory PIN":       {current(factory), newPIN, 2, daycard.ErrFactoryPIN},
		"the factory PIN as new":    {current(adminPIN), factory, 2, daycard.ErrFactoryPIN},
		"the user's factory PIN":    {current(adminPIN), openpgpcardtest.FactoryUserPIN, 2, daycard.ErrFactoryPIN},
		"the same PIN twice":        {current(newPIN), newPIN, 2, daycard.ErrSamePIN},
		"a floor of 1":              {current(adminPIN), newPIN, 1, openpgpapp.ErrBadArgument},
		"a floor of 4":              {current(adminPIN), newPIN, 4, openpgpapp.ErrBadArgument},
		"no current PIN":            {daycard.CurrentPIN{}, newPIN, 2, openpgpapp.ErrPINLength},
		"a new PIN that is short":   {current(adminPIN), "abc4567", 2, openpgpapp.ErrPINLength},
		"an old PIN that is short":  {current("abc4567"), newPIN, 2, openpgpapp.ErrPINLength},
		"a new PIN that is too big": {current(adminPIN), strings.Repeat("k", 128), 2, openpgpapp.ErrPINLength},
	} {
		c := held(adminPIN, 3)
		d, from := setup(t, c, nil)
		err := d.Change(tc.old, secret(tc.next), tc.floor)
		if !errors.Is(err, tc.want) || len(sent(c, from)) != 0 {
			t.Errorf("%s: %v, %q", name, err, sent(c, from))
		}
		noPINIn(t, err)
	}
	// The same secret for both, which is one lock.
	c := held(adminPIN, 3)
	d, from := setup(t, c, nil)
	one := secret(newPIN)
	if err := d.Change(daycard.KnownPIN(one), one, 2); !errors.Is(err, daycard.ErrSamePIN) || len(sent(c, from)) != 0 {
		t.Error(err)
	}
}

// A card that takes shorter PINs than the new one gets no PIN at all.
func TestAPINAboveTheMaximumOfTheCard(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{AdminPIN: adminPIN, MaxPINLength: 16})
	d, from := setup(t, c, nil)
	if err := d.Change(current(adminPIN), secret(newPIN), 2); !errors.Is(err, openpgpapp.ErrPINLength) || len(sent(c, from)) != 0 {
		t.Errorf("%v, %q", err, sent(c, from))
	}
	d, from = setup(t, c, nil)
	_, err := d.Finish(secret(newPIN), func() (daycard.CurrentPIN, error) { return daycard.CurrentPIN{}, errNoAsk })
	if !errors.Is(err, openpgpapp.ErrPINLength) || len(sent(c, from)) != 0 {
		t.Errorf("%v, %q", err, sent(c, from))
	}
}

// Every count of tries, and every PIN that the card may have, on the path that finishes a stopped set-up.
func TestFinish(t *testing.T) {
	const factory = openpgpcardtest.FactoryAdminPIN
	for name, tc := range map[string]struct {
		card, old string // old "" is the empty answer
		want      daycard.Found
		lines     []string
		err       error
	}{
		"the card has the candidate":  {newPIN, adminPIN, daycard.FoundCandidate, []string{verifyNew}, nil},
		"the card has the old PIN":    {adminPIN, adminPIN, daycard.FoundOld, []string{verifyNewNot, verifyOld, changeOldNew, verifyNew}, nil},
		"the card has the factory":    {factory, "", daycard.FoundOld, []string{verifyNewNot, verifyOld, changeOldNew, verifyNew}, nil},
		"the card has neither":        {otherPIN, adminPIN, daycard.FoundNeither, []string{verifyNewNot, verifyOldNot}, daycard.ErrNeitherPIN},
		"neither, by an empty answer": {otherPIN, "", daycard.FoundNeither, []string{verifyNewNot, verifyOldNot}, daycard.ErrNeitherPIN},
	} {
		for tries := 0; tries <= 3; tries++ {
			c := held(tc.card, byte(tries))
			d, from := setup(t, c, nil)
			candidate, old := secret(newPIN), secret(tc.old)
			asked := 0
			found, err := d.Finish(candidate, func() (daycard.CurrentPIN, error) {
				asked++
				if tc.old == "" {
					return daycard.EmptyAnswer(), nil
				}
				return daycard.KnownPIN(old), nil
			})
			noPINIn(t, err)
			want, result := tc.lines, tc.want
			if tries < daycard.FinishTries {
				want, result = nil, daycard.FoundNeither
				if !errors.Is(err, daycard.ErrTriesLow) || asked != 0 {
					t.Errorf("%s, %d tries: %v", name, tries, err)
				}
			} else if !errors.Is(err, tc.err) {
				t.Errorf("%s: %v", name, err)
			}
			if found != result || !slices.Equal(sent(c, from), want) {
				t.Errorf("%s, %d tries: found %d, %q", name, tries, found, sent(c, from))
			}
			if candidate.Len() != 0 || (asked > 0 && old.Len() != 0) || (result == daycard.FoundCandidate && asked != 0) {
				t.Errorf("%s: %d asked, or a PIN was not wiped", name, asked)
			}
			var wrong *daycard.WrongPINError
			if errors.As(err, &wrong) && (wrong.Left != 1 || triesLeft(t, c) != 1) {
				t.Errorf("%s: %d tries are said to be left", name, wrong.Left)
			}
			n := len(c.Log())
			if _, err := d.Finish(secret(newPIN), nil); err == nil || len(c.Log()) != n {
				t.Errorf("%s, again: %v", name, err)
			}
			if tries == daycard.FinishTries && tc.err == nil {
				has(t, c, newPIN)
			}
		}
	}
}

func TestFinishRefusesTheOldPINThatItIsGiven(t *testing.T) {
	failed := errors.New("test: the sealed file does not open")
	for name, tc := range map[string]struct {
		old  daycard.CurrentPIN
		fail error
		want error
	}{
		"the answer failed":   {current(adminPIN), failed, failed},
		"a typed factory PIN": {current(openpgpcardtest.FactoryAdminPIN), nil, daycard.ErrFactoryPIN},
		"the candidate again": {current(newPIN), nil, daycard.ErrSamePIN},
		"a short PIN":         {current("abc4567"), nil, openpgpapp.ErrPINLength},
		"no PIN":              {daycard.CurrentPIN{}, nil, openpgpapp.ErrPINLength},
	} {
		c := held(adminPIN, 3)
		d, from := setup(t, c, nil)
		found, err := d.Finish(secret(newPIN), func() (daycard.CurrentPIN, error) { return tc.old, tc.fail })
		if found != daycard.FoundNeither || !errors.Is(err, tc.want) || !slices.Equal(sent(c, from), []string{verifyNewNot}) {
			t.Errorf("%s: %v, %q", name, err, sent(c, from))
		}
		noPINIn(t, err)
	}
	c := held(adminPIN, 3)
	d, from := setup(t, c, nil)
	for _, candidate := range []string{openpgpcardtest.FactoryAdminPIN, newPIN} {
		var old func() (daycard.CurrentPIN, error)
		if candidate != newPIN {
			old = func() (daycard.CurrentPIN, error) { return daycard.CurrentPIN{}, errNoAsk }
		}
		if _, err := d.Finish(secret(candidate), old); err == nil || errors.Is(err, errNoAsk) || len(sent(c, from)) != 0 {
			t.Errorf("%v, %q", err, sent(c, from))
		}
		d, from = setup(t, c, nil)
	}
}

// The answer to the change is lost, whether the card got the command or not: the card may have either PIN.
func TestTheAnswerOfTheChangeIsLost(t *testing.T) {
	for _, delivered := range []bool{true, false} {
		for _, finish := range []bool{false, true} {
			c := held(adminPIN, 3)
			d, from := setup(t, c, func(w openpgpapp.Transport) openpgpapp.Transport {
				return &lossy{Transport: w, ins: 0x24, p2: 0x83, delivered: delivered}
			})
			var err error
			var want []string
			if finish {
				var found daycard.Found
				found, err = d.Finish(secret(newPIN), func() (daycard.CurrentPIN, error) { return current(adminPIN), nil })
				if found != daycard.FoundOld {
					t.Errorf("found %d", found)
				}
				want = []string{verifyNewNot, verifyOld}
			} else {
				err = d.Change(current(adminPIN), secret(newPIN), 2)
				want = []string{verifyOld}
			}
			if delivered {
				want = append(want, changeOldNew)
			}
			var lost *openpgpapp.LostError
			if !errors.Is(err, daycard.ErrChangeUnknown) || !errors.As(err, &lost) || errors.Is(err, daycard.ErrNewPINUnchecked) {
				t.Error(err)
			}
			noPINIn(t, err)
			if got := sent(c, from); !slices.Equal(got, want) {
				t.Errorf("delivered %v, finish %v: %q", delivered, finish, got)
			}
			if delivered {
				has(t, c, newPIN)
			} else {
				has(t, c, adminPIN)
			}
		}
	}
}

// A refusal of the change itself, after the old PIN was taken, is not told as a PIN that is surely unchanged.
func TestTheCardRefusesTheChange(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{AdminPIN: adminPIN})
	d, from := setup(t, c, func(w openpgpapp.Transport) openpgpapp.Transport { return &shortens{w} })
	err := d.Change(current(adminPIN), secret(newPIN), 2)
	var refused *openpgpapp.StatusError
	if !errors.Is(err, daycard.ErrChangeUnknown) || !errors.As(err, &refused) {
		t.Error(err)
	}
	if got := sent(c, from); !slices.Equal(got, []string{verifyOld, "00240083 Lc 9: 6A80"}) {
		t.Errorf("%q", got)
	}
}

// shortens hands the card a change whose new PIN is one character, which the card refuses with 6A80.
type shortens struct{ openpgpapp.Transport }

func (s *shortens) Transmit(command []byte, budget time.Duration) ([]byte, error) {
	if len(command) > 5 && command[1] == 0x24 {
		command = append(slices.Clone(command[:4]), append([]byte{9}, command[5:14]...)...)
	}
	return s.Transport.Transmit(command, budget)
}

func TestTheCheckOfTheNewPINFails(t *testing.T) {
	for _, delivered := range []bool{true, false} {
		for _, finish := range []bool{false, true} {
			c := held(adminPIN, 3)
			skip := 1 // the verification of the old PIN
			if finish {
				skip = 2 // and the one of the candidate before it
			}
			d, from := setup(t, c, func(w openpgpapp.Transport) openpgpapp.Transport {
				return &lossy{Transport: w, ins: 0x20, p2: 0x83, skip: skip, delivered: delivered}
			})
			var err error
			want := []string{verifyOld, changeOldNew}
			if finish {
				var found daycard.Found
				found, err = d.Finish(secret(newPIN), func() (daycard.CurrentPIN, error) { return current(adminPIN), nil })
				if found != daycard.FoundOld {
					t.Errorf("found %d", found)
				}
				want = append([]string{verifyNewNot}, want...)
			} else {
				err = d.Change(current(adminPIN), secret(newPIN), 2)
			}
			if !errors.Is(err, daycard.ErrNewPINUnchecked) || errors.Is(err, daycard.ErrChangeUnknown) {
				t.Error(err)
			}
			noPINIn(t, err)
			if delivered {
				want = append(want, verifyNew)
			}
			if got := sent(c, from); !slices.Equal(got, want) {
				t.Errorf("delivered %v, finish %v: %q", delivered, finish, got)
			}
		}
	}
}

// An exchange that is lost before the change leaves the card with the PIN that it had.
func TestAnExchangeThatIsLostBeforeTheChange(t *testing.T) {
	for _, finish := range []bool{false, true} {
		c := held(adminPIN, 3)
		d, from := setup(t, c, func(w openpgpapp.Transport) openpgpapp.Transport {
			return &lossy{Transport: w, ins: 0x20, p2: 0x83}
		})
		var err error
		if finish {
			_, err = d.Finish(secret(newPIN), func() (daycard.CurrentPIN, error) { return daycard.CurrentPIN{}, errNoAsk })
		} else {
			err = d.Change(current(adminPIN), secret(newPIN), 2)
		}
		if !errors.Is(err, openpgpapp.ErrSessionDead) || errors.Is(err, daycard.ErrChangeUnknown) || errors.Is(err, errNoAsk) {
			t.Error(err)
		}
		if got := sent(c, from); len(got) != 0 {
			t.Errorf("%q", got)
		}
	}
}

func TestAPanicInASetUpWipesThePINs(t *testing.T) {
	c := held(adminPIN, 3)
	d, _ := setup(t, c, nil)
	candidate := secret(newPIN)
	func() {
		defer func() {
			if recover() == nil {
				t.Error("no panic")
			}
		}()
		_, _ = d.Finish(candidate, func() (daycard.CurrentPIN, error) { panic("test: broke") })
	}()
	var none apdu.Secret
	if candidate.Len() != none.Len() {
		t.Error("the candidate was not wiped")
	}
}
