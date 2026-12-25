package daycard_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// The new Admin PIN of these tests, and one that no card has.
const (
	newPIN   = "m4tq8rxw2kd9hs3vbn7pfy6c"
	otherPIN = "wr5nc2hj8m"
)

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
	_, err := d.Finish(secret(newPIN), current(adminPIN))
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
			given := daycard.KnownPIN(old)
			if tc.old == "" {
				given = daycard.EmptyAnswer()
			}
			found, err := d.Finish(candidate, given)
			noPINIn(t, err)
			want, result := tc.lines, tc.want
			if tries < daycard.FinishTries {
				want, result = nil, daycard.FoundNeither
				if !errors.Is(err, daycard.ErrTriesLow) {
					t.Errorf("%s, %d tries: %v", name, tries, err)
				}
			} else if !errors.Is(err, tc.err) {
				t.Errorf("%s: %v", name, err)
			}
			if found != result || !slices.Equal(sent(c, from), want) {
				t.Errorf("%s, %d tries: found %d, %q", name, tries, found, sent(c, from))
			}
			if candidate.Len() != 0 || old.Len() != 0 {
				t.Errorf("%s: a PIN was not wiped", name)
			}
			var wrong *daycard.WrongPINError
			if errors.As(err, &wrong) && (wrong.Left != 1 || triesLeft(t, c) != 1) {
				t.Errorf("%s: %d tries are said to be left", name, wrong.Left)
			}
			// A second call with good arguments sends nothing.
			n := len(c.Log())
			again, next := secret(newPIN), secret(adminPIN)
			if _, err := d.Finish(again, daycard.KnownPIN(next)); !errors.Is(err, daycard.ErrEnded) || len(c.Log()) != n ||
				again.Len() != 0 || next.Len() != 0 {
				t.Errorf("%s, again: %v", name, err)
			}
			if tries == daycard.FinishTries && tc.err == nil {
				has(t, c, newPIN)
			}
		}
	}
}

// Both PINs are judged before anything is sent, also when the card has the old one and would refuse the candidate:
// no try is spent. The old PIN is wiped on every refusal.
func TestFinishRefusesBeforeAnythingIsSent(t *testing.T) {
	const factory = openpgpcardtest.FactoryAdminPIN
	for name, tc := range map[string]struct {
		candidate, old string
		want           error
	}{
		"a typed factory PIN":    {newPIN, factory, daycard.ErrFactoryPIN},
		"the factory candidate":  {factory, adminPIN, daycard.ErrFactoryPIN},
		"the candidate again":    {newPIN, newPIN, daycard.ErrSamePIN},
		"a short old PIN":        {newPIN, "abc4567", openpgpapp.ErrPINLength},
		"a long old PIN":         {newPIN, strings.Repeat("k", 128), openpgpapp.ErrPINLength},
		"a short candidate":      {"abc4567", adminPIN, openpgpapp.ErrPINLength},
		"an old PIN that is nil": {newPIN, "none", openpgpapp.ErrPINLength},
		"a wiped old PIN":        {newPIN, "wiped", openpgpapp.ErrPINLength},
		"no candidate":           {"", adminPIN, openpgpapp.ErrPINLength},
	} {
		c := held(adminPIN, 3)
		d, from := setup(t, c, nil)
		candidate, old := secret(tc.candidate), secret(tc.old)
		given := daycard.KnownPIN(old)
		switch tc.old {
		case "none":
			given = daycard.CurrentPIN{}
		case "wiped":
			old.Wipe()
		}
		found, err := d.Finish(candidate, given)
		if found != daycard.FoundNeither || !errors.Is(err, tc.want) || len(sent(c, from)) != 0 || triesLeft(t, c) != 3 {
			t.Errorf("%s: %v, %q", name, err, sent(c, from))
		}
		if candidate.Len() != 0 || (tc.old != "none" && old.Len() != 0) {
			t.Errorf("%s: a PIN was not wiped", name)
		}
		noPINIn(t, err)
	}
	// Out of order: no check yet.
	c := held(adminPIN, 3)
	s, err := openpgpapp.Open(c.Transport(), 1, openpgpapp.Options{})
	must(t, err)
	d := daycard.NewSetup(s)
	defer func() { _ = d.Done() }()
	candidate, old := secret(newPIN), secret(adminPIN)
	if _, err := d.Finish(candidate, daycard.KnownPIN(old)); !errors.Is(err, daycard.ErrOrder) || len(sent(c, 0)) != 0 ||
		candidate.Len() != 0 || old.Len() != 0 {
		t.Error(err)
	}
}

// The check of the old PIN sends one verification. When the card takes the PIN, the same work changes it.
func TestCheckOld(t *testing.T) {
	for name, tc := range map[string]struct{ card, old string }{
		"a typed PIN":     {adminPIN, adminPIN},
		"an empty answer": {openpgpcardtest.FactoryAdminPIN, ""},
	} {
		c := held(tc.card, 3)
		d, from := setup(t, c, nil)
		old := secret(tc.old)
		given := daycard.KnownPIN(old)
		if tc.old == "" {
			given = daycard.EmptyAnswer()
		}
		must(t, d.CheckOld(given, daycard.MinTries))
		if got := sent(c, from); !slices.Equal(got, []string{verifyOld}) || old.Len() != len(tc.old) {
			t.Errorf("%s: %q, and the PIN has %d characters", name, got, old.Len())
		}
		must(t, d.Change(given, secret(newPIN), daycard.MinTries))
		if old.Len() != 0 {
			t.Errorf("%s: the PIN was not wiped", name)
		}
		has(t, c, newPIN)
	}
}

// Every refusal of the check of the old PIN wipes the PIN and ends the work, so that nothing is sent a second time.
func TestCheckOldRefuses(t *testing.T) {
	const factory = openpgpcardtest.FactoryAdminPIN
	for name, tc := range map[string]struct {
		old          string
		tries, floor int
		want         error
		lines        []string
		left         int // of the tries, after the call
	}{
		"a wrong PIN":          {otherPIN + "xy", 3, daycard.MinTries, daycard.ErrOldPINWrong, nil, 2},
		"a typed factory PIN":  {factory, 3, daycard.MinTries, daycard.ErrFactoryPIN, []string{}, 3},
		"too few tries":        {adminPIN, 1, daycard.MinTries, daycard.ErrTriesLow, []string{}, 1},
		"too few to finish":    {adminPIN, 2, daycard.FinishTries, daycard.ErrTriesLow, []string{}, 2},
		"a floor that is none": {adminPIN, 3, 1, openpgpapp.ErrBadArgument, []string{}, 3},
		"a short PIN":          {"abc4567", 3, daycard.MinTries, openpgpapp.ErrPINLength, []string{}, 3},
		"a long PIN":           {strings.Repeat("k", 128), 3, daycard.MinTries, openpgpapp.ErrPINLength, []string{}, 3},
	} {
		c := held(adminPIN, byte(tc.tries))
		d, from := setup(t, c, nil)
		old := secret(tc.old)
		err := d.CheckOld(daycard.KnownPIN(old), tc.floor)
		noPINIn(t, err)
		if !errors.Is(err, tc.want) || old.Len() != 0 || triesLeft(t, c) != tc.left {
			t.Errorf("%s: %v, %d tries left", name, err, triesLeft(t, c))
		}
		if got := sent(c, from); tc.lines != nil && len(got) != 0 || tc.lines == nil && len(got) != 1 {
			t.Errorf("%s: %q", name, got)
		}
		var wrong *daycard.WrongPINError
		if errors.Is(tc.want, daycard.ErrOldPINWrong) && (!errors.As(err, &wrong) || wrong.Left != 2) {
			t.Errorf("%s: %v", name, err)
		}
		n := len(c.Log())
		next := secret(newPIN)
		if err := d.Change(daycard.KnownPIN(secret(adminPIN)), next, daycard.MinTries); !errors.Is(err, daycard.ErrEnded) ||
			len(c.Log()) != n || next.Len() != 0 {
			t.Errorf("%s, then a change: %v", name, err)
		}
	}
	// Out of order: no check of the card yet.
	c := held(adminPIN, 3)
	s, err := openpgpapp.Open(c.Transport(), 1, openpgpapp.Options{})
	must(t, err)
	d := daycard.NewSetup(s)
	defer func() { _ = d.Done() }()
	old := secret(adminPIN)
	if err := d.CheckOld(daycard.KnownPIN(old), daycard.MinTries); !errors.Is(err, daycard.ErrOrder) || len(sent(c, 0)) != 0 || old.Len() != 0 {
		t.Error(err)
	}
}

// The check of the two PINs of a finishing sends nothing. It keeps them when both pass, and wipes them when one does not.
func TestCheckFinish(t *testing.T) {
	const factory = openpgpcardtest.FactoryAdminPIN
	for name, tc := range map[string]struct {
		candidate, old string
		want           error
	}{
		"two PINs":              {newPIN, adminPIN, nil},
		"an empty answer":       {newPIN, "", nil},
		"a typed factory PIN":   {newPIN, factory, daycard.ErrFactoryPIN},
		"the factory candidate": {factory, adminPIN, daycard.ErrFactoryPIN},
		"the candidate again":   {newPIN, newPIN, daycard.ErrSamePIN},
		"a short old PIN":       {newPIN, "abc4567", openpgpapp.ErrPINLength},
	} {
		card := adminPIN
		if tc.old == "" {
			card = factory
		}
		c := held(card, 3)
		d, from := setup(t, c, nil)
		candidate, old := secret(tc.candidate), secret(tc.old)
		given := daycard.KnownPIN(old)
		if tc.old == "" {
			given = daycard.EmptyAnswer()
		}
		err := d.CheckFinish(candidate, given)
		noPINIn(t, err)
		if !errors.Is(err, tc.want) || len(c.Log()) != from {
			t.Errorf("%s: %v, %q", name, err, sent(c, from))
		}
		if tc.want != nil {
			if candidate.Len() != 0 || old.Len() != 0 {
				t.Errorf("%s: a PIN was not wiped", name)
			}
			if _, err := d.Finish(secret(newPIN), daycard.KnownPIN(secret(adminPIN))); !errors.Is(err, daycard.ErrEnded) {
				t.Errorf("%s, then a finishing: %v", name, err)
			}
			continue
		}
		if candidate.Len() != len(tc.candidate) || old.Len() != len(tc.old) {
			t.Errorf("%s: a PIN was wiped", name)
		}
		_, err = d.Finish(candidate, given)
		must(t, err)
		has(t, c, newPIN)
	}
}

// The old PIN of Change is wiped on every refusal too.
func TestChangeWipesThePINsItRefuses(t *testing.T) {
	for name, tc := range map[string]struct {
		old, next string
		floor     int
		tries     byte
	}{
		"a typed factory PIN": {openpgpcardtest.FactoryAdminPIN, newPIN, 2, 3},
		"a factory new PIN":   {adminPIN, openpgpcardtest.FactoryAdminPIN, 2, 3},
		"the same PIN":        {newPIN, newPIN, 2, 3},
		"a short new PIN":     {adminPIN, "abc4567", 2, 3},
		"a bad floor":         {adminPIN, newPIN, 1, 3},
		"too few tries":       {adminPIN, newPIN, 2, 1},
	} {
		c := held(adminPIN, tc.tries)
		d, from := setup(t, c, nil)
		old, next := secret(tc.old), secret(tc.next)
		if err := d.Change(daycard.KnownPIN(old), next, tc.floor); err == nil || len(sent(c, from)) != 0 {
			t.Errorf("%s: %v", name, err)
		}
		if old.Len() != 0 || next.Len() != 0 {
			t.Errorf("%s: a PIN was not wiped", name)
		}
		// A second call with good arguments sends nothing.
		n := len(c.Log())
		if err := d.Change(current(adminPIN), secret(newPIN), 2); !errors.Is(err, daycard.ErrEnded) || len(c.Log()) != n {
			t.Errorf("%s, again: %v", name, err)
		}
	}
}

// deaf loses every read after the card has refused a PIN as often as refusals says.
type deaf struct {
	openpgpapp.Transport
	refusals int
}

func (d *deaf) Transmit(command []byte, budget time.Duration) ([]byte, error) {
	if d.refusals == 0 && len(command) > 1 && command[1] == 0xCA {
		return nil, errCut
	}
	answer, err := d.Transport.Transmit(command, budget)
	if n := len(answer); err == nil && n >= 2 && command[1] == 0x20 && answer[n-2] == 0x69 && answer[n-1] == 0x82 {
		d.refusals--
	}
	return answer, err
}

func TestTheTriesLeftAreNotKnownAfterARefusal(t *testing.T) {
	for _, finish := range []bool{false, true} {
		c := held(otherPIN, 3)
		refusals := 1
		if finish {
			refusals = 2
		}
		d, _ := setup(t, c, func(w openpgpapp.Transport) openpgpapp.Transport { return &deaf{w, refusals} })
		var err error
		if finish {
			_, err = d.Finish(secret(newPIN), current(adminPIN))
		} else {
			err = d.Change(current(adminPIN), secret(newPIN), 2)
		}
		var wrong *daycard.WrongPINError
		if !errors.As(err, &wrong) || wrong.Left != -1 || strings.Contains(err.Error(), "left") {
			t.Errorf("finish %v: %v", finish, err)
		}
		noPINIn(t, err)
	}
}

// The verification of the old PIN in Finish is lost: the change was not sent.
func TestTheVerificationOfTheOldPINIsLost(t *testing.T) {
	for _, delivered := range []bool{true, false} {
		c := held(adminPIN, 3)
		d, from := setup(t, c, func(w openpgpapp.Transport) openpgpapp.Transport {
			return &lossy{Transport: w, ins: 0x20, p2: 0x83, skip: 1, delivered: delivered}
		})
		old := secret(adminPIN)
		found, err := d.Finish(secret(newPIN), daycard.KnownPIN(old))
		if found != daycard.FoundNeither || !errors.Is(err, openpgpapp.ErrSessionDead) || errors.Is(err, daycard.ErrChangeUnknown) || old.Len() != 0 {
			t.Error(err)
		}
		want := []string{verifyNewNot}
		if delivered {
			want = append(want, verifyOld)
		}
		if got := sent(c, from); !slices.Equal(got, want) {
			t.Errorf("delivered %v: %q", delivered, got)
		}
		has(t, c, adminPIN)
	}
}

// more hands the change to the card and answers that there is more to fetch. The fetch then fails.
type more struct{ openpgpapp.Transport }

func (m *more) Transmit(command []byte, budget time.Duration) ([]byte, error) {
	answer, err := m.Transport.Transmit(command, budget)
	if err == nil && len(command) > 1 && command[1] == 0x24 {
		return []byte{0x61, 0x01}, nil
	}
	return answer, err
}

func TestTheRestOfTheAnswerOfTheChangeIsLost(t *testing.T) {
	for _, finish := range []bool{false, true} {
		c := held(adminPIN, 3)
		d, from := setup(t, c, func(w openpgpapp.Transport) openpgpapp.Transport { return &more{w} })
		var err error
		want := []string{verifyOld, changeOldNew}
		if finish {
			var found daycard.Found
			found, err = d.Finish(secret(newPIN), current(adminPIN))
			if found != daycard.FoundOld {
				t.Errorf("found %d", found)
			}
			want = append([]string{verifyNewNot}, want...)
		} else {
			err = d.Change(current(adminPIN), secret(newPIN), 2)
		}
		var lost *openpgpapp.LostError
		if !errors.Is(err, daycard.ErrChangeUnknown) || !errors.As(err, &lost) || lost.Op != "get-response" {
			t.Error(err)
		}
		if got := sent(c, from); !slices.Equal(got, want) {
			t.Errorf("finish %v: %q", finish, got)
		}
		has(t, c, newPIN)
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
				found, err = d.Finish(secret(newPIN), current(adminPIN))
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
				found, err = d.Finish(secret(newPIN), current(adminPIN))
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
			_, err = d.Finish(secret(newPIN), current(adminPIN))
		} else {
			err = d.Change(current(adminPIN), secret(newPIN), 2)
		}
		if !errors.Is(err, openpgpapp.ErrSessionDead) || errors.Is(err, daycard.ErrChangeUnknown) {
			t.Error(err)
		}
		if got := sent(c, from); len(got) != 0 {
			t.Errorf("%q", got)
		}
	}
}

// broken panics at the command with the number left, from 1.
type broken struct {
	openpgpapp.Transport
	armed *int
}

func (b broken) Transmit(command []byte, budget time.Duration) ([]byte, error) {
	if *b.armed > 0 {
		if *b.armed--; *b.armed == 0 {
			panic("test: the reader broke")
		}
	}
	return b.Transport.Transmit(command, budget)
}

// A reader that panics at any command of Change or of Finish leaves no PIN in memory, and the work has ended.
func TestAPanicInASetUpWipesThePINs(t *testing.T) {
	for _, finish := range []bool{false, true} {
		panics := 0
		for at := 1; ; at++ {
			c := held(adminPIN, 3)
			armed := 0
			d, _ := setup(t, c, func(w openpgpapp.Transport) openpgpapp.Transport { return broken{w, &armed} })
			armed = at
			old, next := secret(adminPIN), secret(newPIN)
			panicked := func() (yes bool) {
				defer func() { yes = recover() != nil }()
				if finish {
					_, err := d.Finish(next, daycard.KnownPIN(old))
					must(t, err)
				} else {
					must(t, d.Change(daycard.KnownPIN(old), next, 2))
				}
				return false
			}()
			armed = 0
			if old.Len() != 0 || next.Len() != 0 {
				t.Errorf("finish %v, command %d: a PIN was not wiped", finish, at)
			}
			if !panicked {
				break
			}
			panics++
			if _, err := d.Check(1); !errors.Is(err, daycard.ErrEnded) {
				t.Errorf("finish %v, command %d: %v", finish, at, err)
			}
		}
		if panics < 5 {
			t.Errorf("%d panics", panics)
		}
	}
}
