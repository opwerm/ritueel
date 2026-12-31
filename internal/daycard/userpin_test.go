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

// The GPG PIN that the person chooses in these tests, and one that the card has when it is not new.
const (
	gpgPIN      = "qx7Kw2-tz9"
	strangerPIN = "hv8 Dm4rs"
	factoryUser = openpgpcardtest.FactoryUserPIN
)

// The lines of the log of the model, without the reads.
const (
	userFactory    = "00200081 Lc 6: 9000"
	userFactoryNot = "00200081 Lc 6: 6982"
	userTyped      = "00200081 Lc 10: 9000"
	userTypedNot   = "00200081 Lc 10: 6982"
	userChange     = "00240081 Lc 16: 9000"
)

// new1 is the word of the person about the card of these tests.
var new1 = daycard.PersonCalledNew(1)

// heldUser is a card with the user PIN pin ("" is the factory one) and the given tries of it.
func heldUser(pin string, tries byte) *openpgpcardtest.Card {
	c := openpgpcardtest.New(openpgpcardtest.Options{UserPIN: pin})
	c.SetTries(tries, 0, 3)
	return c
}

// pinSetup is a checked work on the card, and the length of the log after the check.
func pinSetup(t testing.TB, c *openpgpcardtest.Card, through func(openpgpapp.Transport) openpgpapp.Transport) (*daycard.PINSetup, int) {
	t.Helper()
	var w openpgpapp.Transport = c.Transport()
	if through != nil {
		w = through(w)
	}
	s, err := openpgpapp.Open(w, 1, openpgpapp.Options{})
	must(t, err)
	d := daycard.NewPINSetup(s)
	t.Cleanup(func() { _ = d.Done() })
	_, err = d.Check(1)
	must(t, err)
	return d, len(c.Log())
}

// userState is the user PIN that the card has, one of those of these tests, and its tries. The test asks the model with
// every PIN and puts the tries back.
func userState(t testing.TB, c *openpgpcardtest.Card) (pin string, tries int) {
	t.Helper()
	s, err := openpgpapp.Open(c.Transport(), 1, openpgpapp.Options{})
	must(t, err)
	defer func() { _ = s.Close() }()
	left, err := s.PINTries()
	must(t, err)
	if left.Admin != 3 {
		t.Errorf("%d tries of the Admin PIN are left", left.Admin)
	}
	for _, p := range []string{factoryUser, gpgPIN, strangerPIN} {
		c.SetTries(3, 0, 3)
		if s.VerifyPIN(openpgpapp.PINSignature, secret(p), openpgpapp.PINOptions{}) == nil {
			pin = p
		}
	}
	c.SetTries(byte(left.User), 0, 3)
	return pin, left.User
}

// noGPGPINIn says that a text holds none of the PINs that were typed.
func noGPGPINIn(t testing.TB, err error) {
	t.Helper()
	if err == nil {
		return
	}
	for _, text := range []string{err.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err)} {
		for _, pin := range []string{gpgPIN, strangerPIN, factoryUser} {
			if strings.Contains(text, pin) {
				t.Error("a text shows a PIN")
			}
		}
	}
}

// A new PIN is judged without a card, and the refusal says the limits and why.
func TestUserPINFits(t *testing.T) {
	for name, tc := range map[string]struct {
		pin  string
		want error
	}{
		"six digits":            {"135790", nil},
		"letters and a space":   {strangerPIN, nil},
		"127 characters":        {strings.Repeat("k", 127), nil},
		"none":                  {"", daycard.ErrUserPINLength},
		"four":                  {"1357", daycard.ErrUserPINLength},
		"five":                  {"13579", daycard.ErrUserPINLength},
		"128 characters":        {strings.Repeat("k", 128), daycard.ErrUserPINLength},
		"an accent":             {"caf\u00e9-bar", daycard.ErrUserPINCharacter},
		"four, six bytes":       {"\u00e9\u00e9ab", daycard.ErrUserPINCharacter},
		"a tab":                 {"abc\tdef", daycard.ErrUserPINCharacter},
		"delete":                {"abcdef\x7f", daycard.ErrUserPINCharacter},
		"the factory PIN":       {factoryUser, daycard.ErrFactoryPIN},
		"the factory's Admin":   {openpgpcardtest.FactoryAdminPIN, daycard.ErrFactoryPIN},
		"the factory PIN and 7": {factoryUser + "7", nil},
	} {
		if err := daycard.UserPINFits(secret(tc.pin)); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	text := daycard.ErrUserPINLength.Error()
	for _, part := range []string{"6 to 127", "gpg itself", "no try is spent"} {
		if !strings.Contains(text, part) {
			t.Errorf("%q does not say %q", text, part)
		}
	}
}

func TestTheCheckOfAGPGPINSetUp(t *testing.T) {
	for tries := byte(0); tries <= 3; tries++ {
		c := heldUser("", tries)
		s, err := openpgpapp.Open(c.Transport(), 1, openpgpapp.Options{ReadOnly: true})
		must(t, err)
		d := daycard.NewPINSetup(s)
		st, err := d.Check(1)
		must(t, err)
		if st.Serial != 1 || st.Tries.User != int(tries) || len(sent(c, 0)) != 0 {
			t.Errorf("%+v, %q", st, sent(c, 0))
		}
		must(t, d.Done())
		must(t, d.Done())
		if c.Powered() {
			t.Error("the card keeps its power")
		}
		if _, err := d.Check(1); !errors.Is(err, daycard.ErrEnded) {
			t.Error(err)
		}
	}
	// A card that fails its check gets no PIN.
	c := openpgpcardtest.New(openpgpcardtest.Options{Firmware: [3]byte{5, 7, 3}})
	for want, serial := range map[error]openpgpapp.Serial{
		daycard.ErrFirmwareOld: 1, openpgpapp.ErrWrongSerial: 2, openpgpapp.ErrBadSerial: 0,
	} {
		s, err := openpgpapp.Open(c.Transport(), 1, openpgpapp.Options{})
		must(t, err)
		d := daycard.NewPINSetup(s)
		if _, err := d.Check(serial); !errors.Is(err, want) {
			t.Error(err)
		}
		pin := secret(gpgPIN)
		if err := d.Set(daycard.PersonCalledNew(serial), pin); !errors.Is(err, daycard.ErrOrder) || pin.Len() != 0 || len(sent(c, 0)) != 0 {
			t.Errorf("%v, %q", err, sent(c, 0))
		}
		must(t, d.Done())
	}
}

// Every count of tries, on a new card and on one that is not.
func TestSetTheGPGPIN(t *testing.T) {
	for name, tc := range map[string]struct {
		card  string
		lines []string
		err   error
	}{
		"a new card":     {"", []string{userFactory, userChange, userTyped}, nil},
		"a card in use":  {strangerPIN, []string{userFactoryNot}, daycard.ErrNotNew},
		"the PIN is set": {gpgPIN, []string{userFactoryNot}, daycard.ErrNotNew},
	} {
		for tries := 0; tries <= 3; tries++ {
			c := heldUser(tc.card, byte(tries))
			had, _ := userState(t, c)
			d, from := pinSetup(t, c, nil)
			pin := secret(gpgPIN)
			err := d.Set(new1, pin)
			noGPGPINIn(t, err)
			got, lines, wantErr := sent(c, from), tc.lines, tc.err
			if tries < daycard.MinTries {
				lines, wantErr = nil, daycard.ErrTriesLow
			}
			if !errors.Is(err, wantErr) || !slices.Equal(got, lines) {
				t.Errorf("%s, %d tries: %v, %q", name, tries, err, got)
			}
			if pin.Len() != 0 {
				t.Errorf("%s: the PIN was not wiped", name)
			}
			has, left := userState(t, c)
			switch {
			case wantErr == nil:
				if has != gpgPIN || left != 3 {
					t.Errorf("%s, %d tries: %d left", name, tries, left)
				}
			case errors.Is(wantErr, daycard.ErrNotNew):
				var wrong *daycard.WrongPINError
				if !errors.As(err, &wrong) || wrong.Left != tries-1 || left != tries-1 || has != had || !errors.Is(err, openpgpapp.ErrWrongPIN) ||
					!strings.Contains(err.Error(), fmt.Sprintf("tries of the GPG PIN left: %d", tries-1)) {
					t.Errorf("%s, %d tries: %v", name, tries, err)
				}
			case left != tries || has != had:
				t.Errorf("%s, %d tries: %d left", name, tries, left)
			}
			// The work has ended, and nothing is sent again.
			n := len(c.Log())
			again := secret(gpgPIN)
			if err := d.Set(new1, again); !errors.Is(err, daycard.ErrEnded) || again.Len() != 0 {
				t.Errorf("%s, again: %v", name, err)
			}
			if _, err := d.Finish(new1, secret(gpgPIN)); !errors.Is(err, daycard.ErrEnded) || len(c.Log()) != n {
				t.Errorf("%s, then a finishing: %v", name, err)
			}
		}
	}
}

// Try sends the typed PIN once and never the factory one, and leaves a try when the card refuses it.
func TestTryTheGPGPIN(t *testing.T) {
	for name, tc := range map[string]struct {
		card  string
		lines []string
		err   error
	}{
		"the card has the typed PIN":   {gpgPIN, []string{userTyped}, nil},
		"the card has the factory PIN": {"", []string{userTypedNot}, daycard.ErrTypedRefused},
		"the card has another PIN":     {strangerPIN, []string{userTypedNot}, daycard.ErrTypedRefused},
	} {
		for tries := 0; tries <= 3; tries++ {
			c := heldUser(tc.card, byte(tries))
			d, from := pinSetup(t, c, nil)
			pin := secret(gpgPIN)
			err := d.Try(new1, pin)
			noGPGPINIn(t, err)
			got, lines, wantErr, after := sent(c, from), tc.lines, tc.err, tries-1
			if tc.err == nil {
				after = 3
			}
			if tries < daycard.MinTries {
				lines, wantErr, after = nil, daycard.ErrTriesLow, tries
			}
			if !errors.Is(err, wantErr) || !slices.Equal(got, lines) || pin.Len() != 0 {
				t.Errorf("%s, %d tries: %v, %q", name, tries, err, got)
			}
			if _, left := userState(t, c); left != after {
				t.Errorf("%s, %d tries: %d left", name, tries, left)
			}
		}
	}
}

// Every count of tries, and every PIN that the card may have, on the way that finishes a stopped set-up.
func TestFinishTheGPGPIN(t *testing.T) {
	for name, tc := range map[string]struct {
		card  string
		found daycard.Found
		lines []string
		err   error
	}{
		"the card has the typed PIN":   {gpgPIN, daycard.FoundCandidate, []string{userTyped}, nil},
		"the card has the factory PIN": {"", daycard.FoundOld, []string{userTypedNot, userFactory, userChange, userTyped}, nil},
		"the card has neither":         {strangerPIN, daycard.FoundNeither, []string{userTypedNot, userFactoryNot}, daycard.ErrNeitherUserPIN},
	} {
		for tries := 0; tries <= 3; tries++ {
			c := heldUser(tc.card, byte(tries))
			d, from := pinSetup(t, c, nil)
			pin := secret(gpgPIN)
			found, err := d.Finish(new1, pin)
			noGPGPINIn(t, err)
			got, wantFound, lines, wantErr := sent(c, from), tc.found, tc.lines, tc.err
			if tries < daycard.FinishTries {
				wantFound, lines, wantErr = daycard.FoundNeither, nil, daycard.ErrTriesLow
			}
			if found != wantFound || !errors.Is(err, wantErr) || !slices.Equal(got, lines) || pin.Len() != 0 {
				t.Errorf("%s, %d tries: found %d, %v, %q", name, tries, found, err, got)
			}
			has, left := userState(t, c)
			switch {
			case wantErr == nil:
				if has != gpgPIN || left != 3 {
					t.Errorf("%s: %d tries left", name, left)
				}
			case errors.Is(wantErr, daycard.ErrNeitherUserPIN):
				var wrong *daycard.WrongPINError
				if !errors.As(err, &wrong) || wrong.Left != 1 || left != 1 || !errors.Is(err, daycard.ErrTypedRefused) {
					t.Errorf("%s: %v, %d left", name, err, left)
				}
			case left != tries:
				t.Errorf("%s, %d tries: %d left", name, tries, left)
			}
		}
	}
}

// Everything that is known without the card is refused before a PIN is sent, in both ways, and the PIN is wiped.
func TestAGPGPINSetUpRefusesBeforeAnythingIsSent(t *testing.T) {
	for name, tc := range map[string]struct {
		said daycard.CalledNew
		pin  string
		want error
	}{
		"nobody called it new":     {daycard.CalledNew{}, gpgPIN, daycard.ErrNotCalledNew},
		"the word about no card":   {daycard.PersonCalledNew(0), gpgPIN, daycard.ErrNotCalledNew},
		"the word about another":   {daycard.PersonCalledNew(2), gpgPIN, daycard.ErrNotCalledNew},
		"a PIN for websites":       {new1, "1357", daycard.ErrUserPINLength},
		"five characters":          {new1, "13579", daycard.ErrUserPINLength},
		"128 characters":           {new1, strings.Repeat("k", 128), daycard.ErrUserPINLength},
		"no PIN":                   {new1, "", daycard.ErrUserPINLength},
		"an accent":                {new1, "caf\u00e9-bar", daycard.ErrUserPINCharacter},
		"the factory PIN":          {new1, factoryUser, daycard.ErrFactoryPIN},
		"the factory's Admin PIN":  {new1, openpgpcardtest.FactoryAdminPIN, daycard.ErrFactoryPIN},
		"too long for this card":   {new1, strings.Repeat("k", 17), openpgpapp.ErrPINLength},
		"a card that wants a hash": {new1, gpgPIN, openpgpapp.ErrPINFormat},
	} {
		for _, finish := range []bool{false, true} {
			o := openpgpcardtest.Options{MaxPINLength: 16}
			if errors.Is(tc.want, openpgpapp.ErrPINFormat) {
				o.KDF = []byte{0x81, 0x01, 0x03}
			}
			c := openpgpcardtest.New(o)
			d, from := pinSetup(t, c, nil)
			asked := len(c.Log())
			pin := secret(tc.pin)
			var err error
			if finish {
				_, err = d.Finish(tc.said, pin)
			} else {
				err = d.Set(tc.said, pin)
			}
			if !errors.Is(err, tc.want) || len(sent(c, from)) != 0 || pin.Len() != 0 {
				t.Errorf("%s, finish %v: %v, %q", name, finish, err, sent(c, from))
			}
			// What the PIN or the word alone decides asks the card nothing at all.
			ofCard := errors.Is(tc.want, openpgpapp.ErrPINLength) || errors.Is(tc.want, openpgpapp.ErrPINFormat)
			if !ofCard && len(c.Log()) != asked {
				t.Errorf("%s, finish %v: the card was asked", name, finish)
			}
			if tc.pin != "" && strings.Contains(err.Error(), tc.pin) {
				t.Errorf("%s: a text shows the PIN", name)
			}
			if err := d.Set(new1, secret(gpgPIN)); !errors.Is(err, daycard.ErrEnded) || len(sent(c, from)) != 0 {
				t.Errorf("%s, then a good call: %v", name, err)
			}
		}
	}
	// Out of order: no check yet.
	c := heldUser("", 3)
	s, err := openpgpapp.Open(c.Transport(), 1, openpgpapp.Options{})
	must(t, err)
	d := daycard.NewPINSetup(s)
	defer func() { _ = d.Done() }()
	if _, err := d.Finish(new1, secret(gpgPIN)); !errors.Is(err, daycard.ErrOrder) || len(sent(c, 0)) != 0 {
		t.Error(err)
	}
}

// cut is a place where the card is pulled out: before the command with the number at reaches it, or after it carried
// that command out. at 0 is no cut.
type cut struct {
	at    int
	after bool
}

// runCut is one run of the program: it opens the card, reads it, does the work and is cut. It says whether the cut
// came.
func runCut(t *testing.T, c *openpgpcardtest.Card, k cut, work func(*daycard.PINSetup, daycard.SetupState) error) (bool, error) {
	t.Helper()
	w := &wire{Transport: c.Transport()}
	s, err := openpgpapp.Open(w, 1, openpgpapp.Options{})
	must(t, err)
	d := daycard.NewPINSetup(s)
	defer func() { _ = d.Done() }()
	st, err := d.Check(1)
	must(t, err)
	from := len(c.Log())
	w.n, w.at, w.delivered = 0, k.at, k.after
	err = work(d, st)
	came := k.at > 0 && w.n >= k.at
	w.at = 0

	noGPGPINIn(t, err)
	factory, typedNot := 0, 0
	for _, l := range sent(c, from) {
		if strings.HasPrefix(l, "00200081 Lc 6:") {
			factory++
		}
		if l == userTypedNot {
			typedNot++
		}
	}
	if factory > 1 || typedNot > 1 {
		t.Errorf("one run sent the factory PIN %d times, and the typed one %d times to a refusal", factory, typedNot)
	}
	return came, err
}

func setNew(d *daycard.PINSetup, _ daycard.SetupState) error { return d.Set(new1, secret(gpgPIN)) }

// goOn is the next run after a stop, as the page of Finish says: with fewer tries than Finish needs, the card has
// refused the typed PIN before, and Set ends the work.
func goOn(d *daycard.PINSetup, st daycard.SetupState) error {
	if st.Tries.User < daycard.FinishTries {
		return setNew(d, st)
	}
	_, err := d.Finish(new1, secret(gpgPIN))
	return err
}

// The card is pulled out before and after every command of the first run, and then before and after every command of
// the run that finishes. After each stop the card has the factory PIN or the typed one, and never fewer than two tries.
// The next run that is not cut ends with the typed PIN and all tries.
func TestAGPGPINSetUpThatIsCutAnywhere(t *testing.T) {
	cuts := 0
	// story plays the runs on a card of its own. It says whether every cut came.
	story := func(first, second cut) bool {
		c := heldUser("", 3)
		name := fmt.Sprintf("first %+v, second %+v", first, second)
		known := func(run string) {
			if has, left := userState(t, c); (has != factoryUser && has != gpgPIN) || left < daycard.MinTries {
				t.Fatalf("%s: after the %s run the card has %d tries, and a known PIN: %v", name, run, left, has != "")
			}
		}
		for i, k := range []cut{first, second} {
			if k.at == 0 {
				continue
			}
			work, run := setNew, "first"
			if i == 1 {
				work, run = goOn, "second"
			}
			came, err := runCut(t, c, k, work)
			if !came {
				must(t, err)
				return false
			}
			if err == nil {
				t.Fatalf("%s: the %s run was cut and says nothing", name, run)
			}
			cuts++
			known(run)
		}
		if _, err := runCut(t, c, cut{}, goOn); err != nil {
			t.Fatalf("%s: the last run: %v", name, err)
		}
		if has, left := userState(t, c); has != gpgPIN || left != 3 {
			t.Fatalf("%s: at the end the card has %d tries, and the typed PIN: %v", name, left, has == gpgPIN)
		}
		return true
	}
	for _, after := range []bool{false, true} {
		for at := 1; story(cut{at, after}, cut{}); at++ {
			for _, again := range []bool{false, true} {
				for next := 1; story(cut{at, after}, cut{next, again}); next++ {
				}
			}
		}
	}
	t.Logf("%d cuts", cuts)
	if cuts < 100 {
		t.Errorf("only %d cuts", cuts)
	}
}

// What the error of a lost command says: the caller tells the person which PIN the card may have.
func TestWhatALostCommandOfAGPGPINSetUpSays(t *testing.T) {
	for name, tc := range map[string]struct {
		ins    byte
		skip   int
		finish bool
		want   []error
		not    []error
		found  daycard.Found
	}{
		"the factory PIN": {0x20, 0, false, []error{openpgpapp.ErrSessionDead},
			[]error{daycard.ErrUserPINUnknown, daycard.ErrUserPINUnchecked, daycard.ErrNotNew}, 0},
		"the change":    {0x24, 0, false, []error{daycard.ErrUserPINUnknown}, []error{daycard.ErrUserPINUnchecked}, 0},
		"the check":     {0x20, 1, false, []error{daycard.ErrUserPINUnchecked}, []error{daycard.ErrUserPINUnknown}, 0},
		"the typed PIN": {0x20, 0, true, []error{daycard.ErrTypedUnanswered}, []error{daycard.ErrTypedRefused}, daycard.FoundNeither},
		"the factory PIN, finishing": {0x20, 1, true, []error{daycard.ErrTypedRefused, openpgpapp.ErrSessionDead},
			[]error{daycard.ErrUserPINUnknown, daycard.ErrTypedUnanswered}, daycard.FoundNeither},
		"the change, finishing": {0x24, 0, true, []error{daycard.ErrTypedRefused, daycard.ErrUserPINUnknown}, nil, daycard.FoundOld},
		"the check, finishing":  {0x20, 2, true, []error{daycard.ErrTypedRefused, daycard.ErrUserPINUnchecked}, nil, daycard.FoundOld},
	} {
		for _, delivered := range []bool{false, true} {
			c := heldUser("", 3)
			d, _ := pinSetup(t, c, func(w openpgpapp.Transport) openpgpapp.Transport {
				return &lossy{Transport: w, ins: tc.ins, p2: 0x81, skip: tc.skip, delivered: delivered}
			})
			var err error
			found := daycard.FoundNeither
			if tc.finish {
				found, err = d.Finish(new1, secret(gpgPIN))
			} else {
				err = d.Set(new1, secret(gpgPIN))
			}
			noGPGPINIn(t, err)
			for _, want := range tc.want {
				if !errors.Is(err, want) {
					t.Errorf("%s, delivered %v: %v is not %v", name, delivered, err, want)
				}
			}
			for _, not := range tc.not {
				if errors.Is(err, not) {
					t.Errorf("%s, delivered %v: %v is %v", name, delivered, err, not)
				}
			}
			if found != tc.found {
				t.Errorf("%s, delivered %v: found %d", name, delivered, found)
			}
		}
	}
}

// A card that answers the change with a refusal, and one whose answer is announced and never comes, are not told as
// cards that surely kept the factory PIN.
func TestAChangeOfTheGPGPINThatIsNotConfirmed(t *testing.T) {
	for name, through := range map[string]func(openpgpapp.Transport) openpgpapp.Transport{
		"refused":         func(w openpgpapp.Transport) openpgpapp.Transport { return &shortens{w} },
		"more to be read": func(w openpgpapp.Transport) openpgpapp.Transport { return &more{w} },
	} {
		c := heldUser("", 3)
		d, from := pinSetup(t, c, through)
		err := d.Set(new1, secret(gpgPIN))
		noGPGPINIn(t, err)
		if got := sent(c, from); !errors.Is(err, daycard.ErrUserPINUnknown) || len(got) != 2 {
			t.Errorf("%s: %v, %q", name, err, got)
		}
		d, _ = pinSetup(t, c, nil)
		_, err = d.Finish(new1, secret(gpgPIN))
		must(t, err)
		if has, left := userState(t, c); has != gpgPIN || left != 3 {
			t.Errorf("%s: %d tries left", name, left)
		}
	}
}

func TestTheTriesOfTheGPGPINAreNotKnownAfterARefusal(t *testing.T) {
	c := heldUser(strangerPIN, 3)
	d, _ := pinSetup(t, c, func(w openpgpapp.Transport) openpgpapp.Transport { return &deaf{w, 1} })
	err := d.Set(new1, secret(gpgPIN))
	var wrong *daycard.WrongPINError
	if !errors.As(err, &wrong) || wrong.Left != -1 || strings.Contains(err.Error(), "left") {
		t.Error(err)
	}
}

// A reader that panics at any command leaves no PIN in memory, and the work has ended.
func TestAPanicInAGPGPINSetUpWipesThePIN(t *testing.T) {
	for _, finish := range []bool{false, true} {
		panics := 0
		for at := 1; ; at++ {
			c := heldUser("", 3)
			armed := 0
			d, _ := pinSetup(t, c, func(w openpgpapp.Transport) openpgpapp.Transport { return broken{w, &armed} })
			armed = at
			pin := secret(gpgPIN)
			panicked := func() (yes bool) {
				defer func() { yes = recover() != nil }()
				if finish {
					_, err := d.Finish(new1, pin)
					must(t, err)
				} else {
					must(t, d.Set(new1, pin))
				}
				return false
			}()
			armed = 0
			if pin.Len() != 0 {
				t.Errorf("finish %v, command %d: the PIN was not wiped", finish, at)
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

// The set PIN is one that the work of a ceremony takes, and the keys and the Admin PIN of the card are as they were.
func TestACeremonyTakesTheGPGPINThatWasSet(t *testing.T) {
	c := newCard(openpgpcardtest.Options{UserPIN: factoryUser})
	c.SetKey(openpgpcardtest.Signature, openpgpcardtest.Key{Fingerprint: oldFingerprint, Created: oldCreated})
	key := c.PublicKey(openpgpcardtest.Signature)
	d, _ := pinSetup(t, c, nil)
	must(t, d.Set(new1, secret(gpgPIN)))
	must(t, d.Done())
	day, _, _ := open(t, c)
	_, err := day.Check(1)
	must(t, err)
	must(t, day.Unlock(secret(gpgPIN), secret(adminPIN)))
	if !key.Equal(c.PublicKey(openpgpcardtest.Signature)) {
		t.Error("the key of the card changed")
	}
}
