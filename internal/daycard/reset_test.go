package daycard_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/mgmtcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// The commands of a reset, as the log of the card shows them.
const (
	adminSpent = "00200083 Lc 8: 6982"
	userSpent  = "00200081 Lc 8: 6982"
	switchOff  = "00E60000 Lc 0: 9000"
	switchOn   = "00440000 Lc 0: 9000"
)

// cardSerial is a made-up number that stands out in a text.
const cardSerial = 7654321

// resettable is a card with both applications and a key in each place.
func resettable(o openpgpcardtest.Options, m mgmtcardtest.Options) *openpgpcardtest.Card {
	if m.Serial == 0 {
		m.Serial = cardSerial
	}
	if o.Serial == "" {
		o.Serial = fmt.Sprintf("%08d", m.Serial)
	}
	if o.Firmware == [3]byte{} {
		o.Firmware = [3]byte{5, 8, 0}
	}
	if m.Firmware == [3]byte{} {
		m.Firmware = o.Firmware
	}
	m.SaysAll = true
	o.Resettable, o.Beside = true, mgmtcardtest.New(m)
	c := newCard(o)
	c.SetKey(openpgpcardtest.Signature, openpgpcardtest.Key{Fingerprint: oldFingerprint, Created: oldCreated})
	c.SetKey(openpgpcardtest.Decryption, openpgpcardtest.Key{Imported: true, Fingerprint: [20]byte{2}, Created: oldCreated})
	c.SetKey(openpgpcardtest.Authentication, openpgpcardtest.Key{Fingerprint: [20]byte{3}, Created: oldCreated})
	return c
}

// plugged opens the card for a reset and looks at it.
func plugged(t testing.TB, tr openpgpapp.Transport) (*daycard.Reset, daycard.Part) {
	t.Helper()
	info, s, err := mgmtapp.OpenForReset(tr, cardSerial, openpgpapp.Options{})
	must(t, err)
	r := daycard.NewReset(s, info)
	t.Cleanup(func() { _ = r.Done() })
	seen, err := r.Look()
	must(t, err)
	return r, seen
}

// acts is every command from a place of the log on that does not only read.
func acts(c *openpgpcardtest.Card, from int) (lines []string) {
	for _, l := range c.Log()[from:] {
		switch {
		case l.INS == 0xA4, l.INS == 0xCA, l.INS == 0xC0, l.INS == 0xF1, l.INS == 0x47 && l.P1 == 0x81:
		default:
			lines = append(lines, l.String())
		}
	}
	return lines
}

func times(line string, n int) []string { return slices.Repeat([]string{line}, n) }

// truth is the state of the model card, without a command.
func truth(c *openpgpcardtest.Card) daycard.PartState {
	user, _, admin := c.Tries()
	switch {
	case c.Terminated():
		return daycard.PartOff
	case user == 0 && admin == 0:
		return daycard.PartBothBlocked
	case admin == 0:
		return daycard.PartAdminBlocked
	case user == 0:
		return daycard.PartUserBlocked
	case c.Public(openpgpcardtest.Signature) == nil && c.Public(openpgpcardtest.Decryption) == nil && c.Public(openpgpcardtest.Authentication) == nil:
		return daycard.PartEmpty
	}
	return daycard.PartWorking
}

// plainError holds that an error shows no PIN, no value that was sent and no serial number.
func plainError(t testing.TB, err error) {
	t.Helper()
	if err == nil {
		return
	}
	for _, text := range []string{err.Error(), fmt.Sprintf("%+v", err)} {
		for _, hidden := range []string{userPIN, adminPIN, openpgpcardtest.FactoryUserPIN, openpgpcardtest.FactoryAdminPIN, fmt.Sprint(cardSerial), "0000000000", "\x00"} {
			if strings.Contains(text, hidden) {
				t.Errorf("an error shows %q: %q", hidden, text)
			}
		}
	}
}

// isEmptied holds that the card is as the factory gives it, and its own certificate is the one of before.
func isEmptied(t testing.TB, c *openpgpcardtest.Card, certificate []byte) {
	t.Helper()
	if truth(c) != daycard.PartEmpty || !bytes.Equal(c.AttestationCertificate(), certificate) {
		t.Errorf("the card is not as the factory gives it: %s", truth(c))
	}
	if user, reset, admin := c.Tries(); user != 3 || reset != 0 || admin != 3 {
		t.Errorf("the counters are %d %d %d", user, reset, admin)
	}
}

func TestEmpty(t *testing.T) {
	type options = openpgpcardtest.Options
	for name, tc := range map[string]struct {
		o           options
		tries       []byte
		user, admin int // the tries that are spent
	}{
		"a fresh card":                       {user: 3, admin: 3},
		"what the specification allows":      {o: options{TerminateOnAdminAlone: true}, user: 3, admin: 3},
		"one and five tries":                 {o: options{MaxUserTries: 1, MaxAdminTries: 5}, user: 1, admin: 5},
		"255 tries":                          {o: options{MaxUserTries: 255, MaxAdminTries: 2}, user: 255, admin: 2},
		"some tries are gone":                {tries: []byte{1, 0, 2}, user: 1, admin: 2},
		"a reset code":                       {tries: []byte{3, 3, 3}, user: 3, admin: 3},
		"the Admin PIN is blocked":           {tries: []byte{2, 0, 0}, user: 2, admin: 0},
		"the user PIN is blocked":            {tries: []byte{0, 0, 3}, user: 0, admin: 3},
		"both are blocked":                   {tries: []byte{0, 0, 0}},
		"a reader with short commands alone": {o: options{NoExtended: true}, user: 3, admin: 3},
	} {
		t.Run(name, func(t *testing.T) {
			c := resettable(tc.o, mgmtcardtest.Options{})
			if tc.tries != nil {
				c.SetTries(tc.tries[0], tc.tries[1], tc.tries[2])
			}
			certificate := c.AttestationCertificate()
			tr := c.Transport()
			if tc.o.NoExtended {
				tr = c.ShortTransport()
			}
			r, seen := plugged(t, tr)
			if seen.State() != truth(c) || len(acts(c, 0)) != 0 || !bytes.Equal(seen.FactoryCertificate, certificate) ||
				seen.Keys[0].Fingerprint != oldFingerprint || seen.Keys[1].Origin != openpgpapp.KeyImported || len(seen.Keys[2].Public.Bytes) == 0 {
				t.Fatalf("%s: %+v, sent %v", seen.State(), seen, acts(c, 0))
			}
			got, err := r.Empty(t.Context(), seen)
			must(t, err)
			if got.State != daycard.PartEmpty || !got.Sent || got.Factory != daycard.FactorySame || got.Part.Serial != cardSerial ||
				got.Part.Tries.User != 3 || got.Part.Tries.Admin != 3 {
				t.Errorf("%+v", got)
			}
			want := slices.Concat(times(adminSpent, tc.admin), times(userSpent, tc.user), []string{switchOff, switchOn})
			if lines := acts(c, 0); !slices.Equal(lines, want) {
				t.Errorf("sent %v", lines)
			}
			isEmptied(t, c, certificate)
			// One call ends the work.
			n := len(c.Log())
			// A second call, as after a double click, says what the first one did.
			again, err := r.Empty(t.Context(), got.Part)
			if !errors.Is(err, daycard.ErrEnded) || !reflect.DeepEqual(again, got) || !reflect.DeepEqual(r.Result(), got) {
				t.Errorf("%v, %+v", err, again)
			}
			if _, err := r.Look(); !errors.Is(err, daycard.ErrEnded) {
				t.Error(err)
			}
			must(t, r.Done())
			must(t, r.Done())
			if len(c.Log()) != n || tr.Closed() != 1 || c.Powered() || c.OffList() != 0 {
				t.Errorf("closed %d, powered %v, %d commands off the list", tr.Closed(), c.Powered(), c.OffList())
			}
		})
	}
}

// The card is taken out before, and after, every command of a reset, also in the middle of one that goes on. Every time
// the card itself says on the next run where the reset stopped, and that run can finish it or leave the card alone.
func TestACutResetIsSeenAndCanOnlyBeFinished(t *testing.T) {
	type options = openpgpcardtest.Options
	found := map[daycard.PartState]int{}
	for name, tc := range map[string]struct {
		o     options
		tries []byte
	}{
		"both PINs are needed":         {},
		"the Admin PIN is enough":      {o: options{TerminateOnAdminAlone: true}},
		"6985 to the selection":        {o: options{OffAnswer: 0x6985}},
		"9000 to the selection":        {o: options{OffAnswer: 0x9000}},
		"two and four tries":           {o: options{MaxUserTries: 2, MaxAdminTries: 4}},
		"from a blocked Admin PIN":     {tries: []byte{3, 0, 0}},
		"from both PINs being blocked": {tries: []byte{0, 0, 0}},
	} {
		for _, delivered := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, delivered %v", name, delivered), func(t *testing.T) {
				for n, done := 0, false; !done; n++ {
					if n > 200 {
						t.Fatal("the work does not end")
					}
					c := resettable(tc.o, mgmtcardtest.Options{})
					if tc.tries != nil {
						c.SetTries(tc.tries[0], tc.tries[1], tc.tries[2])
					}
					start := truth(c)
					certificate := c.AttestationCertificate()
					signature := c.Public(openpgpcardtest.Signature)
					tr := c.Transport()
					r, seen := plugged(t, tr)
					if delivered {
						tr.UnplugAnswerAfter(n)
					} else {
						tr.UnplugAfter(n)
					}
					got, err := r.Empty(t.Context(), seen)
					_ = r.Done()
					if err == nil {
						isEmptied(t, c, certificate)
						done = true
						continue
					}
					plainError(t, err)
					var lost *openpgpapp.LostError
					if !errors.As(err, &lost) {
						t.Fatalf("cut %d: %v", n, err)
					}
					// The result never claims more than is known: a lost answer leaves the state open.
					if got.State != daycard.PartUnknown || got.Factory != daycard.FactoryNotCompared {
						t.Errorf("cut %d: %+v", n, got)
					}
					after := truth(c)
					if !got.Sent && (after != start || len(acts(c, 0)) != 0) {
						t.Errorf("cut %d: the card was changed and the result says that nothing was sent", n)
					}
					found[after]++

					// The next run, with no note of the first one: the card says it.
					lines := len(c.Log())
					r, seen = plugged(t, c.Transport())
					if seen.State() != after {
						t.Fatalf("cut %d: the card is %q, and the next run says %q", n, after, seen.State())
					}
					must(t, r.Done())
					if len(acts(c, lines)) != 0 || truth(c) != after {
						t.Errorf("cut %d: looking changed the card", n)
					}
					switch after {
					case daycard.PartWorking, daycard.PartAdminBlocked:
						// The person goes on using the keys with their PIN.
						c.PowerOn()
						c.Exchange([]byte{0x00, 0xA4, 0x04, 0x00, 0x06, 0xD2, 0x76, 0x00, 0x01, 0x24, 0x01})
						answer, _ := c.Exchange(append([]byte{0x00, 0x20, 0x00, 0x81, byte(len(userPIN))}, userPIN...))
						if !bytes.Equal(answer, []byte{0x90, 0x00}) || c.Public(openpgpcardtest.Signature) != signature {
							t.Errorf("cut %d: in the state %q the keys do not work: %X", n, after, answer)
						}
						c.PowerOff()
					case daycard.PartBothBlocked, daycard.PartOff:
					case daycard.PartEmpty:
						isEmptied(t, c, certificate)
						continue // there is nothing left to do
					default:
						t.Fatalf("cut %d: the card is left as %q", n, after)
					}
					lines = len(c.Log())
					r, seen = plugged(t, c.Transport())
					finish := r.Empty
					if seen.Unread {
						finish = r.SwitchOn
					}
					got, err = finish(t.Context(), seen)
					if err != nil || got.State != daycard.PartEmpty {
						t.Fatalf("cut %d: the next run stops: %v, %+v", n, err, got)
					}
					if want := map[bool]daycard.FactoryCheck{true: daycard.FactoryNotCompared, false: daycard.FactorySame}[seen.Off]; got.Factory != want {
						t.Errorf("cut %d: %+v", n, got)
					}
					if seen.Off && !slices.Equal(acts(c, lines), []string{switchOn}) {
						t.Errorf("cut %d: a switched-off part got %v", n, acts(c, lines))
					}
					isEmptied(t, c, certificate)
				}
			})
		}
	}
	for _, s := range []daycard.PartState{daycard.PartWorking, daycard.PartAdminBlocked, daycard.PartBothBlocked, daycard.PartOff, daycard.PartEmpty} {
		if found[s] == 0 {
			t.Errorf("no cut left the state %q, so the test shows nothing about it", s)
		}
	}
	if found[daycard.PartUserBlocked] != 0 {
		t.Error("a cut left the user PIN blocked and the Admin PIN alive")
	}
}

// An answer is lost and the reader goes on: nothing at all is sent after it.
func TestNothingIsSentAfterALostAnswer(t *testing.T) {
	for _, delivered := range []bool{false, true} {
		for at, done := 1, false; !done; at++ {
			c := resettable(openpgpcardtest.Options{}, mgmtcardtest.Options{})
			w := &wire{Transport: c.Transport(), delivered: delivered}
			r, seen := plugged(t, w)
			w.n, w.at = 0, at
			got, err := r.Empty(t.Context(), seen)
			if done = w.n < at; done {
				must(t, err)
				continue
			}
			if err == nil || w.n != at || got.State != daycard.PartUnknown {
				t.Errorf("lost %d: %v, %d commands, %+v", at, err, w.n, got)
			}
			if truth(c) == daycard.PartEmpty && !errors.Is(err, daycard.ErrResetUnchecked) && !delivered {
				t.Errorf("lost %d: the card said that it is empty, and the error is %v", at, err)
			}
		}
	}
}

func TestAChangedCardIsLeftAlone(t *testing.T) {
	setKey := func(s openpgpcardtest.Slot, k openpgpcardtest.Key) func(*openpgpcardtest.Card, *daycard.Part) {
		return func(c *openpgpcardtest.Card, _ *daycard.Part) { c.SetKey(s, k) }
	}
	tries := func(user, reset, admin byte) func(*openpgpcardtest.Card, *daycard.Part) {
		return func(c *openpgpcardtest.Card, _ *daycard.Part) { c.SetTries(user, reset, admin) }
	}
	part := func(f func(*daycard.Part)) func(*openpgpcardtest.Card, *daycard.Part) {
		return func(_ *openpgpcardtest.Card, p *daycard.Part) { f(p) }
	}
	for name, change := range map[string]func(*openpgpcardtest.Card, *daycard.Part){
		"another key under the same fingerprint": setKey(openpgpcardtest.Signature, openpgpcardtest.Key{Fingerprint: oldFingerprint, Created: oldCreated}),
		"another decryption key":                 setKey(openpgpcardtest.Decryption, openpgpcardtest.Key{Imported: true, Fingerprint: [20]byte{2}, Created: oldCreated}),
		"another kind of key": func(c *openpgpcardtest.Card, _ *daycard.Part) {
			c.SetRSA(openpgpcardtest.Authentication, openpgpcardtest.Key{Fingerprint: [20]byte{3}, Created: oldCreated})
		},
		"another digest":                  part(func(p *daycard.Part) { p.Keys[0].Digest[31]++ }),
		"other attributes":                part(func(p *daycard.Part) { p.Keys[0].Attributes = append(bytes.Clone(p.Keys[0].Attributes), 0xFF) }),
		"it was not to be renewed":        part(func(p *daycard.Part) { p.Renewable = false }),
		"one user try less":               tries(2, 0, 3),
		"one Admin try less":              tries(3, 0, 2),
		"a reset code that was not there": tries(3, 3, 3),
		"a blocked user PIN":              tries(0, 0, 3),
		"nothing was shown":               part(func(p *daycard.Part) { *p = daycard.Part{} }),
		"another serial number":           part(func(p *daycard.Part) { p.Serial++ }),
		"another firmware":                part(func(p *daycard.Part) { p.Firmware.Patch++ }),
		"another fingerprint":             part(func(p *daycard.Part) { p.Keys[0].Fingerprint[19]++ }),
		"another time":                    part(func(p *daycard.Part) { p.Keys[2].Created = p.Keys[2].Created.Add(time.Second) }),
		"another origin":                  part(func(p *daycard.Part) { p.Keys[1].Origin = openpgpapp.KeyGenerated }),
		"one key more than was shown": part(func(p *daycard.Part) {
			p.Keys[2] = daycard.PartKey{KeySlot: openpgpapp.KeySlot{Slot: openpgpapp.SlotAuthentication, Origin: openpgpapp.KeyAbsent}}
		}),
		"another certificate of the factory": part(func(p *daycard.Part) { p.FactoryCertificate = append(bytes.Clone(p.FactoryCertificate), 0) }),
		"no certificate was shown":           part(func(p *daycard.Part) { p.FactoryCertificate = nil }),
		"shown as switched off":              part(func(p *daycard.Part) { p.Off = true }),
	} {
		c := resettable(openpgpcardtest.Options{}, mgmtcardtest.Options{})
		first, seen := plugged(t, c.Transport())
		must(t, first.Done())
		change(c, &seen)
		before := truth(c)
		r, _ := plugged(t, c.Transport())
		got, err := r.Empty(t.Context(), seen)
		if !errors.Is(err, daycard.ErrPartChanged) || got.Sent || got.State != before || len(acts(c, 0)) != 0 || truth(c) != before {
			t.Errorf("%s: %v, %+v, sent %v", name, err, got, acts(c, 0))
		}
		plainError(t, err)
	}
}

// A part that was shown in operation and is switched off now, and the other way round.
func TestAPartThatWasSwitchedOffInBetween(t *testing.T) {
	c := resettable(openpgpcardtest.Options{}, mgmtcardtest.Options{})
	c.SetTries(0, 0, 0)
	first, seen := plugged(t, c.Transport())
	must(t, first.Done())
	c.PowerOn()
	c.Exchange([]byte{0x00, 0xA4, 0x04, 0x00, 0x06, 0xD2, 0x76, 0x00, 0x01, 0x24, 0x01})
	c.Exchange([]byte{0x00, 0xE6, 0x00, 0x00})
	n := len(c.Log())
	r, off := plugged(t, c.Transport())
	got, err := r.Empty(t.Context(), seen)
	if !off.Off || !errors.Is(err, daycard.ErrPartChanged) || got.Sent || got.State != daycard.PartOff || len(acts(c, n)) != 0 || !c.Terminated() {
		t.Errorf("%v, %+v", err, got)
	}
}

func TestAnotherCardIsNotTouched(t *testing.T) {
	a := resettable(openpgpcardtest.Options{}, mgmtcardtest.Options{})
	first, seen := plugged(t, a.Transport())
	must(t, first.Done())
	b := resettable(openpgpcardtest.Options{}, mgmtcardtest.Options{Serial: 2})
	// The second card is asked for by the number of the first one.
	if _, s, err := mgmtapp.OpenForReset(b.Transport(), cardSerial, openpgpapp.Options{}); s != nil || !errors.Is(err, openpgpapp.ErrWrongSerial) || len(b.Log()) != 0 {
		t.Error(err)
	}
	// The second card is opened by its own number, with what was shown of the first one.
	info, s, err := mgmtapp.OpenForReset(b.Transport(), 2, openpgpapp.Options{})
	must(t, err)
	r := daycard.NewReset(s, info)
	defer func() { _ = r.Done() }()
	if got, err := r.Empty(t.Context(), seen); !errors.Is(err, daycard.ErrPartChanged) || got.Sent || got.Part.Serial != 2 || len(acts(b, 0)) != 0 {
		t.Errorf("%v, %+v", err, got)
	}
	// The device information is of another card than the session.
	info.Serial = cardSerial
	_, s, err = mgmtapp.OpenForReset(b.Transport(), 2, openpgpapp.Options{})
	must(t, err)
	mixed := daycard.NewReset(s, info)
	defer func() { _ = mixed.Done() }()
	if _, err := mixed.Look(); !errors.Is(err, openpgpapp.ErrWrongSerial) {
		t.Error(err)
	}
	if got, err := mixed.Empty(t.Context(), seen); !errors.Is(err, openpgpapp.ErrWrongSerial) || got.Sent || len(acts(b, 0)) != 0 {
		t.Errorf("%v, %+v", err, got)
	}
}

// swap gives every command to another card from some moment on, as if the card was changed under the reader.
type swap struct {
	openpgpapp.Transport
	to     *openpgpcardtest.Card
	active bool
}

func (s *swap) Transmit(command []byte, budget time.Duration) ([]byte, error) {
	if s.active {
		answer, _ := s.to.Exchange(command)
		return answer, nil
	}
	return s.Transport.Transmit(command, budget)
}

func TestACardThatIsSwappedAfterTheLook(t *testing.T) {
	a := resettable(openpgpcardtest.Options{}, mgmtcardtest.Options{})
	b := resettable(openpgpcardtest.Options{}, mgmtcardtest.Options{Serial: 2})
	b.PowerOn()
	b.Exchange([]byte{0x00, 0xA4, 0x04, 0x00, 0x06, 0xD2, 0x76, 0x00, 0x01, 0x24, 0x01})
	w := &swap{Transport: a.Transport(), to: b}
	r, seen := plugged(t, w)
	w.active = true
	if got, err := r.Empty(t.Context(), seen); err == nil || got.Sent || len(acts(b, 0))+len(acts(a, 0)) != 0 {
		t.Errorf("%v, %+v", err, got)
	}
}

func TestACardThatMustNotBeEmptied(t *testing.T) {
	type device = mgmtcardtest.Options
	for name, tc := range map[string]struct {
		m   device
		o   openpgpcardtest.Options
		err error
	}{
		"firmware 5.7.3":               {o: openpgpcardtest.Options{Firmware: [3]byte{5, 7, 3}}, err: daycard.ErrFirmwareOld},
		"firmware 5.2.7":               {o: openpgpcardtest.Options{Firmware: [3]byte{5, 2, 7}}, err: daycard.ErrFirmwareOld},
		"two versions of the firmware": {m: device{Firmware: [3]byte{5, 7, 4}}, err: openpgpapp.ErrUnexpectedData},
		"the reset is blocked":         {m: device{ResetBlocked: uint16(mgmtapp.AppOpenPGP)}, err: daycard.ErrResetBlocked},
		"another reset is blocked":     {m: device{ResetBlocked: 1}, err: daycard.ErrResetBlocked},
		"a configuration lock":         {m: device{Locked: true}, err: daycard.ErrConfigurationLock},
		"can be FIPS":                  {m: device{FIPSCapable: 8}, err: daycard.ErrFIPSCard},
		"is FIPS":                      {m: device{FIPSApproved: 8}, err: daycard.ErrFIPSCard},
		"no word of the form factor":   {m: device{Without: []byte{0x04}}, err: daycard.ErrFactsNotReported},
		"no word of can be FIPS":       {m: device{Without: []byte{0x14}}, err: daycard.ErrFactsNotReported},
		"no word of is FIPS":           {m: device{Without: []byte{0x15}}, err: daycard.ErrFactsNotReported},
		"no word of a blocked reset":   {m: device{Without: []byte{0x18}}, err: daycard.ErrFactsNotReported},
		"a yes goes before no word":    {m: device{FIPSApproved: 8, Without: []byte{0x14, 0x18}}, err: daycard.ErrFIPSCard},
		"it cannot be switched off":    {o: openpgpcardtest.Options{NoLifeCycle: true}, err: daycard.ErrNotRenewable},
		"firmware 5.7.4":               {o: openpgpcardtest.Options{Firmware: [3]byte{5, 7, 4}}},
	} {
		// In operation, and switched off.
		for _, off := range []bool{false, true} {
			if off && (name == "two versions of the firmware" || tc.o.NoLifeCycle) {
				continue // a part that is switched off says no version, and that it can be switched off it has shown
			}
			c := resettable(tc.o, tc.m)
			if off {
				c.SetTries(0, 0, 0)
				c.PowerOn()
				c.Exchange([]byte{0x00, 0xA4, 0x04, 0x00, 0x06, 0xD2, 0x76, 0x00, 0x01, 0x24, 0x01})
				c.Exchange([]byte{0x00, 0xE6, 0x00, 0x00})
			}
			n := len(c.Log())
			want := tc.err
			if off && errors.Is(want, daycard.ErrFactsNotReported) {
				want = nil // a reset that somebody began is finished, whatever the card leaves out
			}
			info, s, err := mgmtapp.OpenForReset(c.Transport(), cardSerial, openpgpapp.Options{})
			must(t, err)
			r := daycard.NewReset(s, info)
			seen, looked := r.Look()
			// The refusal is known before the person's yes, and it is the one that Empty gives.
			if judged := r.Judge(seen); looked == nil && !errors.Is(judged, want) {
				t.Errorf("%s, off %v: judged %v", name, off, judged)
			}
			if looked == nil && !errors.Is(daycard.JudgeReset(info, seen), want) || len(acts(c, n)) != 0 {
				t.Errorf("%s, off %v: sent %v", name, off, acts(c, n))
			}
			got, err := r.Empty(t.Context(), seen)
			if off && want == nil && (got.State != daycard.PartEmpty || !slices.Equal(acts(c, n), []string{switchOn})) {
				t.Errorf("%s: a switched-off part got %v, and the result is %+v", name, acts(c, n), got)
			}
			if !errors.Is(err, want) || got.Sent != (want == nil) || (want != nil && len(acts(c, n)) != 0) {
				t.Errorf("%s, off %v: %v, %+v", name, off, err, got)
			}
			plainError(t, err)
			must(t, r.Done())
		}
	}
	// A card of the series that says so in its form factor alone.
	c := resettable(openpgpcardtest.Options{}, device{})
	info, s, err := mgmtapp.OpenForReset(c.Transport(), cardSerial, openpgpapp.Options{})
	must(t, err)
	info.FIPSSeries = true
	r := daycard.NewReset(s, info)
	defer func() { _ = r.Done() }()
	seen, err := r.Look()
	must(t, err)
	if got, err := r.Empty(t.Context(), seen); !errors.Is(err, daycard.ErrFIPSCard) || got.Sent || len(acts(c, 0)) != 0 {
		t.Error(err)
	}
	// A reading that is of no card, or of another one than the device information, is judged as neither.
	info.FIPSSeries = false
	must(t, daycard.JudgeReset(info, seen))
	other := seen
	other.Serial++
	for _, p := range []daycard.Part{{}, other, {Off: true}} {
		if err := daycard.JudgeReset(info, p); !errors.Is(err, openpgpapp.ErrWrongSerial) {
			t.Error(err)
		}
	}
	if err := daycard.JudgeReset(mgmtapp.Info{}, daycard.Part{}); err == nil {
		t.Error("nothing at all is judged as a card that may be emptied")
	}
}

// judgedCard answers some commands itself, in place of the card.
type judgedCard struct {
	openpgpapp.Transport
	answer func(command []byte, pass func([]byte)) []byte // nil: the card answers
}

func (j *judgedCard) Transmit(command []byte, budget time.Duration) ([]byte, error) {
	if answer := j.answer(command, func(b []byte) { _, _ = j.Transport.Transmit(b, budget) }); answer != nil {
		return answer, nil
	}
	return j.Transport.Transmit(command, budget)
}

func isTry(command []byte, p2 byte) bool {
	return len(command) > 5 && command[1] == 0x20 && command[3] == p2
}

// The work stops at the first try after which the counters are not what they have to be.
func TestACounterThatDoesNotMove(t *testing.T) {
	wrong := func() []byte { return []byte{0x69, 0x82} } // a new one each time: a session overwrites what it was given
	for name, tc := range map[string]struct {
		answer func(command []byte, pass func([]byte)) []byte
		left   daycard.PartState
		sent   []string
	}{
		"of the Admin PIN": {func(b []byte, _ func([]byte)) []byte {
			if isTry(b, 0x83) {
				return wrong()
			}
			return nil
		}, daycard.PartWorking, nil},
		"of the user PIN": {func(b []byte, _ func([]byte)) []byte {
			if isTry(b, 0x81) {
				return wrong()
			}
			return nil
		}, daycard.PartAdminBlocked, times(adminSpent, 3)},
		"the other counter moves too": {func(b []byte, pass func([]byte)) []byte {
			if isTry(b, 0x83) {
				other := bytes.Clone(b)
				other[3] = 0x81
				pass(other)
			}
			return nil
		}, daycard.PartWorking, []string{userSpent, adminSpent}},
		"the card says blocked and it is not": {func(b []byte, _ func([]byte)) []byte {
			if isTry(b, 0x83) {
				return []byte{0x69, 0x83}
			}
			return nil
		}, daycard.PartWorking, nil},
	} {
		c := resettable(openpgpcardtest.Options{}, mgmtcardtest.Options{})
		r, seen := plugged(t, &judgedCard{Transport: c.Transport(), answer: tc.answer})
		got, err := r.Empty(t.Context(), seen)
		if !errors.Is(err, daycard.ErrTryNotCounted) || got.State != tc.left || truth(c) != tc.left || !got.Sent || !slices.Equal(acts(c, 0), tc.sent) {
			t.Errorf("%s: %v, %+v, sent %v", name, err, got, acts(c, 0))
		}
		plainError(t, err)
	}
	// A card that judges the length of a PIN first.
	c := resettable(openpgpcardtest.Options{UncountedForm: true, AdminPIN: adminPIN + "q"}, mgmtcardtest.Options{})
	r, seen := plugged(t, c.Transport())
	got, err := r.Empty(t.Context(), seen)
	var status *openpgpapp.StatusError
	if !errors.As(err, &status) || got.State != daycard.PartWorking || !slices.Equal(acts(c, 0), []string{"00200083 Lc 8: 6A80"}) {
		t.Errorf("%v, %+v, sent %v", err, got, acts(c, 0))
	}
}

// A card whose PIN is the very value that is used to spend a try.
func TestThePINIsTheValueThatIsSent(t *testing.T) {
	zeros := string(make([]byte, 8))
	for name, tc := range map[string]struct {
		o    openpgpcardtest.Options
		left daycard.PartState
		sent []string
	}{
		"the Admin PIN": {openpgpcardtest.Options{AdminPIN: zeros}, daycard.PartWorking, []string{"00200083 Lc 8: 9000"}},
		"the user PIN":  {openpgpcardtest.Options{UserPIN: zeros}, daycard.PartAdminBlocked, append(times(adminSpent, 3), "00200081 Lc 8: 9000")},
	} {
		c := resettable(tc.o, mgmtcardtest.Options{})
		r, seen := plugged(t, c.Transport())
		got, err := r.Empty(t.Context(), seen)
		if !errors.Is(err, openpgpapp.ErrSpentValueTaken) || got.State != tc.left || truth(c) != tc.left || !slices.Equal(acts(c, 0), tc.sent) {
			t.Errorf("%s: %v, %+v, sent %v", name, err, got, acts(c, 0))
		}
		plainError(t, err)
		must(t, r.Done())
		if user, signing, admin := c.Verified(); user || signing || admin {
			t.Errorf("%s: a PIN stays verified", name)
		}
	}
}

// The context can stop the work until the last try of the two PINs is spent, and never after it.
func TestAStopOfTheContext(t *testing.T) {
	for k := 0; k <= 8; k++ {
		c := resettable(openpgpcardtest.Options{}, mgmtcardtest.Options{})
		ctx, cancel := context.WithCancel(t.Context())
		if k == 0 {
			cancel()
		}
		n := 0
		r, seen := plugged(t, &judgedCard{Transport: c.Transport(), answer: func(b []byte, _ func([]byte)) []byte {
			if b[1] == 0x20 || b[1] == 0xE6 || b[1] == 0x44 {
				if n++; n == k { // the stop arrives while this command is on its way
					cancel()
				}
			}
			return nil
		}})
		got, err := r.Empty(ctx, seen)
		if k >= 6 { // three tries of each PIN
			if err != nil || got.State != daycard.PartEmpty || truth(c) != daycard.PartEmpty {
				t.Errorf("stop %d: %v, %+v", k, err, got)
			}
			cancel()
			continue
		}
		want := daycard.PartWorking
		if k >= 3 {
			want = daycard.PartAdminBlocked
		}
		if !errors.Is(err, daycard.ErrStoppedEarly) || !errors.Is(err, context.Canceled) || got.State != want || truth(c) != want || got.Sent != (k > 0) || len(acts(c, 0)) != k {
			t.Errorf("stop %d: %v, %+v, sent %v", k, err, got, acts(c, 0))
		}
		// The text says which PINs are blocked.
		if !strings.Contains(fmt.Sprint(err), want.String()) {
			t.Errorf("stop %d: %v", k, err)
		}
	}
	// A card that is found blocked, or switched off: before the first command, and not after it.
	for _, off := range []bool{false, true} {
		for _, before := range []bool{true, false} {
			c := resettable(openpgpcardtest.Options{}, mgmtcardtest.Options{})
			c.SetTries(0, 0, 0)
			if off {
				c.PowerOn()
				c.Exchange([]byte{0x00, 0xA4, 0x04, 0x00, 0x06, 0xD2, 0x76, 0x00, 0x01, 0x24, 0x01})
				c.Exchange([]byte{0x00, 0xE6, 0x00, 0x00})
			}
			start, from := truth(c), len(c.Log())
			ctx, cancel := context.WithCancel(t.Context())
			r, seen := plugged(t, &judgedCard{Transport: c.Transport(), answer: func(b []byte, _ func([]byte)) []byte {
				if b[1] == 0xE6 || b[1] == 0x44 {
					cancel()
				}
				return nil
			}})
			if before {
				cancel()
			}
			got, err := r.Empty(ctx, seen)
			if before && (!errors.Is(err, daycard.ErrStoppedEarly) || got.Sent || got.State != start || len(acts(c, from)) != 0 ||
				!strings.Contains(err.Error(), start.String()) || strings.Contains(err.Error(), "before both")) {
				t.Errorf("off %v: %v, %+v", off, err, got)
			}
			if !before && (err != nil || truth(c) != daycard.PartEmpty) {
				t.Errorf("off %v: a stop after the first command: %v, %+v", off, err, got)
			}
			cancel()
		}
	}
}

// The card refuses one of the two last steps: the answer and the state say which.
func TestTheCardRefusesAStep(t *testing.T) {
	for name, tc := range map[string]struct {
		ins  byte
		sw   uint16
		done bool // the card did the step all the same
		left daycard.PartState
		off  uint16 // the answer of the switched-off part to its selection
	}{
		"the termination":                      {0xE6, 0x6985, false, daycard.PartBothBlocked, 0},
		"the activation":                       {0x44, 0x6985, false, daycard.PartOff, 0},
		"the activation, 9000 when it is off":  {0x44, 0x6985, false, daycard.PartOff, 0x9000},
		"an activation that was not done":      {0x44, 0x6F00, false, daycard.PartOff, 0},
		"an activation that was done":          {0x44, 0x6F00, true, daycard.PartEmpty, 0},
		"a termination that was not done":      {0xE6, 0x6F00, false, daycard.PartBothBlocked, 0},
		"a termination that was done in truth": {0xE6, 0x6F00, true, daycard.PartUnknown, 0},
	} {
		c := resettable(openpgpcardtest.Options{OffAnswer: tc.off}, mgmtcardtest.Options{})
		r, seen := plugged(t, &judgedCard{Transport: c.Transport(), answer: func(b []byte, pass func([]byte)) []byte {
			if b[1] == tc.ins {
				if tc.done {
					pass(b)
				}
				return []byte{byte(tc.sw >> 8), byte(tc.sw)}
			}
			return nil
		}})
		got, err := r.Empty(t.Context(), seen)
		var status *openpgpapp.StatusError
		if !errors.As(err, &status) || got.State != tc.left || (tc.left != daycard.PartUnknown && truth(c) != tc.left) {
			t.Errorf("%s: %v, %+v, the card is %q", name, err, got, truth(c))
		}
		// The refused step is not sent again.
		n := 0
		for _, l := range c.Log() {
			if l.INS == tc.ins {
				n++
			}
		}
		if n > 1 || (n == 1) != tc.done {
			t.Errorf("%s: the card got the step %d times", name, n)
		}
		plainError(t, err)
	}
}

// A card in operation refuses the read of its application identifier with 6985, at every opening. It looks switched off, and
// its keys are there: nothing says that they are gone, it cannot be emptied, and to switch it on sends that one command. The
// same with 6985 to the selection.
func TestACardThatRefusesItsFirstRead(t *testing.T) {
	for where, refuses := range map[string]func(b []byte) bool{
		"the first read": func(b []byte) bool { return b[1] == 0xCA && b[3] == 0x4F },
		"the selection":  func(b []byte) bool { return b[1] == 0xA4 && bytes.Contains(b, []byte{0xD2, 0x76}) },
	} {
		c := resettable(openpgpcardtest.Options{}, mgmtcardtest.Options{})
		open := func() (*daycard.Reset, daycard.Part) {
			return plugged(t, &judgedCard{Transport: c.Transport(), answer: func(b []byte, pass func([]byte)) []byte {
				if refuses(b) {
					pass(b) // the card itself has the application selected
					return []byte{0x69, 0x85}
				}
				return nil
			}})
		}
		r, seen := open()
		got, err := r.Empty(t.Context(), seen)
		if !errors.Is(err, daycard.ErrOnlySwitchOn) || got.Sent || len(acts(c, 0)) != 0 {
			t.Errorf("%s: emptying: %v, sent %v", where, err, acts(c, 0))
		}
		must(t, r.Done())
		r, seen = open()
		got, err = r.SwitchOn(t.Context(), seen)
		if !errors.Is(err, daycard.ErrStillOff) || !got.Sent || !slices.Equal(acts(c, 0), []string{switchOn}) || truth(c) != daycard.PartWorking {
			t.Errorf("%s: %v, sent %v", where, err, acts(c, 0))
		}
		if again, err := r.SwitchOn(t.Context(), seen); !errors.Is(err, daycard.ErrEnded) || !reflect.DeepEqual(again, got) || len(acts(c, 0)) != 1 {
			t.Errorf("%s: a second call: %v", where, err)
		}
		for name, p := range map[string]daycard.Part{"before": seen, "after": got.Part} {
			if p.State() != daycard.PartOff || !p.Unread || strings.Contains(p.State().String()+p.Words(), "gone") || !strings.Contains(p.Words(), "could not read") {
				t.Errorf("%s, %s: %q, %q", where, name, p.State(), p.Words())
			}
		}
	}
	var c *openpgpcardtest.Card
	var r *daycard.Reset
	// A card that says it in its own words, at the selection.
	c = resettable(openpgpcardtest.Options{}, mgmtcardtest.Options{})
	c.SetTries(0, 0, 0)
	r, _ = plugged(t, c.Transport())
	must(t, r.Done())
	c.PowerOn()
	c.Exchange([]byte{0x00, 0xA4, 0x04, 0x00, 0x06, 0xD2, 0x76, 0x00, 0x01, 0x24, 0x01})
	c.Exchange([]byte{0x00, 0xE6, 0x00, 0x00})
	if _, seen := plugged(t, c.Transport()); !seen.Off || seen.Unread || !strings.Contains(seen.Words(), "its keys are gone") {
		t.Errorf("%q", seen.Words())
	}
}

// A card that looked switched off for one moment shows its keys after it was switched on: the result has them, and nothing
// calls the part empty. What is not switched off, what changed and what was stopped gets no command.
func TestSwitchOn(t *testing.T) {
	refusals := 0
	card := func(first int) (*openpgpcardtest.Card, *daycard.Reset, daycard.Part) {
		c := resettable(openpgpcardtest.Options{}, mgmtcardtest.Options{})
		refusals = first
		r, seen := plugged(t, &judgedCard{Transport: c.Transport(), answer: func(b []byte, _ func([]byte)) []byte {
			if b[1] == 0xCA && b[3] == 0x4F && refusals > 0 {
				refusals--
				return []byte{0x69, 0x85}
			}
			return nil
		}})
		return c, r, seen
	}
	c, r, seen := card(1)
	got, err := r.SwitchOn(t.Context(), seen)
	if err != nil || !seen.Unread || got.State != daycard.PartWorking || !got.Sent || got.Part.Keys[0].Fingerprint != oldFingerprint ||
		!slices.Equal(acts(c, 0), []string{switchOn}) || truth(c) != daycard.PartWorking {
		t.Errorf("%v, %+v, sent %v", err, got, acts(c, 0))
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	for name, tc := range map[string]struct {
		first int
		ctx   context.Context
		seen  func(daycard.Part) daycard.Part
		err   error
	}{
		"in operation":      {0, t.Context(), func(p daycard.Part) daycard.Part { return p }, daycard.ErrNotOff},
		"nothing was shown": {1, t.Context(), func(daycard.Part) daycard.Part { return daycard.Part{} }, daycard.ErrPartChanged},
		"shown as off":      {1, t.Context(), func(p daycard.Part) daycard.Part { p.Unread = false; return p }, daycard.ErrPartChanged},
		"stopped":           {1, ended, func(p daycard.Part) daycard.Part { return p }, daycard.ErrStoppedEarly},
	} {
		c, r, seen := card(tc.first)
		if got, err := r.SwitchOn(tc.ctx, tc.seen(seen)); !errors.Is(err, tc.err) || got.Sent || len(acts(c, 0)) != 0 {
			t.Errorf("%s: %v, sent %v", name, err, acts(c, 0))
		}
	}
	// The card refuses the command, and it is not sent again.
	c = resettable(openpgpcardtest.Options{OffAnswer: 0x6985}, mgmtcardtest.Options{})
	c.SetTries(0, 0, 0)
	c.PowerOn()
	c.Exchange([]byte{0x00, 0xA4, 0x04, 0x00, 0x06, 0xD2, 0x76, 0x00, 0x01, 0x24, 0x01})
	c.Exchange([]byte{0x00, 0xE6, 0x00, 0x00})
	n := 0
	r, seen = plugged(t, &judgedCard{Transport: c.Transport(), answer: func(b []byte, _ func([]byte)) []byte {
		if b[1] == 0x44 {
			n++
			return []byte{0x69, 0x82}
		}
		return nil
	}})
	got, err = r.SwitchOn(t.Context(), seen)
	var status *openpgpapp.StatusError
	if !errors.As(err, &status) || got.State != daycard.PartOff || !got.Part.Unread || !got.Sent || n != 1 {
		t.Errorf("%v, %+v, sent %d times", err, got, n)
	}
}

// The card says that it did the reset, and it did not.
func TestTheCardOnlySaysSo(t *testing.T) {
	c := resettable(openpgpcardtest.Options{}, mgmtcardtest.Options{})
	r, seen := plugged(t, &judgedCard{Transport: c.Transport(), answer: func(b []byte, _ func([]byte)) []byte {
		if b[1] == 0xE6 || b[1] == 0x44 {
			return []byte{0x90, 0x00}
		}
		return nil
	}})
	got, err := r.Empty(t.Context(), seen)
	if !errors.Is(err, daycard.ErrNotEmptied) || got.State != daycard.PartBothBlocked || got.Part.Keys[0].Fingerprint != oldFingerprint {
		t.Errorf("%v, %+v", err, got)
	}
}

// odd is a session that says something else than the card.
type odd struct {
	*openpgpapp.ResetSession
	slots         func([3]openpgpapp.KeySlot) [3]openpgpapp.KeySlot
	certificate   []byte // after the reset
	noCertificate bool   // before and after it
	renewed       bool
}

func (o *odd) KeySlots() ([3]openpgpapp.KeySlot, error) {
	k, err := o.ResetSession.KeySlots()
	if o.slots != nil {
		k = o.slots(k)
	}
	return k, err
}

func (o *odd) Renew() error { o.renewed = true; return o.ResetSession.Renew() }

func (o *odd) FactoryCertificate() ([]byte, error) {
	if o.renewed && o.certificate != nil || o.noCertificate {
		return o.certificate, nil
	}
	return o.ResetSession.FactoryCertificate()
}

func TestWhatTheSessionSays(t *testing.T) {
	work := func(o *odd) (*openpgpcardtest.Card, daycard.ResetResult, error) {
		c := resettable(openpgpcardtest.Options{}, mgmtcardtest.Options{})
		info, s, err := mgmtapp.OpenForReset(c.Transport(), cardSerial, openpgpapp.Options{})
		must(t, err)
		o.ResetSession = s
		r := daycard.NewReset(o, info)
		defer func() { _ = r.Done() }()
		seen, err := r.Look()
		must(t, err)
		got, err := r.Empty(t.Context(), seen)
		return c, got, err
	}
	// The certificate of the factory is another one after the reset.
	_, got, err := work(&odd{certificate: []byte{1}})
	if !errors.Is(err, daycard.ErrFactoryKeyChanged) || got.Factory != daycard.FactoryChanged || got.State != daycard.PartEmpty {
		t.Errorf("%v, %+v", err, got)
	}
	// A card with no certificate before and none after: there was nothing to compare.
	_, got, err = work(&odd{noCertificate: true})
	if err != nil || got.Factory != daycard.FactoryNotCompared || got.State != daycard.PartEmpty {
		t.Errorf("%v, %+v", err, got)
	}
	// The card does not say whether a place holds a key.
	c, got, err := work(&odd{slots: func(k [3]openpgpapp.KeySlot) [3]openpgpapp.KeySlot {
		k[1].Origin = openpgpapp.KeyNotReported
		return k
	}})
	if !errors.Is(err, daycard.ErrKeyNotReported) || got.Sent || len(acts(c, 0)) != 0 {
		t.Errorf("%v, %+v", err, got)
	}
}

var (
	attributesP256    = []byte{0x13, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07}
	attributesRSA4096 = []byte{0x01, 0x10, 0x00, 0x00, 0x11, 0x00}
)

// pointP256 is the public key of a P-256 key, as a card gives it. The model does not judge it.
func pointP256(last byte) []byte {
	return slices.Concat([]byte{0x86, 65, 0x04}, make([]byte, 63), []byte{last})
}

// A key of a kind that the layer does not know can be emptied too: it is held by its whole public key. When such a key was
// made anew under the old fingerprint and time, nothing is sent.
func TestAKeyOfAnotherKind(t *testing.T) {
	type card = openpgpcardtest.Card
	record := openpgpcardtest.Key{Fingerprint: [20]byte{9}, Created: oldCreated}
	rsa := func(c *card) { c.SetRSA(openpgpcardtest.Signature, record) }
	p256 := func(last byte) func(*card) {
		return func(c *card) {
			c.SetOther(openpgpcardtest.Signature, attributesP256, pointP256(last), record)
		}
	}
	big := func(attributes []byte) func(*card) { // the same answer, under two sets of attributes
		return func(c *card) {
			c.SetOther(openpgpcardtest.Signature, attributes, []byte{0x81, 1, 0x55, 0x82, 1, 3}, record)
		}
	}
	for name, tc := range map[string]struct{ first, second func(*card) }{
		"RSA":                 {rsa, rsa}, // the model makes a new one at each call
		"P-256":               {p256(1), p256(2)},
		"the attributes only": {big([]byte{0x01, 0x08, 0x00, 0x00, 0x11, 0x00}), big(attributesRSA4096)},
	} {
		c := resettable(openpgpcardtest.Options{}, mgmtcardtest.Options{})
		tc.first(c)
		r, seen := plugged(t, c.Transport())
		k := seen.Keys[0]
		if k.Fingerprint != record.Fingerprint || len(k.Public.Bytes) != 0 || len(k.Attributes) == 0 || k.Digest == [32]byte{} {
			t.Errorf("%s: %+v", name, k)
		}
		if got, err := r.Empty(t.Context(), seen); err != nil || got.State != daycard.PartEmpty {
			t.Errorf("%s: %v, %+v", name, err, got)
		}

		c = resettable(openpgpcardtest.Options{}, mgmtcardtest.Options{})
		tc.first(c)
		r, seen = plugged(t, c.Transport())
		tc.second(c)
		if got, err := r.Empty(t.Context(), seen); !errors.Is(err, daycard.ErrPartChanged) || got.Sent || got.State != daycard.PartWorking || len(acts(c, 0)) != 0 {
			t.Errorf("%s: a key that was made anew: %v, %+v, sent %v", name, err, got, acts(c, 0))
		}
	}
	// A key whose public half the card does not give cannot be compared, so it is not shown and not emptied.
	c := resettable(openpgpcardtest.Options{}, mgmtcardtest.Options{})
	info, s, err := mgmtapp.OpenForReset(&judgedCard{Transport: c.Transport(), answer: func(b []byte, _ func([]byte)) []byte {
		if b[1] == 0x47 && bytes.Contains(b, []byte{0xA4, 0x00}) {
			return []byte{0x69, 0x85}
		}
		return nil
	}}, cardSerial, openpgpapp.Options{})
	must(t, err)
	r := daycard.NewReset(s, info)
	defer func() { _ = r.Done() }()
	if p, err := r.Look(); err == nil || p.Serial != 0 {
		t.Errorf("%v, %+v", err, p)
	}
}

// died panics at the command number at, counted from the moment that it is armed: before the card got it, or after.
type died struct {
	openpgpapp.Transport
	n, at int // at 0: never
	after bool
}

func (d *died) Transmit(command []byte, budget time.Duration) ([]byte, error) {
	d.n++
	if d.n != d.at {
		return d.Transport.Transmit(command, budget)
	}
	if d.after {
		_, _ = d.Transport.Transmit(command, budget)
	}
	panic("the transport died")
}

// A panic anywhere in the work, which the caller recovers from, and then a second call: what is said of the card is never
// "nothing was sent" when it was changed.
func TestAPanicInTheMiddle(t *testing.T) {
	changed, untouched := 0, 0
	for _, after := range []bool{false, true} {
		for at, done := 1, false; !done; at++ {
			c := resettable(openpgpcardtest.Options{}, mgmtcardtest.Options{})
			tr := c.Transport()
			w := &died{Transport: tr, after: after}
			r, seen := plugged(t, w)
			w.n, w.at = 0, at
			panicked := func() (p bool) {
				defer func() { p = recover() != nil }()
				_, err := r.Empty(t.Context(), seen)
				must(t, err)
				return false
			}()
			w.at = 0
			if done = !panicked; done {
				continue
			}
			result := r.Result()
			again, err := r.Empty(t.Context(), seen)
			if !errors.Is(err, daycard.ErrEnded) || !reflect.DeepEqual(again, result) {
				t.Errorf("command %d: %v, %+v and %+v", at, err, again, result)
			}
			sent := len(acts(c, 0)) != 0
			if sent && !result.Sent {
				t.Errorf("command %d: the card got %v, and the result says that nothing was sent", at, acts(c, 0))
			}
			// The state is the last one that was read, or unknown. After a command that changes the card it is unknown.
			if result.State != daycard.PartUnknown && result.State != truth(c) {
				t.Errorf("command %d: the card is %q, and the result says %q", at, truth(c), result.State)
			}
			if sent {
				changed++
			} else {
				untouched++
			}
			must(t, r.Done())
			if tr.Closed() != 1 {
				t.Errorf("command %d: the reader is not given back", at)
			}
		}
	}
	if changed < 16 || untouched == 0 {
		t.Errorf("%d panics after a change, and %d before", changed, untouched)
	}
}

// fake is a session that answers what a test wants, and counts the tries.
type fake struct {
	daycard.ResetSession // nil: what is not written here is not called
	tries                openpgpapp.PINTries
	next                 func(openpgpapp.PINTries) openpgpapp.PINTries
	spent, renewed       int
}

func (f *fake) Off() bool                              { return false }
func (f *fake) OffByRead() bool                        { return false }
func (f *fake) Identity() openpgpapp.Identity          { return openpgpapp.Identity{Serial: cardSerial} }
func (f *fake) CanRenew() (bool, error)                { return true, nil }
func (f *fake) FactoryCertificate() ([]byte, error)    { return nil, nil }
func (f *fake) PINTries() (openpgpapp.PINTries, error) { return f.tries, nil }
func (f *fake) Renew() error                           { f.renewed++; return errors.New("enough") }
func (f *fake) Firmware() (openpgpapp.Firmware, error) {
	return openpgpapp.Firmware{Major: 5, Minor: 8}, nil
}

func (f *fake) KeySlots() (k [3]openpgpapp.KeySlot, _ error) {
	for i := range k {
		k[i] = openpgpapp.KeySlot{Slot: openpgpapp.SlotSignature + openpgpapp.Slot(i), Origin: openpgpapp.KeyAbsent}
	}
	return k, nil
}

func (f *fake) SpendTry(openpgpapp.PINRef) error {
	if f.spent++; f.spent > 100000 {
		panic("the tries do not end")
	}
	f.tries = f.next(f.tries)
	return nil
}

// The number of tries has a fixed end, whatever the counters say.
func TestTheTriesHaveAnEnd(t *testing.T) {
	type tries = openpgpapp.PINTries
	down := func(p tries) tries { p.Admin--; return p }
	for name, tc := range map[string]struct {
		start tries
		next  func(tries) tries
		spent int
	}{
		"a counter that no card has":    {tries{User: 3, Admin: 1 << 40}, down, 255},
		"a counter that stands still":   {tries{User: 3, Admin: 3}, func(p tries) tries { return p }, 1},
		"a counter that goes up":        {tries{User: 3, Admin: 3}, func(p tries) tries { p.Admin++; return p }, 1},
		"a counter that goes below all": {tries{User: 3, Admin: 2}, func(p tries) tries { p.Admin -= 5; return p }, 2},
		"a counter below zero":          {tries{User: 3, Admin: -1}, down, 0},
	} {
		f := &fake{tries: tc.start, next: tc.next}
		r := daycard.NewReset(f, mgmtapp.Info{Serial: cardSerial, Firmware: [3]byte{5, 8, 0}, HasFIPS: true, HasResetBlocked: true})
		seen, err := r.Look()
		must(t, err)
		_, err = r.Empty(t.Context(), seen)
		if !errors.Is(err, daycard.ErrTryNotCounted) || f.spent != tc.spent || f.renewed != 0 {
			t.Errorf("%s: %v, %d tries, %d steps after them", name, err, f.spent, f.renewed)
		}
	}
}

// After a termination that the card refused, the counters are the ones that it has then, and not the ones of before.
func TestTheCountersAfterARefusal(t *testing.T) {
	c := resettable(openpgpcardtest.Options{}, mgmtcardtest.Options{})
	r, seen := plugged(t, &judgedCard{Transport: c.Transport(), answer: func(b []byte, _ func([]byte)) []byte {
		if b[1] == 0xE6 {
			c.SetTries(0, 0, 3)
			return []byte{0x69, 0x85}
		}
		return nil
	}})
	got, err := r.Empty(t.Context(), seen)
	if err == nil || got.State != daycard.PartUserBlocked || got.Part.Tries.Admin != 3 || !got.Sent {
		t.Errorf("%v, %+v", err, got)
	}
}

// Another card answers after the reset: the error says so, and shows neither of the two serial numbers.
func TestAnotherCardAfterTheReset(t *testing.T) {
	const second = 9182736
	a := resettable(openpgpcardtest.Options{}, mgmtcardtest.Options{})
	b := resettable(openpgpcardtest.Options{}, mgmtcardtest.Options{Serial: second})
	b.PowerOn()
	w := &swap{Transport: a.Transport(), to: b}
	r, seen := plugged(t, &judgedCard{Transport: w, answer: func(cmd []byte, pass func([]byte)) []byte {
		if cmd[1] == 0x44 {
			pass(cmd)
			w.active = true
			return []byte{0x90, 0x00}
		}
		return nil
	}})
	got, err := r.Empty(t.Context(), seen)
	if !errors.Is(err, daycard.ErrResetUnchecked) || !errors.Is(err, openpgpapp.ErrWrongSerial) || got.State != daycard.PartUnknown || !got.Sent || len(acts(b, 0)) != 0 {
		t.Errorf("%v, %+v", err, got)
	}
	plainError(t, err)
	if strings.Contains(fmt.Sprint(err), fmt.Sprint(second)) {
		t.Errorf("the error shows the second serial number: %v", err)
	}
	// The same from the opening.
	_, _, err = mgmtapp.OpenForReset(b.Transport(), cardSerial, openpgpapp.Options{})
	if !errors.Is(err, openpgpapp.ErrWrongSerial) || strings.Contains(err.Error(), fmt.Sprint(second)) {
		t.Error(err)
	}
	plainError(t, err)
}

func TestTheStateOfAPart(t *testing.T) {
	if s := (daycard.Part{}).State(); s != daycard.PartUnknown {
		t.Errorf("nothing read is %q", s)
	}
	texts := map[string]bool{}
	for s := daycard.PartUnknown; s <= daycard.PartEmpty; s++ {
		texts[s.String()] = true
	}
	if len(texts) != 7 || daycard.PartState(99).String() != daycard.PartUnknown.String() {
		t.Errorf("%v", texts)
	}
}

// The words are true in each state, with keys, without one, and with a reset code.
func TestTheWordsOfAPart(t *testing.T) {
	const (
		none   = openpgpapp.KeyAbsent
		made   = openpgpapp.KeyGenerated
		unsaid = openpgpapp.KeyNotReported
	)
	part := func(user, code, admin int, origin openpgpapp.KeyOrigin) daycard.Part {
		p := daycard.Part{Serial: 1, Tries: openpgpapp.PINTries{User: user, ResetCode: code, Admin: admin}}
		for i := range p.Keys {
			p.Keys[i].Origin = none
		}
		p.Keys[2].Origin = origin
		return p
	}
	for _, tc := range []struct {
		p    daycard.Part
		want string
	}{
		{daycard.Part{}, "it is unknown what the GPG part holds"},
		{daycard.Part{Serial: 1, Off: true}, "the GPG part is switched off and not yet on again; its keys are gone"},
		{daycard.Part{Serial: 1, Off: true, Unread: true}, "the GPG part answers as if it is switched off; ritueel could not read whether its keys are still there"},
		{part(3, 0, 3, none), "the GPG part holds no key"},
		{part(3, 0, 3, made), "no PIN is blocked; the keys work with the user PIN"},
		{part(3, 0, 3, unsaid), "no PIN is blocked; the card does not say whether a key is there"},
		{part(3, 0, 0, made), "the Admin PIN is blocked, and the user PIN is not; the keys still work with the user PIN, and nothing can unblock that PIN later"},
		{part(3, 2, 0, made), "the Admin PIN is blocked, and the user PIN is not; the keys still work with the user PIN, and the reset code can unblock that PIN later"},
		{part(3, 0, 0, none), "the Admin PIN is blocked, and the user PIN is not; no key is there"},
		{part(3, 2, 0, unsaid), "the Admin PIN is blocked, and the user PIN is not; the card does not say whether a key is there"},
		{part(0, 0, 3, made), "the user PIN is blocked, and the Admin PIN is not; the keys do not work until the Admin PIN unblocks the user PIN"},
		{part(0, 1, 3, made), "the user PIN is blocked, and the Admin PIN is not; the keys do not work until the Admin PIN or the reset code unblocks the user PIN"},
		{part(0, 0, 0, made), "the Admin PIN and the user PIN are blocked; the keys can never be used again"},
		{part(0, 1, 0, made), "the Admin PIN and the user PIN are blocked; the keys do not work until the reset code unblocks the user PIN"},
		{part(0, 0, 0, none), "the Admin PIN and the user PIN are blocked; no key is there"},
	} {
		if got := tc.p.Words(); got != tc.want {
			t.Errorf("%+v: %q, want %q", tc.p.Tries, got, tc.want)
		}
	}
}
