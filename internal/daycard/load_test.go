package daycard_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

const slotDec = openpgpcardtest.Decryption

// loadPair is an X25519 key of a test.
type loadPair struct{ private, public []byte }

func newPair() loadPair {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return loadPair{k.Bytes(), k.PublicKey().Bytes()}
}

// secret is a copy of the private key, which the work may wipe.
func (p loadPair) secret() apdu.Secret { return apdu.NewSecret(bytes.Clone(p.private)) }

var (
	wantedPair, oldPair, foreignPair = newPair(), newPair(), newPair()
	wantedPrint                      = [20]byte{0xC0, 0x01}
	oldPrint                         = [20]byte{0x01, 0x0D}
)

// loadOf asks for the wanted key with touch, and names the old one to be replaced.
func loadOf(touch openpgpapp.TouchSetting) daycard.LoadKey {
	return daycard.LoadKey{Public: wantedPair.public, Fingerprint: wantedPrint, Created: created, Touch: touch,
		Replaces: oldPair.public}
}

// put loads a key into the decryption slot, as an earlier program would have left it. A zero fingerprint writes none.
func put(t testing.TB, c *openpgpcardtest.Card, p loadPair, fingerprint [20]byte, at time.Time, touch byte) {
	t.Helper()
	s, err := openpgpapp.Open(c.Transport(), 1, openpgpapp.Options{})
	must(t, err)
	defer func() { _ = s.Close() }()
	must(t, s.VerifyPIN(openpgpapp.PINAdmin, secret(adminPIN), openpgpapp.PINOptions{}))
	_, err = s.LoadDecryptionKey(p.secret(), openpgpapp.LoadOptions{})
	must(t, err)
	if fingerprint != [20]byte{} {
		must(t, s.WriteKeyMetadata(openpgpapp.SlotDecryption, fingerprint, at, openpgpapp.MetadataOptions{}))
	}
	c.SetTouch(slotDec, touch)
}

// The cards that several tests start from.
func emptyCard(testing.TB) *openpgpcardtest.Card { return newCard(openpgpcardtest.Options{}) }

func cardWith(p loadPair, fingerprint [20]byte, at time.Time, touch byte) func(testing.TB) *openpgpcardtest.Card {
	return func(t testing.TB) *openpgpcardtest.Card {
		c := newCard(openpgpcardtest.Options{})
		put(t, c, p, fingerprint, at, touch)
		return c
	}
}

func openLoader(t testing.TB, c *openpgpcardtest.Card, through func(openpgpapp.Transport) openpgpapp.Transport,
	wrap func(*openpgpapp.Session) daycard.LoadSession,
) (*daycard.Loader, *wire) {
	t.Helper()
	w := &wire{Transport: c.Transport()}
	var transport openpgpapp.Transport = w
	if through != nil {
		transport = through(w)
	}
	s, err := openpgpapp.Open(transport, 1, openpgpapp.Options{})
	must(t, err)
	w.n = 0
	var session daycard.LoadSession = s
	if wrap != nil {
		session = wrap(s)
	}
	l := daycard.NewLoader(session)
	t.Cleanup(func() { _ = l.Done() })
	return l, w
}

// written is every command from the one with the number from that sends a PIN or changes the card.
func written(c *openpgpcardtest.Card, from int) (names []string) {
	for _, l := range c.Log()[from:] {
		switch {
		case l.INS == 0x20:
			names = append(names, "pin")
		case l.INS == 0xDB:
			names = append(names, "load")
		case l.INS == 0xDA:
			names = append(names, map[byte]string{0xC2: "attributes", 0xC8: "fingerprint", 0xCF: "time", 0xD7: "touch"}[l.P2])
		case l.INS == 0x24 || l.INS == 0xFB || (l.INS == 0x47 && l.P1 == 0x80) || (l.INS == 0x2A):
			names = append(names, l.String())
		}
	}
	return names
}

func count(names []string, name string) (n int) {
	for _, v := range names {
		if v == name {
			n++
		}
	}
	return n
}

// holdsKey says that the decryption slot has the public key.
func holdsKey(c *openpgpcardtest.Card, public []byte) bool {
	k, ok := c.Public(slotDec).(*ecdh.PublicKey)
	return ok && bytes.Equal(k.Bytes(), public)
}

// finished holds the card to the end of a load.
func finished(t testing.TB, c *openpgpcardtest.Card, touch openpgpapp.TouchSetting) {
	t.Helper()
	s, err := openpgpapp.Open(c.Transport(), 1, openpgpapp.Options{ReadOnly: true})
	must(t, err)
	defer func() { _ = s.Close() }()
	slots, err := s.KeySlots()
	must(t, err)
	settings, err := s.TouchSettings()
	must(t, err)
	k := slots[1]
	if !holdsKey(c, wantedPair.public) || k.Fingerprint != wantedPrint || !k.Created.Equal(created) || settings[1] != touch {
		t.Errorf("the card holds %+v, touch %s, the wanted key %v", k, settings[1], holdsKey(c, wantedPair.public))
	}
}

// Every row of the slot rule, and what is written for it.
func TestTheSlotRule(t *testing.T) {
	const (
		on     = openpgpcardtest.TouchOn
		cached = openpgpcardtest.TouchCached
		off    = openpgpcardtest.TouchOff
	)
	for name, tc := range map[string]struct {
		card  func(testing.TB) *openpgpcardtest.Card
		touch openpgpapp.TouchSetting
		holds daycard.DecryptionHolds
		lines []string
	}{
		"empty": {
			emptyCard, openpgpapp.TouchOn, daycard.DecryptionEmpty,
			[]string{"pin", "touch", "attributes", "load", "fingerprint", "time"},
		},
		"empty, touch cached": {
			emptyCard, openpgpapp.TouchCached, daycard.DecryptionEmpty,
			[]string{"pin", "touch", "attributes", "load", "fingerprint", "time"},
		},
		"complete": {cardWith(wantedPair, wantedPrint, created, on), openpgpapp.TouchOn, daycard.DecryptionWanted, []string{"pin"}},
		"no fingerprint and time": {
			cardWith(wantedPair, [20]byte{}, created, on), openpgpapp.TouchOn, daycard.DecryptionWanted,
			[]string{"pin", "fingerprint", "time"},
		},
		"another time": {
			cardWith(wantedPair, wantedPrint, oldCreated, on), openpgpapp.TouchOn, daycard.DecryptionWanted,
			[]string{"pin", "fingerprint", "time"},
		},
		"another fingerprint": {
			cardWith(wantedPair, oldPrint, created, on), openpgpapp.TouchOn, daycard.DecryptionWanted,
			[]string{"pin", "fingerprint", "time"},
		},
		"the touch off": {cardWith(wantedPair, wantedPrint, created, off), openpgpapp.TouchOn, daycard.DecryptionWanted, []string{"pin", "touch"}},
		"the touch on, cached wanted": {
			cardWith(wantedPair, wantedPrint, created, on), openpgpapp.TouchCached, daycard.DecryptionWanted,
			[]string{"pin", "touch"},
		},
		"the key to replace": {
			cardWith(oldPair, oldPrint, oldCreated, on), openpgpapp.TouchOn, daycard.DecryptionReplaced,
			[]string{"pin", "load", "fingerprint", "time"},
		},
		"the key to replace, touch off": {
			cardWith(oldPair, oldPrint, oldCreated, off), openpgpapp.TouchOn, daycard.DecryptionReplaced,
			[]string{"pin", "touch", "load", "fingerprint", "time"},
		},
		"the key to replace, touch cached": {
			cardWith(oldPair, [20]byte{}, oldCreated, cached), openpgpapp.TouchOn, daycard.DecryptionReplaced,
			[]string{"pin", "touch", "load", "fingerprint", "time"},
		},
	} {
		c := tc.card(t)
		from := len(c.Log())
		l, _ := openLoader(t, c, nil, nil)
		st, err := l.Check(1, loadOf(tc.touch))
		if err != nil || st.Holds != tc.holds || st.Serial != 1 || st.Tries.Admin != 3 || len(written(c, from)) != 0 {
			t.Errorf("%s: %v, %+v, %q", name, err, st, written(c, from))
		}
		admin, private := secret(adminPIN), wantedPair.secret()
		if err := l.Load(admin, private); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if got := written(c, from); !slices.Equal(got, tc.lines) {
			t.Errorf("%s: %q", name, got)
		}
		if admin.Len() != 0 || private.Len() != 0 || c.OffList() != 0 {
			t.Errorf("%s: a secret was not wiped", name)
		}
		finished(t, c, tc.touch)
		must(t, l.Done())
		must(t, l.Done())
		if c.Powered() {
			t.Error("the card keeps its power")
		}
	}
}

// A key that the caller did not name is not touched, whatever fingerprint it shows.
func TestAKeyThatWasNotNamed(t *testing.T) {
	const on = openpgpcardtest.TouchOn
	ecc := func(imported bool) func(testing.TB) *openpgpcardtest.Card {
		return func(testing.TB) *openpgpcardtest.Card {
			c := newCard(openpgpcardtest.Options{})
			c.SetKey(slotDec, openpgpcardtest.Key{Imported: imported, Fingerprint: wantedPrint, Created: created, Touch: on})
			return c
		}
	}
	nothingNamed := func(k *daycard.LoadKey) { k.Replaces = nil }
	for name, tc := range map[string]struct {
		card   func(testing.TB) *openpgpcardtest.Card
		change func(*daycard.LoadKey)
	}{
		"another X25519 key":             {cardWith(foreignPair, oldPrint, oldCreated, on), nil},
		"it shows the wanted print":      {cardWith(foreignPair, wantedPrint, created, on), nil},
		"it shows the print to replace":  {cardWith(foreignPair, oldPrint, oldCreated, on), nil},
		"the old key, not named":         {cardWith(oldPair, oldPrint, oldCreated, on), nothingNamed},
		"an imported ECDH P-384 key":     {ecc(true), nil},
		"a generated ECDH P-384 key":     {ecc(false), nil},
		"an ECDH P-384 key, none named":  {ecc(true), nothingNamed},
		"an RSA key":                     {nil, nil},
		"an RSA key with the wanted one": {nil, nothingNamed},
	} {
		var c *openpgpcardtest.Card
		if tc.card != nil {
			c = tc.card(t)
		} else {
			c = newCard(openpgpcardtest.Options{})
			c.SetRSA(slotDec, openpgpcardtest.Key{Fingerprint: wantedPrint, Touch: on})
		}
		key := loadOf(openpgpapp.TouchOn)
		if tc.change != nil {
			tc.change(&key)
		}
		from := len(c.Log())
		before := c.Public(slotDec)
		l, _ := openLoader(t, c, nil, nil)
		st, err := l.Check(1, key)
		if !errors.Is(err, openpgpapp.ErrSlotOccupied) || st.Holds != daycard.DecryptionOther {
			t.Errorf("%s: %v, %+v", name, err, st)
		}
		admin, private := secret(adminPIN), wantedPair.secret()
		if err := l.Load(admin, private); !errors.Is(err, daycard.ErrOrder) {
			t.Errorf("%s: %v", name, err)
		}
		if admin.Len() != 0 || private.Len() != 0 || len(written(c, from)) != 0 || fmt.Sprint(before) != fmt.Sprint(c.Public(slotDec)) {
			t.Errorf("%s: %q", name, written(c, from))
		}
	}
}

// A card that changed between the check and the load is judged again.
func TestTheSlotIsReadAgainBeforeAWrite(t *testing.T) {
	c := newCard(openpgpcardtest.Options{})
	l, _ := openLoader(t, c, nil, nil)
	_, err := l.Check(1, loadOf(openpgpapp.TouchOn))
	must(t, err)
	c.SetKey(slotDec, openpgpcardtest.Key{Touch: openpgpcardtest.TouchOn})
	// The model forgets the verification and the selection only with the power, so the session goes on.
	from := len(c.Log())
	err = l.Load(secret(adminPIN), wantedPair.secret())
	var stop *daycard.LoadStopError
	if !errors.Is(err, openpgpapp.ErrSlotOccupied) || !errors.As(err, &stop) || stop.Left != daycard.LoadNothingWritten {
		t.Error(err)
	}
	if got := written(c, from); !slices.Equal(got, []string{"pin"}) {
		t.Errorf("%q", got)
	}
}

func TestTheCheckOfALoadRefuses(t *testing.T) {
	for name, tc := range map[string]struct {
		options openpgpcardtest.Options
		serial  openpgpapp.Serial
		tries   byte
		touch   byte
		want    error
	}{
		"another serial number": {openpgpcardtest.Options{}, 2, 3, 0, openpgpapp.ErrWrongSerial},
		"no serial number":      {openpgpcardtest.Options{}, 0, 3, 0, openpgpapp.ErrBadSerial},
		"an old firmware":       {openpgpcardtest.Options{Firmware: [3]byte{5, 7, 3}}, 1, 3, 0, daycard.ErrFirmwareOld},
		"one try":               {openpgpcardtest.Options{}, 1, 1, 0, daycard.ErrTriesLow},
		"no try":                {openpgpcardtest.Options{}, 1, 0, 0, daycard.ErrTriesLow},
		"a fixed touch":         {openpgpcardtest.Options{}, 1, 3, openpgpcardtest.TouchFixed, daycard.ErrTouchFixed},
		"a fixed cached touch":  {openpgpcardtest.Options{}, 1, 3, openpgpcardtest.TouchCachedFixed, daycard.ErrTouchFixed},
		"two tries":             {openpgpcardtest.Options{}, 1, 2, 0, nil},
	} {
		c := newCard(tc.options)
		c.SetTries(0, 0, tc.tries) // the user PIN is none of this work
		c.SetTouch(slotDec, tc.touch)
		l, _ := openLoader(t, c, nil, nil)
		_, err := l.Check(tc.serial, loadOf(openpgpapp.TouchOn))
		if !errors.Is(err, tc.want) || len(written(c, 0)) != 0 {
			t.Errorf("%s: %v, %q", name, err, written(c, 0))
		}
	}
}

func TestALoadThatCouldNotBeFinishedIsRefused(t *testing.T) {
	for name, change := range map[string]func(*daycard.LoadKey){
		"no public key":           func(k *daycard.LoadKey) { k.Public = nil },
		"a short public key":      func(k *daycard.LoadKey) { k.Public = k.Public[1:] },
		"a short key to replace":  func(k *daycard.LoadKey) { k.Replaces = k.Replaces[1:] },
		"an empty key to replace": func(k *daycard.LoadKey) { k.Replaces = []byte{} },
		"replaces itself":         func(k *daycard.LoadKey) { k.Replaces = bytes.Clone(k.Public) },
		"no fingerprint":          func(k *daycard.LoadKey) { k.Fingerprint = [20]byte{} },
		"no time":                 func(k *daycard.LoadKey) { k.Created = time.Time{} },
		"a part of a second":      func(k *daycard.LoadKey) { k.Created = k.Created.Add(time.Millisecond) },
		"touch off":               func(k *daycard.LoadKey) { k.Touch = openpgpapp.TouchOff },
		"no touch":                func(k *daycard.LoadKey) { k.Touch = openpgpapp.TouchNotReported },
		"touch fixed":             func(k *daycard.LoadKey) { k.Touch = openpgpapp.TouchFixed },
		"touch cached and fixed":  func(k *daycard.LoadKey) { k.Touch = openpgpapp.TouchCachedFixed },
	} {
		c := newCard(openpgpcardtest.Options{})
		l, w := openLoader(t, c, nil, nil)
		key := loadOf(openpgpapp.TouchOn)
		change(&key)
		if _, err := l.Check(1, key); !errors.Is(err, openpgpapp.ErrBadArgument) || w.n != 0 {
			t.Errorf("%s: %v, %d commands", name, err, w.n)
		}
	}
}

func TestThePINAndThePrivateKey(t *testing.T) {
	for name, tc := range map[string]struct {
		admin   string
		private loadPair
		want    error
		lines   []string
		tries   int
	}{
		"another private key": {adminPIN, foreignPair, daycard.ErrOtherPrivateKey, nil, 3},
		"a short private key": {adminPIN, loadPair{private: wantedPair.private[1:]}, daycard.ErrOtherPrivateKey, nil, 3},
		"the factory PIN":     {openpgpcardtest.FactoryAdminPIN, wantedPair, daycard.ErrFactoryPIN, nil, 3},
		"a wrong PIN":         {otherPIN, wantedPair, openpgpapp.ErrWrongPIN, []string{"pin"}, 2},
		"a short PIN":         {"abc4567", wantedPair, openpgpapp.ErrPINLength, nil, 3},
	} {
		c := newCard(openpgpcardtest.Options{})
		l, _ := openLoader(t, c, nil, nil)
		_, err := l.Check(1, loadOf(openpgpapp.TouchOn))
		must(t, err)
		admin, private := secret(tc.admin), tc.private.secret()
		err = l.Load(admin, private)
		var stop *daycard.LoadStopError
		if !errors.Is(err, tc.want) || !errors.As(err, &stop) || stop.Left != daycard.LoadNothingWritten {
			t.Errorf("%s: %v", name, err)
		}
		if got := written(c, 0); !slices.Equal(got, tc.lines) || admin.Len() != 0 || private.Len() != 0 {
			t.Errorf("%s: %q", name, got)
		}
		if got := triesLeft(t, c); got != tc.tries {
			t.Errorf("%s: %d tries are left", name, got)
		}
		noPINIn(t, err)
		// The work has ended, and nothing is sent again.
		n := len(c.Log())
		again, key := secret(adminPIN), wantedPair.secret()
		if err := l.Load(again, key); !errors.Is(err, daycard.ErrEnded) || len(c.Log()) != n || again.Len() != 0 || key.Len() != 0 {
			t.Errorf("%s, again: %v", name, err)
		}
		if _, err := l.Check(1, loadOf(openpgpapp.TouchOn)); !errors.Is(err, daycard.ErrEnded) {
			t.Errorf("%s, a check: %v", name, err)
		}
	}
	// No check yet.
	c := newCard(openpgpcardtest.Options{})
	l, w := openLoader(t, c, nil, nil)
	if err := l.Load(secret(adminPIN), wantedPair.secret()); !errors.Is(err, daycard.ErrOrder) || w.n != 0 {
		t.Error(err)
	}
}

// watched holds, after each command, that no key is in the decryption slot with the touch off.
type watched struct {
	openpgpapp.Transport
	t    testing.TB
	card *openpgpcardtest.Card
}

func (w watched) Transmit(command []byte, budget time.Duration) ([]byte, error) {
	answer, err := w.Transport.Transmit(command, budget)
	if w.card.Public(slotDec) != nil && w.card.Touch(slotDec) == openpgpcardtest.TouchOff {
		w.t.Errorf("after the command %X a key is in the slot and the touch is off", command[:4])
	}
	return answer, err
}

// The cards of the stop table: an empty slot, a key to replace, and a load that stopped after the key.
var stopStarts = map[string]func(testing.TB) *openpgpcardtest.Card{
	"empty":       emptyCard,
	"replaced":    cardWith(oldPair, oldPrint, oldCreated, openpgpcardtest.TouchOn),
	"unfinished":  cardWith(wantedPair, [20]byte{}, created, openpgpcardtest.TouchOn),
	"cached, old": cardWith(oldPair, oldPrint, oldCreated, openpgpcardtest.TouchCached),
}

// One fault at every command, whether the card got it or not. No run sends a PIN twice or leaves a key without a
// touch, the error says no less than the card holds, and a second run completes the load.
func TestAFaultAtEveryCommandOfALoad(t *testing.T) {
	for name, start := range stopStarts {
		for _, delivered := range []bool{true, false} {
			faults := 0
			for at := 1; ; at++ {
				where := fmt.Sprintf("%s, delivered %v, command %d", name, delivered, at)
				c := start(t)
				had := c.Public(slotDec)
				from := len(c.Log())
				watch := func(w openpgpapp.Transport) openpgpapp.Transport { return watched{w, t, c} }
				l, w := openLoader(t, c, watch, nil)
				w.at, w.delivered = at, delivered
				admin, private := secret(adminPIN), wantedPair.secret()
				_, err := l.Check(1, loadOf(openpgpapp.TouchOn))
				checkedOK := err == nil
				if checkedOK {
					err = l.Load(admin, private)
				}
				if w.n < at {
					must(t, err)
					break
				}
				faults++
				if err == nil {
					t.Fatalf("%s: no error", where)
				}
				noPINIn(t, err)
				lines := written(c, from)
				if count(lines, "pin") > 1 || count(lines, "load") > 1 {
					t.Errorf("%s: %q", where, lines)
				}
				if checkedOK {
					if admin.Len() != 0 || private.Len() != 0 {
						t.Errorf("%s: a secret was not wiped", where)
					}
					var stop *daycard.LoadStopError
					switch {
					case !errors.As(err, &stop):
						t.Errorf("%s: %v", where, err)
					case stop.Left == daycard.LoadNothingWritten && !slices.Equal(lines, []string{"pin"}) && lines != nil:
						t.Errorf("%s: said nothing was written: %q", where, lines)
					case stop.Left == daycard.LoadKeyKept && fmt.Sprint(had) != fmt.Sprint(c.Public(slotDec)):
						t.Errorf("%s: said the key was kept: %q", where, lines)
					}
				}
				must(t, l.Done())

				loaded := holdsKey(c, wantedPair.public)
				from = len(c.Log())
				again, _ := openLoader(t, c, watch, nil)
				_, err = again.Check(1, loadOf(openpgpapp.TouchOn))
				must(t, err)
				if err := again.Load(secret(adminPIN), wantedPair.secret()); err != nil {
					t.Fatalf("%s, again: %v", where, err)
				}
				lines = written(c, from)
				if count(lines, "pin") != 1 || (loaded && count(lines, "load") != 0) {
					t.Errorf("%s, again: %q", where, lines)
				}
				finished(t, c, openpgpapp.TouchOn)
			}
			if faults < 10 {
				t.Errorf("%s: %d faults", name, faults)
			}
		}
	}
}

// A reader that panics at any command leaves no secret in memory, and the work has ended.
func TestAPanicInALoadWipesTheSecrets(t *testing.T) {
	panics := 0
	for at := 1; ; at++ {
		c := emptyCard(t)
		l, w := openLoader(t, c, nil, nil)
		_, err := l.Check(1, loadOf(openpgpapp.TouchOn))
		must(t, err)
		w.at, w.fault = w.n+at, func([]byte) error { panic("test: the reader broke") }
		admin, private := secret(adminPIN), wantedPair.secret()
		panicked := func() (yes bool) {
			defer func() { yes = recover() != nil }()
			must(t, l.Load(admin, private))
			return false
		}()
		if admin.Len() != 0 || private.Len() != 0 {
			t.Errorf("command %d: a secret was not wiped", at)
		}
		if !panicked {
			break
		}
		panics++
		if _, err := l.Check(1, loadOf(openpgpapp.TouchOn)); !errors.Is(err, daycard.ErrEnded) {
			t.Errorf("command %d: %v", at, err)
		}
	}
	if panics < 10 {
		t.Errorf("%d panics", panics)
	}
}

// A card that takes the touch setting away at a load gets it again, and one that does not keep it stops the load.
func TestACardThatLosesTheTouchSetting(t *testing.T) {
	for _, touch := range []openpgpapp.TouchSetting{openpgpapp.TouchOn, openpgpapp.TouchCached} {
		c := newCard(openpgpcardtest.Options{LoadLosesTouch: true})
		l, _ := openLoader(t, c, nil, nil)
		_, err := l.Check(1, loadOf(touch))
		must(t, err)
		must(t, l.Load(secret(adminPIN), wantedPair.secret()))
		want := []string{"pin", "touch", "attributes", "load", "touch", "fingerprint", "time"}
		if got := written(c, 0); !slices.Equal(got, want) {
			t.Errorf("%q", got)
		}
		finished(t, c, touch)
	}

	c := newCard(openpgpcardtest.Options{LoadLosesTouch: true, TouchStaysOff: true})
	l, _ := openLoader(t, c, nil, nil)
	_, err := l.Check(1, loadOf(openpgpapp.TouchOn))
	must(t, err)
	err = l.Load(secret(adminPIN), wantedPair.secret())
	var stop *daycard.LoadStopError
	if !errors.Is(err, daycard.ErrTouchLost) || !errors.As(err, &stop) || stop.Left != daycard.LoadUnfinished {
		t.Error(err)
	}
	if got := written(c, 0); !slices.Equal(got, []string{"pin", "touch", "attributes", "load", "touch"}) {
		t.Errorf("%q", got)
	}

	// A second run finds the key with the touch off, writes the setting once and stops again.
	from := len(c.Log())
	again, _ := openLoader(t, c, nil, nil)
	_, err = again.Check(1, loadOf(openpgpapp.TouchOn))
	must(t, err)
	err = again.Load(secret(adminPIN), wantedPair.secret())
	if !errors.Is(err, daycard.ErrTouchLost) || !slices.Equal(written(c, from), []string{"pin", "touch"}) {
		t.Errorf("%v, %q", err, written(c, from))
	}
}

// meddling changes what the card holds after the write of the fingerprint.
type meddling struct {
	*openpgpapp.Session
	skip  bool
	after func()
}

func (m meddling) WriteKeyMetadata(slot openpgpapp.Slot, fingerprint [20]byte, at time.Time, o openpgpapp.MetadataOptions) error {
	if !m.skip {
		if err := m.Session.WriteKeyMetadata(slot, fingerprint, at, o); err != nil {
			return err
		}
	}
	if m.after != nil {
		m.after()
	}
	return nil
}

func TestEverythingIsReadBack(t *testing.T) {
	for name, tc := range map[string]struct {
		skip  bool
		after func(*openpgpcardtest.Card)
		want  error
	}{
		"no fingerprint was stored": {true, nil, openpgpapp.ErrReadBack},
		"another key": {false, func(c *openpgpcardtest.Card) {
			c.SetKey(slotDec, openpgpcardtest.Key{Fingerprint: wantedPrint, Created: created, Touch: openpgpcardtest.TouchOn})
		}, openpgpapp.ErrReadBack},
		"the touch is gone": {false, func(c *openpgpcardtest.Card) { c.SetTouch(slotDec, openpgpcardtest.TouchOff) }, nil},
	} {
		c := newCard(openpgpcardtest.Options{})
		l, _ := openLoader(t, c, nil, func(s *openpgpapp.Session) daycard.LoadSession {
			m := meddling{Session: s, skip: tc.skip}
			if tc.after != nil {
				m.after = func() { tc.after(c) }
			}
			return m
		})
		_, err := l.Check(1, loadOf(openpgpapp.TouchOn))
		must(t, err)
		err = l.Load(secret(adminPIN), wantedPair.secret())
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", name, err)
		}
		if tc.want == nil {
			finished(t, c, openpgpapp.TouchOn)
		}
	}
}

// silent is a card that does not say what it holds.
type silent struct {
	*openpgpapp.Session
	keys, touch bool
}

func (s silent) KeySlots() ([3]openpgpapp.KeySlot, error) {
	k, err := s.Session.KeySlots()
	if s.keys {
		k[1].Origin = openpgpapp.KeyNotReported
	}
	return k, err
}

func (s silent) TouchSettings() ([3]openpgpapp.TouchSetting, error) {
	v, err := s.Session.TouchSettings()
	if s.touch {
		v[1] = openpgpapp.TouchNotReported
	}
	return v, err
}

func TestACardThatDoesNotReportItsSlot(t *testing.T) {
	for name, tc := range map[string]struct {
		keys, touch bool
		want        error
	}{
		"no key information": {true, false, openpgpapp.ErrSlotUnknown},
		"no touch setting":   {false, true, openpgpapp.ErrUnexpectedData},
	} {
		c := newCard(openpgpcardtest.Options{})
		l, _ := openLoader(t, c, nil, func(s *openpgpapp.Session) daycard.LoadSession { return silent{s, tc.keys, tc.touch} })
		if _, err := l.Check(1, loadOf(openpgpapp.TouchOn)); !errors.Is(err, tc.want) || len(written(c, 0)) != 0 {
			t.Errorf("%s: %v", name, err)
		}
	}
}
