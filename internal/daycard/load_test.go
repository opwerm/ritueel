package daycard_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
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
		Replaces: [][]byte{oldPair.public}}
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

// Of several keys that may be replaced the check says which one the card holds, and the load overwrites that one only: the caller opened its backup and no
// other.
func TestOneOfSeveralKeysIsReplaced(t *testing.T) {
	const on = openpgpcardtest.TouchOn
	several := func() daycard.LoadKey {
		k := loadOf(openpgpapp.TouchOn)
		k.Replaces = [][]byte{foreignPair.public, oldPair.public}
		return k
	}
	c := cardWith(oldPair, oldPrint, oldCreated, on)(t)
	l, _ := openLoader(t, c, nil, nil)
	st, err := l.Check(1, several())
	if err != nil || st.Holds != daycard.DecryptionReplaced || st.Replaced != 1 {
		t.Fatalf("%v, %+v", err, st)
	}
	must(t, l.Load(secret(adminPIN), wantedPair.secret()))
	finished(t, c, openpgpapp.TouchOn)

	// the check saw another of them than the slot holds at the load
	c = cardWith(oldPair, oldPrint, oldCreated, on)(t)
	s, err := openpgpapp.Open(c.Transport(), 1, openpgpapp.Options{})
	must(t, err)
	other := &shownKey{LoadSession: s, show: foreignPair.public}
	l = daycard.NewLoader(other)
	st, err = l.Check(1, several())
	if err != nil || st.Replaced != 0 {
		t.Fatalf("%v, %+v", err, st)
	}
	other.show = nil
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

// shownKey is a session whose decryption slot shows another public key while show is set.
type shownKey struct {
	daycard.LoadSession
	show []byte
}

func (s *shownKey) PublicKey(slot openpgpapp.Slot) (openpgpapp.PublicKey, error) {
	key, err := s.LoadSession.PublicKey(slot)
	if s.show != nil {
		key.Bytes = bytes.Clone(s.show)
	}
	return key, err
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
		"a short key to replace":  func(k *daycard.LoadKey) { k.Replaces = [][]byte{oldPair.public[1:]} },
		"an empty key to replace": func(k *daycard.LoadKey) { k.Replaces = [][]byte{oldPair.public, {}} },
		"replaces itself":         func(k *daycard.LoadKey) { k.Replaces = [][]byte{oldPair.public, bytes.Clone(k.Public)} },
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

// The cards of the stop table: an empty slot, a key to replace, one on a card that writes the attributes first
// (M24), and a load that stopped after the key.
var stopStarts = map[string]struct {
	addsFF      bool
	pair        *loadPair // the key in the slot; nil for none
	fingerprint [20]byte
	at          time.Time
	touch       byte
}{
	"empty":                      {},
	"replaced":                   {pair: &oldPair, fingerprint: oldPrint, at: oldCreated, touch: openpgpcardtest.TouchOn},
	"replaced, attributes first": {addsFF: true, pair: &oldPair, fingerprint: oldPrint, at: oldCreated, touch: openpgpcardtest.TouchOn},
	"unfinished":                 {pair: &wantedPair, at: created, touch: openpgpcardtest.TouchOn},
	"cached, old":                {pair: &oldPair, fingerprint: oldPrint, at: oldCreated, touch: openpgpcardtest.TouchCached},
}

// One fault at every command, whether the card got it or not. No run sends a PIN twice, the error says no less than
// the card holds, and a second run completes the load. A card that keeps the touch setting never has a key without
// a touch; one that loses it at a load has that said.
func TestAFaultAtEveryCommandOfALoad(t *testing.T) {
	for name, start := range stopStarts {
		for _, loses := range []bool{false, true} {
			for _, touch := range []openpgpapp.TouchSetting{openpgpapp.TouchOn, openpgpapp.TouchCached} {
				for _, delivered := range []bool{true, false} {
					faults := 0
					for at := 1; ; at++ {
						where := fmt.Sprintf("%s, loses %v, %s, delivered %v, command %d", name, loses, touch, delivered, at)
						c := newCard(openpgpcardtest.Options{AddsFF: start.addsFF, LoadLosesTouch: loses})
						if start.pair != nil {
							put(t, c, *start.pair, start.fingerprint, start.at, start.touch)
						}
						if !faultAt(t, c, where, loses, touch, delivered, at) {
							break
						}
						faults++
					}
					if faults < 10 {
						t.Errorf("%s: %d faults", name, faults)
					}
				}
			}
		}
	}
}

// faultAt is one row of the test above. It reports false when the load has no command with the number at.
func faultAt(t *testing.T, c *openpgpcardtest.Card, where string, loses bool, touch openpgpapp.TouchSetting,
	delivered bool, at int,
) bool {
	t.Helper()
	had := c.Public(slotDec)
	from := len(c.Log())
	var watch func(openpgpapp.Transport) openpgpapp.Transport
	if !loses {
		watch = func(w openpgpapp.Transport) openpgpapp.Transport { return watched{w, t, c} }
	}
	l, w := openLoader(t, c, watch, nil)
	w.at, w.delivered = at, delivered
	admin, private := secret(adminPIN), wantedPair.secret()
	_, err := l.Check(1, loadOf(touch))
	checkedOK := err == nil
	if checkedOK {
		err = l.Load(admin, private)
	}
	if w.n < at {
		must(t, err)
		finished(t, c, touch)
		return false
	}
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
		if !errors.As(err, &stop) {
			t.Fatalf("%s: %v", where, err)
		}
		saysSo(t, where, c, stop, had, lines)
	}
	must(t, l.Done())

	loaded := holdsKey(c, wantedPair.public)
	from = len(c.Log())
	again, _ := openLoader(t, c, watch, nil)
	_, err = again.Check(1, loadOf(touch))
	must(t, err)
	if err := again.Load(secret(adminPIN), wantedPair.secret()); err != nil {
		t.Fatalf("%s, again: %v", where, err)
	}
	lines = written(c, from)
	if count(lines, "pin") != 1 || (loaded && count(lines, "load") != 0) {
		t.Errorf("%s, again: %q", where, lines)
	}
	finished(t, c, touch)
	return true
}

// saysSo holds what a stopped load says to what the card holds.
func saysSo(t testing.TB, where string, c *openpgpcardtest.Card, stop *daycard.LoadStopError, had any, lines []string) {
	t.Helper()
	text, kept := stop.Error(), fmt.Sprint(had) == fmt.Sprint(c.Public(slotDec))
	switch stop.Left {
	case daycard.LoadNothingWritten:
		if lines != nil && !slices.Equal(lines, []string{"pin"}) {
			t.Errorf("%s: said nothing was written: %q", where, lines)
		}
	case daycard.LoadKeyKept:
		if !kept {
			t.Errorf("%s: said the key was kept: %q", where, lines)
		}
	case daycard.LoadUnfinished:
		if !holdsKey(c, wantedPair.public) || !strings.Contains(text, "touch setting was not confirmed") {
			t.Errorf("%s: said the new key is there: %q, %s", where, lines, text)
		}
	case daycard.LoadUnsure:
		if !strings.Contains(text, "touch setting may be off: running the load again sets it") {
			t.Errorf("%s: %s", where, text)
		}
	}
	if c.Public(slotDec) != nil && c.Touch(slotDec) == openpgpcardtest.TouchOff &&
		stop.Left != daycard.LoadUnsure && stop.Left != daycard.LoadUnfinished {
		t.Errorf("%s: a key has no touch and the error does not say so: %s", where, text)
	}
}

// failsAfterTheLoad gives the status sw for the answer to the load, or for the read of the public key after it.
func failsAfterTheLoad(atTheLoad bool, sw []byte) func(command, answer []byte) []byte {
	loaded := false
	return func(command, answer []byte) []byte {
		switch {
		case command[1] == 0xDB:
			loaded = true
			if atTheLoad {
				return sw
			}
		case loaded && !atTheLoad && command[1] == 0x47:
			loaded = false
			return sw
		}
		return answer
	}
}

// A load that fails on a session that goes on may leave the new key without its touch: the setting is written once.
func TestALoadThatFailsStillHoldsTheTouch(t *testing.T) {
	for name, atTheLoad := range map[string]bool{"the load": true, "the read of the public key": false} {
		for _, stays := range []bool{false, true} {
			c := newCard(openpgpcardtest.Options{LoadLosesTouch: true, TouchStaysOff: stays})
			l, w := openLoader(t, c, nil, nil)
			_, err := l.Check(1, loadOf(openpgpapp.TouchCached))
			must(t, err)
			w.alter = failsAfterTheLoad(atTheLoad, []byte{0x65, 0x81})
			err = l.Load(secret(adminPIN), wantedPair.secret())
			var refused *openpgpapp.StatusError
			var stop *daycard.LoadStopError
			if !errors.As(err, &refused) || refused.SW != 0x6581 || !errors.As(err, &stop) || stop.Left != daycard.LoadUnsure {
				t.Errorf("%s, stays %v: %v", name, stays, err)
			}
			if got := written(c, 0); !slices.Equal(got, []string{"pin", "touch", "attributes", "load", "touch"}) {
				t.Errorf("%s, stays %v: %q", name, stays, got)
			}
			want := openpgpcardtest.TouchCached
			if stays {
				want = openpgpcardtest.TouchOff
			}
			if c.Touch(slotDec) != want || errors.Is(err, daycard.ErrTouchLost) != stays {
				t.Errorf("%s, stays %v: touch %d, %v", name, stays, c.Touch(slotDec), err)
			}
		}
	}
}

// losesTheTouchWrite loses the write of the touch setting of the decryption slot.
type losesTheTouchWrite struct {
	openpgpapp.Transport
	delivered bool
}

func (l losesTheTouchWrite) Transmit(command []byte, budget time.Duration) ([]byte, error) {
	if command[1] == 0xDA && command[3] == 0xD7 {
		if l.delivered {
			_, _ = l.Transport.Transmit(command, budget)
		}
		return nil, errCut
	}
	return l.Transport.Transmit(command, budget)
}

// turnsOff takes the touch away just before the read back of a load that writes nothing else.
type turnsOff struct {
	*openpgpapp.Session
	card  *openpgpcardtest.Card
	reads *int
}

func (o turnsOff) PublicKey(slot openpgpapp.Slot) (openpgpapp.PublicKey, error) {
	// The check, the read before the first write and then the read back.
	if *o.reads++; *o.reads == 3 {
		o.card.SetTouch(slotDec, openpgpcardtest.TouchOff)
	}
	return o.Session.PublicKey(slot)
}

// On a complete card the read back may write the touch setting. A stop then does not say that nothing was written.
func TestTheTouchChangesOnACompleteCard(t *testing.T) {
	for name, tc := range map[string]struct {
		stays, lost, delivered bool
		want                   error
	}{
		"the write is lost after the card got it": {false, true, true, openpgpapp.ErrSessionDead},
		"the write is lost before the card":       {false, true, false, openpgpapp.ErrSessionDead},
		"the card keeps it off":                   {true, false, false, daycard.ErrTouchLost},
	} {
		c := newCard(openpgpcardtest.Options{TouchStaysOff: tc.stays})
		put(t, c, wantedPair, wantedPrint, created, openpgpcardtest.TouchOn)
		from := len(c.Log())
		var through func(openpgpapp.Transport) openpgpapp.Transport
		if tc.lost {
			through = func(w openpgpapp.Transport) openpgpapp.Transport { return losesTheTouchWrite{w, tc.delivered} }
		}
		reads := 0
		l, _ := openLoader(t, c, through, func(s *openpgpapp.Session) daycard.LoadSession { return turnsOff{s, c, &reads} })
		_, err := l.Check(1, loadOf(openpgpapp.TouchOn))
		must(t, err)
		err = l.Load(secret(adminPIN), wantedPair.secret())
		var stop *daycard.LoadStopError
		if !errors.Is(err, tc.want) || !errors.As(err, &stop) || stop.Left != daycard.LoadUnfinished {
			t.Errorf("%s: %v", name, err)
		}
		want := []string{"pin"}
		if !tc.lost || tc.delivered {
			want = append(want, "touch")
		}
		if got := written(c, from); !slices.Equal(got, want) {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// emptied says whether the slot was empty after the write of its attributes.
type emptied struct {
	openpgpapp.Transport
	card  *openpgpcardtest.Card
	empty *bool
}

func (e emptied) Transmit(command []byte, budget time.Duration) ([]byte, error) {
	answer, err := e.Transport.Transmit(command, budget)
	if command[1] == 0xDA && command[3] == 0xC2 {
		*e.empty = e.card.Public(slotDec) == nil
	}
	return answer, err
}

// On a card that writes the attributes first (M24), that write deletes the old key before the new one is sent.
func TestAReplacedKeyGoesFirstOnACardThatWritesTheAttributes(t *testing.T) {
	c := newCard(openpgpcardtest.Options{AddsFF: true})
	put(t, c, oldPair, oldPrint, oldCreated, openpgpcardtest.TouchOn)
	from := len(c.Log())
	empty := false
	l, _ := openLoader(t, c, func(w openpgpapp.Transport) openpgpapp.Transport { return emptied{w, c, &empty} }, nil)
	_, err := l.Check(1, loadOf(openpgpapp.TouchOn))
	must(t, err)
	must(t, l.Load(secret(adminPIN), wantedPair.secret()))
	want := []string{"pin", "attributes", "load", "fingerprint", "time"}
	if got := written(c, from); !slices.Equal(got, want) || !empty {
		t.Errorf("%q, empty %v", got, empty)
	}
	finished(t, c, openpgpapp.TouchOn)
}

// Between the check and the load the session is lost, another card is in the reader, or a try was spent.
func TestTheCardChangesBetweenTheCheckAndTheLoad(t *testing.T) {
	refuses := func(t *testing.T, l *daycard.Loader, c *openpgpcardtest.Card, from int, want error) {
		t.Helper()
		admin, private := secret(adminPIN), wantedPair.secret()
		err := l.Load(admin, private)
		var stop *daycard.LoadStopError
		if !errors.As(err, &stop) || stop.Left != daycard.LoadNothingWritten || (want != nil && !errors.Is(err, want)) {
			t.Error(err)
		}
		if got := written(c, from); got != nil || admin.Len() != 0 || private.Len() != 0 {
			t.Errorf("%q", got)
		}
	}
	checked := func(t *testing.T, through func(openpgpapp.Transport) openpgpapp.Transport) (*daycard.Loader, *wire, *openpgpcardtest.Card, int) {
		t.Helper()
		c := newCard(openpgpcardtest.Options{})
		from := len(c.Log())
		l, w := openLoader(t, c, through, nil)
		_, err := l.Check(1, loadOf(openpgpapp.TouchOn))
		must(t, err)
		return l, w, c, from
	}
	t.Run("a lost session", func(t *testing.T) {
		l, w, c, from := checked(t, nil)
		w.at = w.n + 1
		refuses(t, l, c, from, openpgpapp.ErrSessionDead)
	})
	t.Run("a spent try", func(t *testing.T) {
		l, _, c, from := checked(t, nil)
		c.SetTries(3, 0, 1)
		refuses(t, l, c, from, openpgpapp.ErrLastTry)
	})
	t.Run("another card", func(t *testing.T) {
		var reader *otherCard
		l, _, c, from := checked(t, func(w openpgpapp.Transport) openpgpapp.Transport {
			reader = &otherCard{w}
			return reader
		})
		other := newCard(openpgpcardtest.Options{Serial: "00000002"})
		reader.Transport = other.Transport()
		_, err := reader.PowerOn(time.Second)
		must(t, err)
		// The new card has no selection of the application, so it answers nothing of it (M9).
		refuses(t, l, c, from, nil)
		if got := written(other, 0); got != nil {
			t.Errorf("the other card: %q", got)
		}
	})
}

// otherCard is a reader whose card can be exchanged.
type otherCard struct{ openpgpapp.Transport }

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
