package openpgpapp_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
	"ritueel.id/ritueel/internal/wanted"
)

var _ openpgpapp.Transport = (*openpgpcardtest.Transport)(nil)

const serial = 1 // the serial number of the model card

// open is a session on a card, closed at the end of the test.
func open(t testing.TB, c *openpgpcardtest.Card, o openpgpapp.Options) *openpgpapp.Session {
	t.Helper()
	s, err := openpgpapp.Open(c.Transport(), serial, o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// everyRead calls every read of a session and returns the errors by name.
func everyRead(s *openpgpapp.Session) map[string]error {
	out := map[string]error{}
	_, out["CardCertificate"] = s.CardCertificate()
	_, out["Firmware"] = s.Firmware()
	_, out["KeySlots"] = s.KeySlots()
	_, out["PINTries"] = s.PINTries()
	_, out["TouchSettings"] = s.TouchSettings()
	return out
}

func TestReadsOfAFactoryCard(t *testing.T) {
	for name, c := range map[string]*openpgpcardtest.Card{
		"extended": openpgpcardtest.New(openpgpcardtest.Options{}),
		"short":    openpgpcardtest.New(openpgpcardtest.Options{NoExtended: true}),
	} {
		s := open(t, c, openpgpapp.Options{ReadOnly: true})
		if got, want := s.Identity(), (openpgpapp.Identity{Major: 3, Minor: 4, Manufacturer: openpgpapp.ManufacturerYubico, Serial: serial}); got != want {
			t.Errorf("%s: the identity is %+v, want %+v", name, got, want)
		}
		if f, err := s.Firmware(); err != nil || f.String() != "5.8.0" {
			t.Errorf("%s: firmware %v, %v", name, f, err)
		}
		keys, err := s.KeySlots()
		if err != nil {
			t.Fatal(err)
		}
		for i, k := range keys {
			if int(k.Slot) != i+1 || !k.Empty() || k.Origin != openpgpapp.KeyAbsent || k.HasFingerprint() {
				t.Errorf("%s: %+v", name, k)
			}
		}
		if n, err := s.PINTries(); err != nil || n != (openpgpapp.PINTries{User: 3, Admin: 3}) {
			t.Errorf("%s: tries %+v, %v", name, n, err)
		}
		if touch, err := s.TouchSettings(); err != nil || touch != [3]openpgpapp.TouchSetting{openpgpapp.TouchOff, openpgpapp.TouchOff, openpgpapp.TouchOff} {
			t.Errorf("%s: touch %v, %v", name, touch, err)
		}
	}
}

func TestReadsOfAUsedCard(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{Firmware: [3]byte{5, 0x12, 6}})
	created := time.Date(2026, time.November, 15, 12, 0, 0, 0, time.UTC)
	print1 := [20]byte{0: 0x11, 19: 0x99}
	c.SetKey(openpgpcardtest.Signature, openpgpcardtest.Key{Fingerprint: print1, Created: created, Touch: openpgpcardtest.TouchCachedFixed})
	c.SetKey(openpgpcardtest.Decryption, openpgpcardtest.Key{Imported: true, Touch: openpgpcardtest.TouchFixed})
	c.SetTouch(openpgpcardtest.Authentication, openpgpcardtest.TouchCached)
	c.SetTries(1, 2, 0)
	s := open(t, c, openpgpapp.Options{ReadOnly: true})
	keys, err := s.KeySlots()
	if err != nil {
		t.Fatal(err)
	}
	want := [3]openpgpapp.KeySlot{
		{Slot: openpgpapp.SlotSignature, Origin: openpgpapp.KeyGenerated, Fingerprint: print1, Created: created},
		{Slot: openpgpapp.SlotDecryption, Origin: openpgpapp.KeyImported},
		{Slot: openpgpapp.SlotAuthentication, Origin: openpgpapp.KeyAbsent},
	}
	if keys != want {
		t.Errorf("the keys are\n %+v\nwant\n %+v", keys, want)
	}
	// A key with no fingerprint is there: a slot is empty only when the card says so.
	if keys[0].Empty() || keys[1].Empty() || !keys[2].Empty() {
		t.Error("the wrong slots are empty")
	}
	if n, err := s.PINTries(); err != nil || n != (openpgpapp.PINTries{User: 1, ResetCode: 2}) {
		t.Errorf("tries %+v, %v", n, err)
	}
	touch, err := s.TouchSettings()
	if err != nil || touch != [3]openpgpapp.TouchSetting{openpgpapp.TouchCachedFixed, openpgpapp.TouchFixed, openpgpapp.TouchCached} {
		t.Errorf("touch %v, %v", touch, err)
	}
	if f, err := s.Firmware(); err != nil || f != (openpgpapp.Firmware{Major: 5, Minor: 12, Patch: 6}) {
		t.Errorf("the digits of the firmware are decimal: %v, %v", f, err)
	}
}

// Every read, in a session that may write as well as in a read-only one, sends only commands that change
// nothing: the selection, GET DATA, its continuation and the firmware version. The card is as it was, down to
// the PIN counters, and its log is held to that list, written here by hand.
func TestTheReadsSendOnlyReads(t *testing.T) {
	for _, readOnly := range []bool{false, true} {
		c := openpgpcardtest.New(openpgpcardtest.Options{})
		c.SetKey(openpgpcardtest.Signature, openpgpcardtest.Key{Touch: openpgpcardtest.TouchOn})
		c.SetTries(2, 0, 1)
		s := open(t, c, openpgpapp.Options{ReadOnly: readOnly})
		for name, err := range everyRead(s) {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
		if err := s.Close(); err != nil {
			t.Error(err)
		}
		log := c.Log()
		if len(log) < 8 {
			t.Fatalf("only %d commands reached the card", len(log))
		}
		for _, l := range log {
			read := l.CLA == 0 && ((l.INS == 0xA4 && l.P1 == 0x04 && l.P2 == 0) || l.INS == 0xCA || l.INS == 0xC0 || l.INS == 0xF1)
			if !read || (l.INS != 0xA4 && l.Lc != 0) {
				t.Errorf("read-only %v: the card got %s", readOnly, l)
			}
		}
		if n := c.OffList(); n != 0 {
			t.Errorf("%d commands are off the list", n)
		}
		after := open(t, c, openpgpapp.Options{ReadOnly: true})
		if n, err := after.PINTries(); err != nil || n != (openpgpapp.PINTries{User: 2, Admin: 1}) {
			t.Errorf("the reads changed the counters: %+v, %v", n, err)
		}
	}
}

// A card with another serial number is asked for its identifier and for nothing else, and is given back
// without power.
func TestAnotherCardIsRefusedBeforeAnythingElse(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{Serial: "00000002"})
	r := c.Transport()
	s, err := openpgpapp.Open(r, serial, openpgpapp.Options{})
	if s != nil || !errors.Is(err, openpgpapp.ErrWrongSerial) {
		t.Fatalf("%v, %v", s, err)
	}
	log := c.Log()
	if len(log) != 2 || log[0].String() != "00A40400 Lc 6: 9000" || log[1].String() != "00CA004F Lc 0: 9000" {
		t.Errorf("the other card got %v", log)
	}
	if c.Powered() || r.Closed() != 1 {
		t.Errorf("powered %v, closed %d times", c.Powered(), r.Closed())
	}
}

func TestNoSerialTouchesNoCard(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{})
	r := c.Transport()
	if _, err := openpgpapp.Open(r, 0, openpgpapp.Options{}); !errors.Is(err, openpgpapp.ErrBadSerial) {
		t.Errorf("%v", err)
	}
	if c.PowerCycles() != 0 || r.Closed() != 1 {
		t.Errorf("%d power cycles, closed %d times", c.PowerCycles(), r.Closed())
	}
	r = c.Transport()
	if _, err := openpgpapp.Open(r, serial, openpgpapp.Options{Budget: -1}); !errors.Is(err, openpgpapp.ErrBadOptions) || r.Closed() != 1 {
		t.Errorf("%v, closed %d times", err, r.Closed())
	}
	if _, err := openpgpapp.Open(nil, serial, openpgpapp.Options{}); !errors.Is(err, openpgpapp.ErrNoTransport) {
		t.Errorf("%v", err)
	}
}

func TestCloseTakesThePowerAway(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{})
	r := c.Transport()
	s, err := openpgpapp.Open(r, serial, openpgpapp.Options{})
	if err != nil || !c.Powered() {
		t.Fatalf("%v, powered %v", err, c.Powered())
	}
	for range 2 {
		if err := s.Close(); err != nil || c.Powered() || r.Closed() != 1 {
			t.Errorf("%v, powered %v, closed %d times", err, c.Powered(), r.Closed())
		}
	}
	for name, err := range everyRead(s) {
		if !errors.Is(err, openpgpapp.ErrSessionClosed) {
			t.Errorf("%s after Close: %v", name, err)
		}
	}
}

func TestExtendedLengthsWhereTheyAreNeeded(t *testing.T) {
	need := openpgpapp.Options{NeedExtended: true}
	s, err := openpgpapp.Open(openpgpcardtest.New(openpgpcardtest.Options{}).Transport(), serial, need)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	short := openpgpcardtest.New(openpgpcardtest.Options{NoExtended: true})
	for name, r := range map[string]*openpgpcardtest.Transport{
		"the card":   short.Transport(),
		"the reader": openpgpcardtest.New(openpgpcardtest.Options{}).ShortTransport(),
	} {
		_, err := openpgpapp.Open(r, serial, need)
		if !errors.Is(err, openpgpapp.ErrNoExtended) || !strings.Contains(err.Error(), name) || r.Closed() != 1 {
			t.Errorf("%s: %v, closed %d times", name, err, r.Closed())
		}
	}
}

// The card is taken out before each of the commands in turn: the call that meets it says that the session is
// lost, and no later call reaches the card.
func TestUnpluggedDuringTheReads(t *testing.T) {
	whole := openpgpcardtest.New(openpgpcardtest.Options{})
	s := open(t, whole, openpgpapp.Options{})
	everyRead(s)
	commands := len(whole.Log())
	for n := range commands {
		c := openpgpcardtest.New(openpgpcardtest.Options{})
		r := c.Transport()
		r.UnplugAfter(n)
		s, err := openpgpapp.Open(r, serial, openpgpapp.Options{})
		if err == nil {
			for _, e := range everyRead(s) {
				if e != nil && !errors.Is(e, openpgpapp.ErrSessionDead) {
					t.Errorf("after %d commands: %v", n, e)
				}
			}
			if !s.Dead() {
				t.Errorf("after %d commands the session lives", n)
			}
			_ = s.Close()
		} else if !errors.Is(err, openpgpcardtest.ErrUnplugged) || !errors.Is(err, openpgpapp.ErrSessionDead) {
			t.Errorf("after %d commands: %v", n, err)
		}
		if len(c.Log()) != n || r.Closed() != 1 {
			t.Errorf("after %d commands: the card got %d, closed %d times", n, len(c.Log()), r.Closed())
		}
	}
}

func TestReadsBeforeOpen(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{})
	s, err := openpgpapp.NewSession(c.Transport(), openpgpapp.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for name, err := range everyRead(s) {
		if !errors.Is(err, openpgpapp.ErrNotSelected) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if s.Identity() != (openpgpapp.Identity{}) || len(c.Log()) != 0 {
		t.Error("a session that was not opened knows or asked something")
	}
}

func TestParseSerial(t *testing.T) {
	for text, want := range map[string]openpgpapp.Serial{"1": 1, "00000001": 1, "0000000001": 1, "12345678": 12345678, "99999999": 99999999} {
		got, err := openpgpapp.ParseSerial(text)
		if err != nil || got != want {
			t.Errorf("%q: %v, %v", text, got, err)
		}
		// The number is the identity that a card file compares by.
		if key := wanted.SerialKey(text); key != got.String() {
			t.Errorf("%q: %s here, %s in a card file", text, got, key)
		}
	}
	for _, text := range []string{"", "0", "0000000000", "100000000", "4294967297", "00000000001", " 1", "1 ", "-1", "+1", "0x1", "１", "12a"} {
		if got, err := openpgpapp.ParseSerial(text); !errors.Is(err, openpgpapp.ErrBadSerial) || got != 0 {
			t.Errorf("%q: %v, %v", text, got, err)
		}
	}
}

func TestWords(t *testing.T) {
	for got, want := range map[string]string{
		openpgpapp.SlotSignature.String(): "signature", openpgpapp.SlotDecryption.String(): "decryption", openpgpapp.SlotAuthentication.String(): "authentication",
		openpgpapp.Slot(9).String(): "slot(9)", openpgpapp.KeyNotReported.String(): "not reported", openpgpapp.KeyAbsent.String(): "absent",
		openpgpapp.KeyGenerated.String(): "generated on the card", openpgpapp.KeyImported.String(): "imported", openpgpapp.KeyOrigin(9).String(): "origin(9)",
		openpgpapp.TouchNotReported.String() + "!": "not reported!", openpgpapp.TouchOff.String(): "off", openpgpapp.TouchOn.String(): "on",
		openpgpapp.TouchFixed.String(): "on, fixed", openpgpapp.TouchCached.String(): "cached", openpgpapp.TouchCachedFixed.String(): "cached, fixed",
		openpgpapp.TouchSetting(9).String(): "touch(9)",
	} {
		if got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}
