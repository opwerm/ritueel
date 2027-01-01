package mgmtapp_test

import (
	"encoding/hex"
	"errors"
	"slices"
	"testing"

	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/mgmtcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

var _ mgmtapp.Transport = openpgpapp.Transport(nil)

const (
	selectHex = "00a4040008a00000052747111700"
	readHex   = "001d000000"
)

func open(t *testing.T, c *mgmtcardtest.Card, o mgmtapp.Options) (*mgmtapp.Session, *mgmtcardtest.Transport) {
	t.Helper()
	tr := c.Transport()
	s, err := mgmtapp.Open(tr, 1, o)
	if err != nil {
		t.Fatal(err)
	}
	return s, tr
}

func sent(c *mgmtcardtest.Card) []string {
	var out []string
	for _, b := range c.Log() {
		out = append(out, hex.EncodeToString(b))
	}
	return out
}

func writes(c *mgmtcardtest.Card) (out []string) {
	for _, b := range c.Log() {
		if b[1] == 0x1C {
			out = append(out, hex.EncodeToString(b))
		}
	}
	return out
}

func bits(v uint16) *uint16 { return &v }

func TestOpenReads(t *testing.T) {
	c := mgmtcardtest.New(mgmtcardtest.Options{
		TwoPages: true,
		// An object with a tag of one byte and one with a tag of two bytes, neither of them known, and the
		// version of a part with the tag 20, which BER would read as constructed.
		Extra: []byte{0x7E, 1, 9, 0x5F, 0x50, 0, 0x20, 3, 1, 2, 3},
	})
	s, tr := open(t, c, mgmtapp.Options{ReadOnly: true})
	want := mgmtapp.Info{
		Serial: 1, Firmware: [3]byte{5, 7, 4}, FormFactor: 1,
		USB: mgmtapp.Interface{Supported: 0x033B, Enabled: 0x033B},
		NFC: mgmtapp.Interface{Supported: 0x033B, Enabled: 0x033B}, HasNFC: true,
		Unknown: 2,
	}
	if got := s.Opened(); got != want {
		t.Errorf("%+v, want %+v", got, want)
	}
	if got := sent(c); !slices.Equal(got, []string{selectHex, readHex, "001d010000"}) {
		t.Errorf("sent %v", got)
	}
	if err := s.Close(); err != nil || s.Close() != nil {
		t.Error(err)
	}
	if tr.Closed() != 1 || tr.PoweredOff() != 1 || c.Powered() {
		t.Errorf("closed %d times, powered off %d times", tr.Closed(), tr.PoweredOff())
	}
	if _, err := s.Read(); !errors.Is(err, mgmtapp.ErrSessionClosed) {
		t.Error(err)
	}
}

func TestOpenRefuses(t *testing.T) {
	for name, tc := range map[string]struct {
		o      mgmtcardtest.Options
		serial openpgpapp.Serial
		want   error
	}{
		"another serial":  {serial: 2, want: openpgpapp.ErrWrongSerial},
		"no serial":       {serial: 0, want: openpgpapp.ErrBadSerial},
		"an object twice": {o: mgmtcardtest.Options{Extra: []byte{0x02, 4, 0, 0, 0, 1}}, serial: 1, want: mgmtapp.ErrUnexpectedData},
		"a length past":   {o: mgmtcardtest.Options{Extra: []byte{0x7E, 0x7F}}, serial: 1, want: mgmtapp.ErrUnexpectedData},
	} {
		c := mgmtcardtest.New(tc.o)
		tr := c.Transport()
		if _, err := mgmtapp.Open(tr, tc.serial, mgmtapp.Options{}); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", name, err)
		}
		if tr.Closed() != 1 || len(writes(c)) != 0 {
			t.Errorf("%s: closed %d times", name, tr.Closed())
		}
	}
}

// The bytes of the write, the bits that stay and what the card then shows.
func TestSwitchOTPOff(t *testing.T) {
	for name, tc := range map[string]struct {
		o        mgmtcardtest.Options
		write    string
		outcome  mgmtapp.Outcome
		usb, nfc uint16
	}{
		"USB and NFC": {
			write:   "001c00000b0a0c000302033a0e02033a",
			outcome: mgmtapp.ChangedRestarting, usb: 0x033A, nfc: 0x033A,
		},
		"USB only, other bits off": {
			o:       mgmtcardtest.Options{USB: bits(0x0011), NoNFC: true},
			write:   "001c000007060c0003020010",
			outcome: mgmtapp.ChangedRestarting, usb: 0x0010, nfc: 0x033B,
		},
		"NFC only": {
			o:       mgmtcardtest.Options{USB: bits(0x0218), NFC: bits(0x0203)},
			write:   "001c000005040e020202",
			outcome: mgmtapp.Changed, usb: 0x0218, nfc: 0x0202,
		},
		"USB, NFC off already": {
			o:       mgmtcardtest.Options{NFC: bits(0x0010)},
			write:   "001c000007060c000302033a",
			outcome: mgmtapp.ChangedRestarting, usb: 0x033A, nfc: 0x0010,
		},
	} {
		c := mgmtcardtest.New(tc.o)
		s, tr := open(t, c, mgmtapp.Options{})
		before := s.Opened()
		outcome, err := s.SwitchOTPOff()
		if err != nil || outcome != tc.outcome {
			t.Fatalf("%s: %v, %v", name, outcome, err)
		}
		if got := writes(c); !slices.Equal(got, []string{tc.write}) {
			t.Errorf("%s: wrote %v, want %s", name, got, tc.write)
		}
		if usb, nfc := c.Enabled(); usb != tc.usb || nfc != tc.nfc {
			t.Errorf("%s: the card has %04X and %04X", name, usb, nfc)
		}
		if outcome == mgmtapp.ChangedRestarting {
			n := len(c.Log())
			if _, err := s.Read(); !errors.Is(err, mgmtapp.ErrRestarting) {
				t.Errorf("%s: %v", name, err)
			}
			if _, err := s.SwitchOTPOff(); !errors.Is(err, mgmtapp.ErrRestarting) {
				t.Errorf("%s: %v", name, err)
			}
			if len(c.Log()) != n {
				t.Errorf("%s: a command went to a card that restarts", name)
			}
		}
		if err := s.Close(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if outcome == mgmtapp.ChangedRestarting && tr.PoweredOff() != 0 {
			t.Errorf("%s: powered off a card that restarts", name)
		}
		again, _ := open(t, c, mgmtapp.Options{ReadOnly: true})
		if err := mgmtapp.CheckOTPOff(before, again.Opened()); err != nil {
			t.Errorf("%s: read back: %v", name, err)
		}
	}
}

func TestSwitchRefuses(t *testing.T) {
	for name, tc := range map[string]struct {
		o    mgmtcardtest.Options
		s    mgmtapp.Options
		want error
	}{
		"read-only":         {s: mgmtapp.Options{ReadOnly: true}, want: mgmtapp.ErrReadOnly},
		"old firmware":      {o: mgmtcardtest.Options{Firmware: [3]byte{5, 7, 3}}, want: mgmtapp.ErrOldFirmware},
		"a lock":            {o: mgmtcardtest.Options{Locked: true}, want: mgmtapp.ErrLocked},
		"reset blocked":     {o: mgmtcardtest.Options{ResetBlocked: 0x0200}, want: mgmtapp.ErrResetBlocked},
		"off already":       {o: mgmtcardtest.Options{USB: bits(0x033A), NFC: bits(0x033A)}, want: mgmtapp.ErrOTPOff},
		"off, no NFC":       {o: mgmtcardtest.Options{USB: bits(0x033A), NoNFC: true}, want: mgmtapp.ErrOTPOff},
		"only OTP and FIDO": {o: mgmtcardtest.Options{USB: bits(0x0203)}, want: mgmtapp.ErrNoCCID},
		"NFC only, no CCID": {o: mgmtcardtest.Options{USB: bits(0x0202)}, want: mgmtapp.ErrNoCCID},
	} {
		c := mgmtcardtest.New(tc.o)
		s, _ := open(t, c, tc.s)
		outcome, err := s.SwitchOTPOff()
		if outcome != mgmtapp.Unchanged || !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, %v", name, outcome, err)
		}
		if got := writes(c); len(got) != 0 {
			t.Errorf("%s: wrote %v", name, got)
		}
		if _, err := s.Read(); err != nil {
			t.Errorf("%s: the session is over: %v", name, err)
		}
	}
}

// The card is read again before the write: another card in the reader, or a new lock, is not written.
func TestSwitchJudgesWhatItReadsThen(t *testing.T) {
	first, second := mgmtcardtest.New(mgmtcardtest.Options{}), mgmtcardtest.New(mgmtcardtest.Options{Serial: 2})
	sw := &swapped{Transport: first.Transport()}
	s, err := mgmtapp.Open(sw, 1, mgmtapp.Options{})
	if err != nil {
		t.Fatal(err)
	}
	sw.Transport = second.Transport()
	second.PowerOn()
	second.Exchange(first.Log()[0])
	outcome, err := s.SwitchOTPOff()
	if outcome != mgmtapp.Unchanged || !errors.Is(err, openpgpapp.ErrWrongSerial) || err.Error() != openpgpapp.ErrWrongSerial.Error() {
		t.Errorf("%v, %v", outcome, err) // the text shows no number of a card
	}
	if len(writes(first))+len(writes(second)) != 0 {
		t.Error("a card was written")
	}
}

type swapped struct{ mgmtapp.Transport }

// The stops at the write, which is command 3: select, read, read again, write.
func TestSwitchStops(t *testing.T) {
	for name, tc := range map[string]struct {
		at      int
		stop    mgmtcardtest.Stop
		outcome mgmtapp.Outcome
		dead    bool
		written bool
	}{
		"gone before the read":  {at: 2, stop: mgmtcardtest.GoneBefore, outcome: mgmtapp.Unchanged, dead: true},
		"short answer to read":  {at: 2, stop: mgmtcardtest.Short, outcome: mgmtapp.Unchanged, dead: true},
		"gone before the write": {at: 3, stop: mgmtcardtest.GoneBefore, outcome: mgmtapp.Unknown, dead: true},
		"gone after the write":  {at: 3, stop: mgmtcardtest.GoneAfter, outcome: mgmtapp.Unknown, dead: true, written: true},
		"short answer":          {at: 3, stop: mgmtcardtest.Short, outcome: mgmtapp.Unknown, dead: true, written: true},
		"refused":               {at: 3, stop: mgmtcardtest.Refuses, outcome: mgmtapp.Unchanged},
	} {
		c := mgmtcardtest.New(mgmtcardtest.Options{})
		tr := c.Transport()
		tr.StopAt(tc.at, tc.stop)
		s, err := mgmtapp.Open(tr, 1, mgmtapp.Options{})
		if err != nil {
			t.Fatal(err)
		}
		outcome, err := s.SwitchOTPOff()
		if outcome != tc.outcome || err == nil {
			t.Errorf("%s: %v, %v", name, outcome, err)
		}
		var lost *mgmtapp.LostError
		if errors.As(err, &lost) != tc.dead || errors.Is(err, mgmtapp.ErrSessionDead) != tc.dead {
			t.Errorf("%s: %v", name, err)
		}
		if lost != nil && lost.OutcomeUnknown != (tc.outcome == mgmtapp.Unknown) {
			t.Errorf("%s: outcome unknown is %v", name, lost.OutcomeUnknown)
		}
		if usb, _ := c.Enabled(); (usb&1 == 0) != tc.written {
			t.Errorf("%s: the card has %04X", name, usb)
		}
		if _, err := s.Read(); errors.Is(err, mgmtapp.ErrSessionDead) != tc.dead {
			t.Errorf("%s: the next read: %v", name, err)
		}
	}
}

func TestCheckOTPOff(t *testing.T) {
	s, _ := open(t, mgmtcardtest.New(mgmtcardtest.Options{}), mgmtapp.Options{})
	before := s.Opened()
	good := before
	good.USB.Enabled &^= mgmtapp.AppOTP
	good.NFC.Enabled &^= mgmtapp.AppOTP
	if err := mgmtapp.CheckOTPOff(before, good); err != nil {
		t.Error(err)
	}
	for name, change := range map[string]func(*mgmtapp.Info){
		"nothing changed":  func(i *mgmtapp.Info) { *i = before },
		"another bit lost": func(i *mgmtapp.Info) { i.USB.Enabled &^= mgmtapp.AppPIV },
		"NFC kept OTP":     func(i *mgmtapp.Info) { i.NFC.Enabled |= mgmtapp.AppOTP },
		"a lock appeared":  func(i *mgmtapp.Info) { i.Locked = true },
		"NFC is not given": func(i *mgmtapp.Info) { i.HasNFC = false },
	} {
		after := good
		change(&after)
		if err := mgmtapp.CheckOTPOff(before, after); !errors.Is(err, mgmtapp.ErrNotAsWritten) {
			t.Errorf("%s: %v", name, err)
		}
	}
	other := good
	other.Serial = 2
	if err := mgmtapp.CheckOTPOff(before, other); !errors.Is(err, openpgpapp.ErrWrongSerial) {
		t.Error(err)
	}
}
