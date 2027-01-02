package mgmtapp_test

import (
	"errors"
	"slices"
	"testing"

	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/mgmtcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// passkeys is the applications of a key that holds passkeys only.
var passkeys = uint16(mgmtapp.AppU2F | mgmtapp.AppFIDO2)

// bio is what such a key in the Bio form says.
var bio = mgmtapp.Identity{
	Serial: 1, Firmware: [3]byte{5, 7, 4}, FormFactor: 7, HasUSB: true, NoNFC: true,
	USB: mgmtapp.Interface{Supported: mgmtapp.AppU2F | mgmtapp.AppFIDO2, Enabled: mgmtapp.AppU2F | mgmtapp.AppFIDO2},
}

// identity is what the model card says. Its NFC stands on the first page.
func identity(serial openpgpapp.Serial, firmware [3]byte) mgmtapp.Identity {
	all := mgmtapp.Apps(mgmtcardtest.Supported)
	return mgmtapp.Identity{Serial: serial, Firmware: firmware, FormFactor: 1, HasNFC: true, HasUSB: true, USB: mgmtapp.Interface{Supported: all, Enabled: all}}
}

// unread is a card whose NFC stands on a page that is not read: nothing is known of it.
func unread(id mgmtapp.Identity) mgmtapp.Identity {
	id.HasNFC = false
	return id
}

// The whole of what a card gets that is asked which one it is, whatever it answers: the selection and one read.
func TestIdentifySendsOneRead(t *testing.T) {
	for name, tc := range map[string]struct {
		o    mgmtcardtest.Options
		want mgmtapp.Identity
		err  error
	}{
		"a card":              {mgmtcardtest.Options{Serial: 12345678}, identity(12345678, [3]byte{5, 7, 4}), nil},
		"an older card":       {mgmtcardtest.Options{Firmware: [3]byte{5, 2, 7}}, identity(1, [3]byte{5, 2, 7}), nil},
		"a locked card":       {mgmtcardtest.Options{Locked: true}, identity(1, [3]byte{5, 7, 4}), nil},
		"a second page":       {mgmtcardtest.Options{TwoPages: true}, unread(identity(1, [3]byte{5, 7, 4})), nil},
		"passkeys only":       {mgmtcardtest.Options{SupportedUSB: &passkeys, USB: &passkeys, FormFactor: 7, NoNFC: true}, bio, nil},
		"no serial number":    {mgmtcardtest.Options{NoSerial: true}, mgmtapp.Identity{}, mgmtapp.ErrNoSerial},
		"a page cut short":    {mgmtcardtest.Options{Extra: []byte{0x7E, 0x7F}}, mgmtapp.Identity{}, mgmtapp.ErrUnexpectedData},
		"two serial numbers":  {mgmtcardtest.Options{Extra: []byte{0x02, 4, 0, 0, 0, 2}}, mgmtapp.Identity{}, mgmtapp.ErrUnexpectedData},
		"a serial number cut": {mgmtcardtest.Options{NoSerial: true, Extra: []byte{0x02, 2, 0, 1}}, mgmtapp.Identity{}, mgmtapp.ErrUnexpectedData},
		"the serial number 0": {mgmtcardtest.Options{NoSerial: true, Extra: []byte{0x02, 4, 0, 0, 0, 0}}, mgmtapp.Identity{}, mgmtapp.ErrNoSerial},
	} {
		c := mgmtcardtest.New(tc.o)
		tr := c.Transport()
		got, err := mgmtapp.Identify(tr, mgmtapp.Options{})
		if got != tc.want || !errors.Is(err, tc.err) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
		if got := sent(c); !slices.Equal(got, []string{selectHex, readHex}) {
			t.Errorf("%s: sent %v", name, got)
		}
		if tr.Closed() != 1 || tr.PoweredOff() != 1 || c.Powered() {
			t.Errorf("%s: closed %d times, powered off %d times", name, tr.Closed(), tr.PoweredOff())
		}
	}
}

// Whatever goes wrong at either command, nothing is sent again, no card is named and the reader is given back.
func TestIdentifyStops(t *testing.T) {
	for name, tc := range map[string]struct {
		stop mgmtcardtest.Stop
		want error
	}{
		"gone before": {mgmtcardtest.GoneBefore, mgmtcardtest.ErrUnplugged},
		"gone after":  {mgmtcardtest.GoneAfter, mgmtcardtest.ErrUnplugged},
		"short":       {mgmtcardtest.Short, mgmtapp.ErrMalformedResponse},
		"refused":     {mgmtcardtest.Refuses, nil},
	} {
		for at := range 2 {
			c := mgmtcardtest.New(mgmtcardtest.Options{})
			tr := c.Transport()
			tr.StopAt(at, tc.stop)
			got, err := mgmtapp.Identify(tr, mgmtapp.Options{})
			var refused *mgmtapp.StatusError
			if got != (mgmtapp.Identity{}) || err == nil || tc.want != nil && !errors.Is(err, tc.want) ||
				errors.As(err, &refused) != (tc.stop == mgmtcardtest.Refuses) {
				t.Errorf("%s at %d: %+v, %v", name, at, got, err)
			}
			if len(c.Log()) > at+1 || tr.Closed() != 1 {
				t.Errorf("%s at %d: %d commands, closed %d times", name, at, len(c.Log()), tr.Closed())
			}
		}
	}
}

func TestIdentifyRefusesBeforeTheCardHasPower(t *testing.T) {
	if _, err := mgmtapp.Identify(nil, mgmtapp.Options{}); !errors.Is(err, mgmtapp.ErrNoTransport) {
		t.Error(err)
	}
	c := mgmtcardtest.New(mgmtcardtest.Options{})
	tr := c.Transport()
	if _, err := mgmtapp.Identify(tr, mgmtapp.Options{Budget: openpgpapp.MaxBudget + 1}); !errors.Is(err, mgmtapp.ErrBadOptions) {
		t.Error(err)
	}
	if len(c.Log()) != 0 || c.Powered() || tr.PoweredOff() != 0 || tr.Closed() != 1 {
		t.Errorf("%d commands, closed %d times", len(c.Log()), tr.Closed())
	}
}

// A reader that cannot be given back is no success: the caller would believe that the card is free.
func TestIdentifySaysThatTheCardIsNotFree(t *testing.T) {
	fault := errors.New("a fault of the release")
	if got, err := mgmtapp.Identify(stuck{mgmtcardtest.New(mgmtcardtest.Options{}).Transport(), fault}, mgmtapp.Options{}); !errors.Is(err, fault) || got != (mgmtapp.Identity{}) {
		t.Errorf("%+v, %v", got, err)
	}
}

type stuck struct {
	mgmtapp.Transport
	fault error
}

func (s stuck) Close() error { return errors.Join(s.Transport.Close(), s.fault) }
