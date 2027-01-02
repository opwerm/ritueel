package mgmtapp_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/mgmtcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// both is one card with the two applications.
func both(m mgmtcardtest.Options, o openpgpcardtest.Options) (*openpgpcardtest.Card, *mgmtcardtest.Card) {
	beside := mgmtcardtest.New(m)
	o.Beside, o.Resettable = beside, true
	return openpgpcardtest.New(o), beside
}

func TestOpenForReset(t *testing.T) {
	c, beside := both(mgmtcardtest.Options{Locked: true, ResetBlocked: 8}, openpgpcardtest.Options{})
	tr := c.Transport()
	info, s, err := mgmtapp.OpenForReset(tr, 1, openpgpapp.Options{})
	if err != nil {
		t.Fatal(err)
	}
	// What forbids a reset is told, and not judged here.
	if info.Serial != 1 || !info.Locked || info.ResetBlocked != 8 || s.Off() || s.Identity().Serial != 1 {
		t.Errorf("%+v", info)
	}
	if got := sent(beside); len(got) != 2 || got[0] != selectHex || got[1] != readHex {
		t.Errorf("the management application got %v", got)
	}
	if tr.Closed() != 0 || !c.Powered() {
		t.Error("the reader was given back between the two applications")
	}
	if err := s.Close(); err != nil || tr.Closed() != 1 || c.Powered() {
		t.Errorf("%v, closed %d, powered %v", err, tr.Closed(), c.Powered())
	}
}

var errPowerStays = errors.New("the power stays on")

// powered is a reader that cannot take the power from the card.
type powered struct{ *openpgpcardtest.Transport }

func (*powered) PowerOff(time.Duration) error { return errPowerStays }

// No text of a wrong serial number shows a number, whichever function gives it.
func TestNoSerialNumberInAnError(t *testing.T) {
	c, _ := both(mgmtcardtest.Options{Serial: 7654321}, openpgpcardtest.Options{Serial: "07654321"})
	_, _, e1 := mgmtapp.OpenForReset(c.Transport(), 1234567, openpgpapp.Options{})
	_, e2 := mgmtapp.Open(c.Transport(), 1234567, mgmtapp.Options{})
	e3 := mgmtapp.CheckOTPOff(mgmtapp.Info{Serial: 7654321}, mgmtapp.Info{Serial: 1234567})
	for _, err := range []error{e1, e2, e3} {
		if !errors.Is(err, openpgpapp.ErrWrongSerial) || strings.ContainsAny(err.Error(), "0123456789") {
			t.Error(err)
		}
	}
}

func TestOpenForResetRefuses(t *testing.T) {
	withoutGPG := mgmtcardtest.Supported &^ uint16(mgmtapp.AppOpenPGP)
	for name, tc := range map[string]struct {
		m     mgmtcardtest.Options
		o     openpgpcardtest.Options
		want  openpgpapp.Serial
		err   error
		known bool // the device information is returned
	}{
		"another card":                   {want: 2, err: openpgpapp.ErrWrongSerial},
		"no card named":                  {want: 0, err: openpgpapp.ErrBadSerial},
		"no serial number":               {m: mgmtcardtest.Options{NoSerial: true}, want: 1, err: openpgpapp.ErrWrongSerial},
		"the GPG part is switched off":   {m: mgmtcardtest.Options{USB: &withoutGPG}, want: 1, err: mgmtapp.ErrNoOpenPGP, known: true},
		"the GPG part says another card": {o: openpgpcardtest.Options{Serial: "00000002"}, want: 1, err: openpgpapp.ErrWrongSerial, known: true},
	} {
		c, _ := both(tc.m, tc.o)
		tr := c.Transport()
		info, s, err := mgmtapp.OpenForReset(tr, tc.want, openpgpapp.Options{})
		if s != nil || err == nil || (!errors.Is(err, tc.err) && name != "no serial number") {
			t.Errorf("%s: %v", name, err)
		}
		if (info.Serial == 1) != tc.known || tr.Closed() != 1 || c.Powered() {
			t.Errorf("%s: %+v, closed %d, powered %v", name, info, tr.Closed(), c.Powered())
		}
		for _, l := range c.Log() {
			if l.INS != 0xA4 && l.INS != 0xCA && l.INS != 0xC0 && l.INS != 0xF1 {
				t.Errorf("%s: the card got %s", name, l)
			}
		}
	}
	// The card keeps its power after the first application: the work ends there, and the GPG part gets nothing.
	stays, _ := both(mgmtcardtest.Options{}, openpgpcardtest.Options{})
	on := &powered{Transport: stays.Transport()}
	if info, s, err := mgmtapp.OpenForReset(on, 1, openpgpapp.Options{}); !errors.Is(err, errPowerStays) || s != nil || info.Serial != 1 || on.Closed() != 1 || len(stays.Log()) != 0 {
		t.Errorf("%v, closed %d, the GPG part got %v", err, on.Closed(), stays.Log())
	}
	if _, _, err := mgmtapp.OpenForReset(nil, 1, openpgpapp.Options{}); !errors.Is(err, mgmtapp.ErrNoTransport) {
		t.Error(err)
	}
	// Another program holds the card: nothing reaches it.
	c, beside := both(mgmtcardtest.Options{}, openpgpcardtest.Options{})
	defer c.Occupy()()
	tr := c.Transport()
	if _, _, err := mgmtapp.OpenForReset(tr, 1, openpgpapp.Options{}); !errors.Is(err, openpgpcardtest.ErrOccupied) || tr.Closed() != 1 || len(c.Log())+len(beside.Log()) != 0 {
		t.Error(err)
	}
}
