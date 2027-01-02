//go:build linux && !android && (amd64 || arm64)

package usbreader

import (
	"errors"
	"slices"
	"testing"

	"atoom.id/key/usbccid/usbccidtest"

	"ritueel.id/ritueel/internal/smartcard/mgmtcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// The session of a reset runs over the real CCID reader and a simulated device. The device is opened once for both
// applications, and the card in the other port gets nothing.
func TestOpenForReset(t *testing.T) {
	m := newMachine(t)
	beside := mgmtcardtest.New(mgmtcardtest.Options{Serial: 42})
	p := m.plug(chosenPort, openpgpcardtest.Options{Serial: "00000042", Resettable: true, Beside: beside}, usbccidtest.Spec{})
	m.plug(otherPort, openpgpcardtest.Options{Serial: "00000043", Resettable: true, Beside: mgmtcardtest.New(mgmtcardtest.Options{Serial: 43})}, usbccidtest.Spec{})

	if _, _, err := m.system().openForReset(Choice{Port: chosenPort, Serial: "43"}, openpgpapp.Options{}); !errors.Is(err, openpgpapp.ErrWrongSerial) || len(p.card.Log()) != 0 {
		t.Fatal(err)
	}
	m.opened = nil
	info, s, err := m.system().openForReset(Choice{Port: chosenPort, Serial: "42"}, openpgpapp.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if info.Serial != 42 || s.Identity().Serial != 42 || !slices.Equal(m.opened, []string{chosenPort}) {
		t.Errorf("%+v, opened %v", info, m.opened)
	}
	// While the session is open no other program gets the card.
	if _, err := m.open(chosenPort, "42", openpgpapp.Options{}); !errors.Is(err, ErrBusy) {
		t.Error(err)
	}
	p.card.SetTries(0, 0, 0)
	if err := s.Renew(); err != nil {
		t.Fatal(err)
	}
	if err := s.Reopen(); err != nil {
		t.Fatal(err)
	}
	if tries, err := s.PINTries(); err != nil || tries.User != 3 || tries.Admin != 3 {
		t.Errorf("%+v, %v", tries, err)
	}
	if err := s.Close(); err != nil || p.card.Powered() {
		t.Error(err)
	}
	m.untouched(otherPort)
}
