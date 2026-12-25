//go:build linux && !android && (amd64 || arm64)

package usbreader

import (
	"errors"
	"testing"

	"atoom.id/key/usbccid/usbccidtest"

	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/mgmtcardtest"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

var _ usbccidtest.Card = (*mgmtcardtest.Card)(nil)

// The session of the management application runs over the real CCID reader and a simulated device.
func TestOpenManagement(t *testing.T) {
	m := newMachine(t)
	m.write(chosenPort, "0b")
	card := mgmtcardtest.New(mgmtcardtest.Options{Serial: 12345678})
	m.plugs[chosenPort] = &plug{dev: usbccidtest.NewDevice(m.clock, card, usbccidtest.Spec{})}

	if _, err := m.system().openManagement(Choice{Port: chosenPort, Serial: "2"}, mgmtapp.Options{}); !errors.Is(err, openpgpapp.ErrWrongSerial) {
		t.Fatal(err)
	}
	s, err := m.system().openManagement(Choice{Port: chosenPort, Serial: "12345678"}, mgmtapp.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if outcome, err := s.SwitchOTPOff(); outcome != mgmtapp.ChangedRestarting || err != nil {
		t.Fatal(outcome, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if usb, nfc := card.Enabled(); usb&1 != 0 || nfc&1 != 0 {
		t.Errorf("the card has %04X and %04X", usb, nfc)
	}
}
