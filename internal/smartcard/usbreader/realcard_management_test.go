//go:build realcard

package usbreader_test

import (
	"errors"
	"os"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/usbreader"
)

// Tests of the management application on a real card. They are built only with the tag realcard, and a person
// runs them by hand on a dedicated test card, never on a card in daily use:
//
//	RITUEEL_TEST_CARD_PORT=<port> RITUEEL_TEST_CARD_SERIAL=<serial> \
//	  go test -tags realcard -count=1 -v -run TestRealCardManagement ./internal/smartcard/usbreader
//
// The second test changes the card: it switches OTP off. It runs only with RITUEEL_TEST_CARD_SWITCH_OTP=yes
// too. The tests print no serial number.
func managementChoice(t *testing.T) usbreader.Choice {
	t.Helper()
	c := usbreader.Choice{Port: os.Getenv("RITUEEL_TEST_CARD_PORT"), Serial: os.Getenv("RITUEEL_TEST_CARD_SERIAL")}
	if c.Port == "" || c.Serial == "" {
		t.Fatal("RITUEEL_TEST_CARD_PORT and RITUEEL_TEST_CARD_SERIAL name the test card: both are required")
	}
	return c
}

func openManagement(t *testing.T, c usbreader.Choice, o mgmtapp.Options) (*mgmtapp.Session, mgmtapp.Info) {
	t.Helper()
	s, err := usbreader.OpenManagement(c, o)
	if err != nil {
		// The text of an error of the opening can hold a serial number.
		t.Fatalf("the card was not opened (wrong serial number: %v, unexpected data: %v)",
			errors.Is(err, openpgpapp.ErrWrongSerial), errors.Is(err, mgmtapp.ErrUnexpectedData))
	}
	i := s.Opened()
	shown := i
	shown.Serial = 0
	t.Logf("%+v", shown)
	return s, i
}

func TestRealCardManagementReads(t *testing.T) {
	s, _ := openManagement(t, managementChoice(t), mgmtapp.Options{ReadOnly: true})
	if err := s.Close(); err != nil {
		t.Error(err)
	}
}

func TestRealCardManagementSwitchesOTPOff(t *testing.T) {
	if os.Getenv("RITUEEL_TEST_CARD_SWITCH_OTP") != "yes" {
		t.Skip("this test changes the card: set RITUEEL_TEST_CARD_SWITCH_OTP=yes to run it")
	}
	c := managementChoice(t)
	s, before := openManagement(t, c, mgmtapp.Options{})
	outcome, err := s.SwitchOTPOff()
	t.Logf("outcome: %s (%v)", outcome, err)
	if err := s.Close(); err != nil {
		t.Logf("close: %v", err)
	}
	if outcome == mgmtapp.Unchanged {
		t.FailNow()
	}
	// A card that restarts is away for a moment.
	for range 20 {
		time.Sleep(time.Second)
		again, err := usbreader.OpenManagement(c, mgmtapp.Options{ReadOnly: true})
		if err != nil {
			continue
		}
		after := again.Opened()
		if err := mgmtapp.CheckOTPOff(before, after); err != nil {
			t.Error(err)
		}
		if err := again.Close(); err != nil {
			t.Error(err)
		}
		return
	}
	t.Fatal("the card did not come back")
}
