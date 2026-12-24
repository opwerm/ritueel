//go:build realcard

package usbreader_test

import (
	"errors"
	"os"
	"testing"

	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/usbreader"
)

// The test that only reads a real card; realcard_writes_test.go holds the one that writes. It is built only
// with the tag realcard, and no recipe and no job of CI sets that tag. A person runs it by hand, on a dedicated test card and never on a card in daily use
// ("Hardware tokens and cloud keys" in docs/contributing/tools.md):
//
//	RITUEEL_TEST_CARD_PORT=<port> RITUEEL_TEST_CARD_SERIAL=<serial> \
//	  go test -tags realcard -count=1 -v -run TestRealCard ./internal/smartcard/usbreader
//
// Both variables are required, and there is no default: a missing one is a failure and nothing is opened. The
// session is read-only. The test prints no serial number and no fingerprint.
func TestRealCardReads(t *testing.T) {
	c := usbreader.Choice{Port: os.Getenv("RITUEEL_TEST_CARD_PORT"), Serial: os.Getenv("RITUEEL_TEST_CARD_SERIAL")}
	if c.Port == "" || c.Serial == "" {
		t.Fatal("RITUEEL_TEST_CARD_PORT and RITUEEL_TEST_CARD_SERIAL name the test card: both are required")
	}
	s, err := usbreader.Open(c, openpgpapp.Options{ReadOnly: true})
	if err != nil {
		// The text of an error of the opening can hold a serial number.
		t.Fatalf("the card was not opened (wrong serial number: %v)", errors.Is(err, openpgpapp.ErrWrongSerial))
	}
	defer func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	}()
	id := s.Identity()
	t.Logf("application %d.%d, manufacturer %04X", id.Major, id.Minor, id.Manufacturer)
	before, err := s.PINTries()
	if err != nil {
		t.Fatal(err)
	}
	firmware, err := s.Firmware()
	t.Logf("firmware %v (%v)", firmware, err)
	keys, err := s.KeySlots()
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		t.Logf("%s key: %s, fingerprint written: %v, time written: %v", k.Slot, k.Origin, k.HasFingerprint(), !k.Created.IsZero())
	}
	touch, err := s.TouchSettings()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("touch: %v", touch)
	after, err := s.PINTries()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("tries: %+v", after)
	if before != after {
		t.Errorf("the reads changed the counters: %+v, then %+v", before, after)
	}
}
