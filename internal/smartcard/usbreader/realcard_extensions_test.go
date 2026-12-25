//go:build realcard

package usbreader_test

import (
	"crypto/x509"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/usbreader"
)

// TestRealCardAttestationFields prints the vendor's extensions in the attestation of the keys that TestWritingRealCard
// left on the card, with each touch setting that can be undone. It WRITES the touch setting of its own keys and the certificates of the
// slots, and leaves the touch off. It needs the same variables as TestWritingRealCard, and no touch. The serial number is not printed:
// its bytes are replaced by the word "serial", in the decimal and in the binary form.
func TestRealCardAttestationFields(t *testing.T) {
	c := usbreader.Choice{Port: os.Getenv("RITUEEL_TEST_CARD_PORT"), Serial: os.Getenv("RITUEEL_TEST_CARD_SERIAL")}
	if c.Port == "" || c.Serial == "" || os.Getenv("RITUEEL_TEST_CARD_ALLOW_WRITES") != "yes" {
		t.Fatal("RITUEEL_TEST_CARD_PORT, RITUEEL_TEST_CARD_SERIAL and RITUEEL_TEST_CARD_ALLOW_WRITES=yes are required")
	}
	s, err := usbreader.Open(c, openpgpapp.Options{})
	if err != nil {
		t.Fatalf("the card was not opened (wrong serial number: %v)", errors.Is(err, openpgpapp.ErrWrongSerial))
	}
	defer func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	}()
	tries, err := s.PINTries()
	if err != nil || tries.User != 3 || tries.Admin != 3 {
		t.Fatalf("not all tries are left (%+v, %v): nothing was sent", tries, err)
	}
	for i, k := range occupied(t, s) {
		if k == nil || *k != testFingerprints[i] {
			t.Fatalf("the %s slot holds no key of TestWritingRealCard: nothing was written", testSlots[i])
		}
	}
	userPIN, adminPIN := apdu.NewSecret([]byte("123456")), apdu.NewSecret([]byte("12345678"))
	defer userPIN.Wipe()
	defer adminPIN.Wipe()
	for ref, pin := range map[openpgpapp.PINRef]apdu.Secret{openpgpapp.PINSignature: userPIN, openpgpapp.PINAdmin: adminPIN} {
		if err := s.VerifyPIN(ref, pin, openpgpapp.PINOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	for _, touch := range []openpgpapp.TouchSetting{openpgpapp.TouchOn, openpgpapp.TouchCached, openpgpapp.TouchOff} {
		for _, slot := range testSlots {
			if err := s.SetTouch(slot, touch, openpgpapp.TouchOptions{}); err != nil {
				t.Fatalf("%s: %v", slot, err)
			}
			a, err := s.Attest(slot)
			if err != nil {
				t.Fatalf("%s: %v", slot, err)
			}
			for what, der := range map[string][]byte{"key": a.Key, "card": a.Card} {
				if what == "card" && (slot != openpgpapp.SlotSignature || touch != openpgpapp.TouchOff) {
					continue
				}
				printFields(t, c.Serial, slot.String()+", touch "+touch.String()+", "+what, der)
			}
		}
	}
}

func printFields(t *testing.T, serial, what string, der []byte) {
	t.Helper()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	hide := func(text string) string { return strings.ReplaceAll(text, strings.TrimLeft(serial, "0"), "serial") }
	t.Logf("%s: subject %q, issuer %q, from %s to %s", what, hide(cert.Subject.String()), hide(cert.Issuer.String()),
		cert.NotBefore.Format("2006-01-02"), cert.NotAfter.Format("2006-01-02"))
	for _, e := range cert.Extensions {
		value := hex.EncodeToString(e.Value)
		value = strings.ReplaceAll(value, binarySerial(serial), "(serial)")
		value = strings.ReplaceAll(value, strings.TrimLeft(serial, "0"), "(serial, decimal digits)")
		t.Logf("%s: %s critical=%v %s", what, e.Id, e.Critical, value)
	}
}

// binarySerial is the serial number as a big-endian number, in hexadecimal.
func binarySerial(serial string) string {
	n := uint32(0)
	for _, d := range serial {
		n = n*10 + uint32(d-'0')
	}
	return hex.EncodeToString([]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
}
