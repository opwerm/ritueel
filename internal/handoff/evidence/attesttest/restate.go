package attesttest

import (
	"crypto/x509"
	"testing"
)

// Restate signs with the maker what another slot certificate states: its subject, the values of the extensions .3,
// .7, .8 and .9, and its public key. claim, when it is not nil, changes them before the certificate is signed.
func (m *Maker) Restate(t testing.TB, leaf []byte, claim func(*Slot)) (restated, token []byte) {
	t.Helper()
	c, err := x509.ParseCertificate(leaf)
	if err != nil {
		t.Fatalf("attesttest: the certificate to restate does not parse: %v", err)
	}
	s := Slot{Subject: c.Subject.CommonName}
	for _, e := range c.Extensions {
		switch {
		case e.Id.Equal(extensionOIDs[ExtFirmware]):
			s.Firmware = e.Value
		case e.Id.Equal(extensionOIDs[ExtSerial]):
			s.Serial = e.Value
		case e.Id.Equal(extensionOIDs[ExtPolicy]):
			s.Policy = e.Value
		case e.Id.Equal(extensionOIDs[ExtForm]):
			s.Form = e.Value
		}
	}
	if claim != nil {
		claim(&s)
	}
	return m.PIVChain(t, c.PublicKey, s)
}
