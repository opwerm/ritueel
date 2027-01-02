package openpgpapp

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// The card's own certificate is read as it is, and the card gets no command that writes.
func TestTheCardCertificateIsRead(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{})
	s, err := Open(c.Transport(), 1, Options{ReadOnly: true}) // the model card has the number 1
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	got, err := s.CardCertificate()
	if err != nil || got.State != CertificateRead || !bytes.Equal(got.DER, c.AttestationCertificate()) {
		t.Errorf("state %v, %d bytes, %v", got.State, len(got.DER), err)
	}
}

// "None" is what the card says. Any other refusal is "not readable", and neither is taken for the other.
func TestACardCertificateThatIsNotThereOrNotSeen(t *testing.T) {
	for name, tc := range map[string]struct {
		step qaStep
		want CertificateState
	}{
		"referenced data not found": {qaSW(0x6A, 0x88), CertificateNone},
		"an empty object":           {qaOK(), CertificateNone},
		"wrong parameters":          {qaSW(0x6B, 0x00), CertificateNotReadable},
		"security not satisfied":    {qaSW(0x69, 0x82), CertificateNotReadable},
	} {
		s := qaSession(t, &qaTransport{script: []qaStep{tc.step}}, Options{ReadOnly: true}, nil)
		got, err := s.CardCertificate()
		if err != nil || got.State != tc.want || got.DER != nil {
			t.Errorf("%s: %v, %d bytes, %v", name, got.State, len(got.DER), err)
		}
	}
	// A lost exchange is an error and no state.
	s := qaSession(t, &qaTransport{}, Options{ReadOnly: true}, nil)
	if got, err := s.CardCertificate(); !errors.Is(err, ErrSessionDead) || got.State != CertificateNotReadable {
		t.Errorf("a lost exchange: %v, %v", got.State, err)
	}
	// A card of another maker is not asked for the vendor's object.
	q := &qaTransport{}
	s = qaSession(t, q, Options{ReadOnly: true}, nil)
	s.identity = Identity{Manufacturer: ManufacturerYubico + 1, Serial: 1}
	if got, err := s.CardCertificate(); err != nil || got.State != CertificateNotReadable || q.calls() != 0 {
		t.Errorf("another maker: %v, %v, %d commands", got.State, err, q.calls())
	}
}

// No row of the allowlist writes or deletes the key that attests (reference 81) or its certificate. The test
// walks the table, so that a new row of a kind that it does not know fails it.
func TestNoCodeWritesTheFactoryKey(t *testing.T) {
	// The tags of the attestation key: touch setting, attributes, fingerprint, CA fingerprint, time and
	// certificate.
	factory := []uint16{0x00D9, 0x00DA, 0x00DB, 0x00DC, 0x00DD, 0x00FC}
	for _, r := range allowlist {
		if !r.changes {
			continue
		}
		switch {
		case r.cla == 0x00 && r.ins == 0xDA: // PUT DATA: an empty write deletes, so no tag may be there
			for _, p := range r.params {
				if slices.Contains(factory, p) {
					t.Errorf("%s writes the object %04X", r.name, p)
				}
			}
		case r.cla == 0x00 && r.ins == 0x47: // generation: the three short templates only
			for _, d := range r.data.exact {
				if !slices.ContainsFunc([][]byte{crtSignature, crtDecryption, crtAuthentication}, func(c []byte) bool { return bytes.Equal(c, d) }) {
					t.Errorf("%s generates with another template", r.name)
				}
			}
			if r.data.exact == nil {
				t.Errorf("%s generates with any data", r.name)
			}
		case r.cla == 0x00 && r.ins == 0xDB: // import: the list of the decryption key only
			for _, s := range r.data.shapes {
				if !bytes.Equal(s.begins, loadX25519) {
					t.Errorf("%s imports another key", r.name)
				}
			}
			if r.data.shapes == nil {
				t.Errorf("%s imports any data", r.name)
			}
		case r.cla == 0x80 && r.ins == 0xFB: // attestation: by the factory key, of the three keys
			for _, p := range r.params {
				if !slices.Contains([]uint16{0x0100, 0x0200, 0x0300}, p) {
					t.Errorf("%s attests %04X", r.name, p)
				}
			}
		case r.cla == 0x00 && (r.ins == 0x20 || r.ins == 0x24 || r.ins == 0x2A): // PINs and the use of a key
		default:
			t.Errorf("%s changes the card and this test does not know its kind", r.name)
		}
	}
}
