package rootcard

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"testing"
)

func TestCheckAttestationOfTheKeyInTheSlot(t *testing.T) {
	b := newBench(t, ready())
	c := b.open(JobBirth)
	if err := c.CheckAttestation(ctx, []byte("x")); err == nil {
		t.Error("an empty slot has an attestation")
	}
	born := b.born()
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	c = b.open(JobBirth)
	if err := c.CheckAttestation(ctx, born.SPKI); err != nil {
		t.Errorf("the key that was born: %v", err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&other.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.CheckAttestation(ctx, spki); !errors.Is(err, ErrNotAccepted) {
		t.Errorf("another key than the attested one: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := b.open(JobSign).CheckAttestation(ctx, born.SPKI); !errors.Is(err, ErrJob) {
		t.Errorf("for a signature: %v", err)
	}
}
