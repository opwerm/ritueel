package rootcardtest_test

import (
	"context"
	"crypto"
	"errors"
	"testing"

	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
)

var (
	ctx = context.Background()
	key = []byte("old management key 24 by")
)

func ready() rootcardtest.Options {
	return rootcardtest.Options{PIN: "246813", PUK: "13572468", ManagementKey: key, ManagementKeyTouch: true}
}

// A birth and a signature, with ritueel's own check of the attestation.
func TestABirthAndASignature(t *testing.T) {
	sim := rootcardtest.New(t, ready())
	c := sim.Open(rootcard.JobBirth)
	born, out, err := c.MakeKey(ctx, key)
	if err != nil || out != rootcard.Changed || born.Evidence == nil {
		t.Fatal(out, err)
	}
	c = sim.Open(rootcard.JobSign)
	if err := c.Unlock(ctx, []byte("246813")); err != nil {
		t.Fatal(err)
	}
	s, err := c.Signer(ctx, born.SPKI, func() {})
	if err != nil {
		t.Fatal(err)
	}
	// A missed touch reads as one, as at a real card.
	sim.NoTouch()
	if _, err := s.Sign(nil, make([]byte, 48), crypto.SHA384); !errors.Is(err, rootcard.ErrTouchOrPIN) {
		t.Fatal(err)
	}
}

// A purpose that the caller sets is the one that the driver over the card serves.
func TestABirthOfAnotherPurpose(t *testing.T) {
	sim := rootcardtest.New(t, ready())
	for name, slot := range map[string]string{"x509-root": "82", "backup-recovery": "85"} {
		o := sim.Options(rootcard.JobBirth)
		o.Purpose = name
		c, err := rootcard.Open(ctx, o)
		if err != nil {
			t.Fatal(err)
		}
		born, out, err := c.MakeKey(ctx, key)
		if err != nil || out != rootcard.Changed || born.Slot != slot {
			t.Fatal(name, born.Slot, out, err)
		}
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestACutConnection(t *testing.T) {
	sim := rootcardtest.New(t, ready())
	c := sim.Open(rootcard.JobBirth)
	sim.PullAfter(rootcardtest.Point{Command: rootcardtest.GenerateKey})
	if _, out, err := c.MakeKey(ctx, key); err == nil || out != rootcard.Unknown {
		t.Fatal(out, err)
	}
	if _, err := rootcard.Open(ctx, sim.Options(rootcard.JobBirth)); !errors.Is(err, rootcard.ErrNoCard) {
		t.Fatalf("a card that is out: %v", err)
	}
	sim.Insert()
	sim.Open(rootcard.JobBirth)
}
