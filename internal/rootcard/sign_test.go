package rootcard

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"errors"
	"io"
	"testing"
	"time"

	"atoom.id/key/yubikey"
	"atoom.id/key/yubikey/yubikeytest"

	"ritueel.id/ritueel/internal/handoff/evidence/attesttest"
)

var digest = sha512.Sum384([]byte("made-up content"))

// signing opens an unlocked signer of a born key.
func signing(t *testing.T, b *bench, born Born, touched *int) (*Card, crypto.Signer) {
	t.Helper()
	c := b.open(JobSign)
	if err := c.Unlock(ctx, pin); err != nil {
		t.Fatal(err)
	}
	s, err := c.Signer(ctx, born.SPKI, func() { *touched++ })
	if err != nil {
		t.Fatal(err)
	}
	return c, s
}

func TestSign(t *testing.T) {
	b := newBench(t, ready())
	born := b.born()
	touched := 0
	c, s := signing(t, b, born, &touched)
	for range 2 {
		sig, err := s.Sign(nil, digest[:], crypto.SHA384)
		if err != nil {
			t.Fatal(err)
		}
		if !ecdsa.VerifyASN1(s.Public().(*ecdsa.PublicKey), digest[:], sig) {
			t.Fatal("the signature does not verify")
		}
	}
	short := sha256.Sum256([]byte("made-up content"))
	if _, err := s.Sign(nil, short[:], crypto.SHA256); !errors.Is(err, ErrDigest) {
		t.Error(err)
	}
	if _, err := s.Sign(nil, digest[:], nil); !errors.Is(err, ErrDigest) {
		t.Error(err)
	}
	if touched != 2 {
		t.Errorf("the callback ran %d times", touched)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sign(nil, digest[:], crypto.SHA384); !errors.Is(err, ErrEnded) || touched != 2 {
		t.Error("after Close:", err)
	}
	secretsKept(t, b)
}

func TestAFailedSignatureEndsTheSigner(t *testing.T) {
	for name, tc := range map[string]struct {
		waited time.Duration
		pull   bool
		want   error
	}{
		"no touch for ten seconds": {noTouchWait, false, ErrTouchOrPIN},
		"a sooner refusal":         {noTouchWait - time.Second, false, ErrSignRefused},
		"the card pulled":          {time.Second, true, nil},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t, ready())
			born := b.born()
			touched := 0
			_, s := signing(t, b, born, &touched)
			b.step = tc.waited
			if tc.pull {
				b.sim.PullBefore(yubikeytest.Point{Command: yubikeytest.Authenticate})
			} else {
				b.sim.NoTouch()
			}
			sig, err := s.Sign(nil, digest[:], crypto.SHA384)
			if sig != nil || err == nil {
				t.Fatal("signed")
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatal(err)
			}
			if tc.want == nil && (errors.Is(err, ErrTouchOrPIN) || errors.Is(err, ErrSignRefused)) {
				t.Fatal(err)
			}
			b.sim.Touch()
			b.sim.Insert()
			asked := b.received(yubikeytest.Authenticate)
			if _, err := s.Sign(nil, digest[:], crypto.SHA384); !errors.Is(err, ErrEnded) {
				t.Error(err)
			}
			if touched != 1 || b.received(yubikeytest.Authenticate) != asked {
				t.Error("the signature was tried again")
			}
		})
	}
}

// A context that has ended is seen before anybody is asked for a touch, and does not end the signer.
func TestNoTouchIsAskedForAfterTheContextEnded(t *testing.T) {
	b := newBench(t, ready())
	born := b.born()
	c := b.open(JobSign)
	if err := c.Unlock(ctx, pin); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	touched := 0
	s, err := c.Signer(cancelled, born.SPKI, func() { touched++ })
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	for range 2 {
		if _, err := s.Sign(nil, digest[:], crypto.SHA384); !errors.Is(err, context.Canceled) || errors.Is(err, ErrEnded) {
			t.Error(err)
		}
	}
	if touched != 0 {
		t.Errorf("the callback ran %d times", touched)
	}
}

// The person is not asked for a touch when the card would not be asked to sign.
func TestNoTouchIsAskedForWhenTheCardIsNotAsked(t *testing.T) {
	for name, tc := range map[string]struct {
		break_ func(b *bench)
		want   error
	}{
		"the PIN idle too long": {func(b *bench) { b.sim.Advance(24 * time.Hour) }, ErrLocked},
		"the card pulled":       {func(b *bench) { b.sim.PullBefore(yubikeytest.Point{Command: yubikeytest.Verify}) }, ErrLocked},
		"the PIN on its last try": {func(b *bench) {
			b.sim.Answer(yubikeytest.Point{Command: yubikeytest.Verify}, 0x63C1, false)
		}, ErrTriesLow},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t, ready())
			born := b.born()
			touched := 0
			_, s := signing(t, b, born, &touched)
			tc.break_(b)
			asked := b.received(yubikeytest.Authenticate)
			if _, err := s.Sign(nil, digest[:], crypto.SHA384); !errors.Is(err, tc.want) {
				t.Error(err)
			}
			if _, err := s.Sign(nil, digest[:], crypto.SHA384); !errors.Is(err, ErrEnded) {
				t.Error(err)
			}
			if touched != 0 || b.received(yubikeytest.Authenticate) != asked {
				t.Error("a touch was asked for, or the card was asked")
			}
		})
	}
}

// forged answers a signature that another key made.
type forged struct{ crypto.Signer }

func (forged) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return []byte("not a signature"), nil
}

func TestASignatureThatDoesNotVerify(t *testing.T) {
	b := newBench(t, ready())
	c := b.open(JobSign)
	if err := c.Unlock(ctx, pin); err != nil {
		t.Fatal(err)
	}
	s := &signer{ctx: ctx, card: c, inner: forged{}, pub: &attesttest.P384(t).PublicKey, touch: func() {}}
	if sig, err := s.Sign(nil, digest[:], crypto.SHA384); sig != nil || !errors.Is(err, ErrSignature) {
		t.Error(err)
	}
	if _, err := s.Sign(nil, digest[:], crypto.SHA384); !errors.Is(err, ErrEnded) {
		t.Error(err)
	}
}

func TestSignerRefuses(t *testing.T) {
	b := newBench(t, ready())
	born := b.born()
	c := b.open(JobSign)
	_, err := c.Signer(ctx, born.SPKI, func() {})
	wantError(t, err, ErrLocked, Unchanged, false, -1)
	if err := c.Unlock(ctx, pin); err != nil {
		t.Fatal(err)
	}
	_, err = c.Signer(ctx, born.SPKI, nil)
	wantError(t, err, ErrOptions, Unchanged, false, -1)
	other, err := x509.MarshalPKIXPublicKey(attesttest.P384(t).Public())
	if err != nil {
		t.Fatal(err)
	}
	for _, spki := range [][]byte{other, nil} {
		_, err = c.Signer(ctx, spki, func() {})
		wantError(t, err, ErrOtherKey, Unchanged, false, -1)
	}
}

func TestUnlock(t *testing.T) {
	b := newBench(t, ready())
	c := b.open(JobSign)
	asked := b.received(yubikeytest.Verify)
	wantError(t, c.Unlock(ctx, []byte("123456")), ErrFactoryPIN, Unchanged, false, -1)
	if b.sim.State().PIN.TriesLeft != 3 || b.received(yubikeytest.Verify) != asked {
		t.Error("the factory PIN was sent")
	}
	wantError(t, c.Unlock(ctx, []byte("000000")), yubikey.ErrCardWrongSecret, Unchanged, true, 2)
	wantError(t, c.Unlock(ctx, pin), ErrTriesLow, Unchanged, false, 2)

	// With the floor held elsewhere the value itself is still not sent again.
	b = newBench(t, ready())
	c = b.open(JobSign)
	b.sim.PullAfter(yubikeytest.Point{Command: yubikeytest.Verify, N: 2})
	err := c.Unlock(ctx, pin)
	if err == nil {
		t.Fatal("unlocked a pulled card")
	}
	b.sim.Insert()
	if !c.wasSent(kindPIN, pin) {
		t.Fatalf("the PIN is not remembered: %v", err)
	}
	wantError(t, c.Unlock(ctx, pin), ErrSentBefore, Unchanged, false, -1)
}

func TestNoPINIsSentWithFewerThanThreeTries(t *testing.T) {
	for _, left := range []int{1, 2} {
		b := newBench(t, ready())
		u := b.raw().Unlocker()
		for range 3 - left {
			if err := u.Unlock(ctx, []byte("000000"), yubikey.PINHoldOperation); !errors.Is(err, yubikey.ErrCardWrongSecret) {
				t.Fatal(err)
			}
		}
		c := b.open(JobSign)
		wantError(t, c.Unlock(ctx, pin), ErrTriesLow, Unchanged, false, left)
		if b.sim.State().PIN.TriesLeft != left {
			t.Error("a PIN was sent")
		}
	}
}
