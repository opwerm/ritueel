package rootcard

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"atoom.id/key/yubikey"
	"atoom.id/key/yubikey/yubikeytest"

	"ritueel.id/ritueel/internal/handoff/evidence/attesttest"
)

// recovery opens the backup recovery key of a row and makes it.
func (b *bench) recovery(row int) (*Card, Born) {
	b.t.Helper()
	c := b.openFor(row, "backup-recovery", JobBirth)
	born, _, err := c.MakeKey(ctx, oldKey)
	if err != nil {
		b.t.Fatal(err)
	}
	return c, born
}

// secretsSeen records the two secrets of each proof: the slices themselves, and a copy of the card's.
type secretsSeen struct {
	card, software []byte
	value          []byte
}

func (b *bench) watch(change func(card []byte)) *secretsSeen {
	seen := &secretsSeen{}
	b.edit = func(o *Options) {
		o.Row, o.Purpose = 3, "backup-recovery"
		o.agreed = func(card, software []byte) {
			seen.card, seen.software, seen.value = card, software, slices.Clone(card)
			if change != nil {
				change(card)
			}
		}
	}
	return seen
}

// noSecret holds every print of the values to hold neither the PIN nor the shared secret.
func noSecret(t *testing.T, secret []byte, values ...any) {
	t.Helper()
	// A slice of bytes as fmt writes it: decimal numbers, and hexadecimal ones for %#v.
	listed := func(b []byte) []string {
		inner := func(verb string, open, end string) string {
			return strings.TrimSuffix(strings.TrimPrefix(fmt.Sprintf(verb, any(b)), open), end)
		}
		return []string{inner("%v", "[", "]"), inner("%#v", "[]byte{", "}")}
	}
	forms := append(listed(pin), string(pin), fmt.Sprintf("%x", pin))
	if len(secret) > 0 {
		forms = append(forms, string(secret), fmt.Sprintf("%x", secret), fmt.Sprintf("%X", secret))
		forms = append(forms, listed(secret[:8])...)
	}
	for _, v := range values {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			text := fmt.Sprintf(verb, v)
			for _, form := range forms {
				if strings.Contains(text, form) {
					t.Errorf("%s of %T holds a secret", verb, v)
				}
			}
		}
	}
}

func allZero(b []byte) bool { return len(b) > 0 && bytes.Count(b, []byte{0}) == len(b) }

// A proof that the caller makes counts only when it asked the card and returned no error.
func TestAProofOfTheCallerThatDoesNotProve(t *testing.T) {
	own := errors.New("the answer does not open")
	for name, use := range map[string]func(ecdh.KeyExchanger) error{
		"the card is not asked": func(ecdh.KeyExchanger) error { return nil },
		"an error of its own":   func(ecdh.KeyExchanger) error { return own },
	} {
		b := newBench(t, ready())
		c, _ := b.recovery(3)
		got, err := c.ProveAgreementBy(ctx, pin, func() { t.Error(name, "a touch was asked for") }, use)
		if !errors.Is(err, ErrAgreement) || got.PublicKey != nil {
			t.Error(name, err)
		}
		if name == "an error of its own" && !errors.Is(err, own) {
			t.Error(name, "the cause is lost:", err)
		}
	}
}

func TestProveAgreement(t *testing.T) {
	b := newBench(t, ready())
	for _, row := range []int{2, 3, 4, 5, 6} {
		var seen *secretsSeen
		var card, software []byte
		b.edit = func(o *Options) {
			o.Row, o.Purpose = row, "backup-recovery"
			o.agreed = func(c, s []byte) { card, software, seen = c, s, &secretsSeen{value: slices.Clone(c)} }
		}
		c := b.open(JobBirth)
		born, _, err := c.MakeKey(ctx, oldKey)
		if err != nil {
			t.Fatal(row, err)
		}
		uses, verifies := b.received(yubikeytest.Authenticate), b.received(yubikeytest.Verify)
		touched := 0
		got, err := c.ProveAgreement(ctx, pin, func() {
			touched++
			// Before the touch, the card was not asked to agree.
			if b.received(yubikeytest.Authenticate) != uses {
				t.Error("the card was asked before the touch was announced")
			}
		})
		if err != nil {
			t.Fatal(row, err)
		}
		if touched != 1 || b.received(yubikeytest.Authenticate) != uses+1 {
			t.Errorf("row %d: %d touches, %d uses of the key", row, touched, b.received(yubikeytest.Authenticate)-uses)
		}
		// The readings of the counter, the ends of the verification and, twice, the PIN: the driver checks it at the
		// unlock and sends it again before the operation. Another PIN sent would change this number.
		if n := b.received(yubikeytest.Verify) - verifies; n != 8 {
			t.Errorf("row %d: %d VERIFY commands", row, n)
		}
		if st, err := c.svc.Unlocker().Status(ctx); err != nil || !st.Locked || st.TriesLeft != 3 {
			t.Error(row, "the PIN is held, or a try is spent:", st, err)
		}
		if !allZero(card) || !allZero(software) || allZero(seen.value) {
			t.Error(row, "a shared secret is kept")
		}
		spki, err := ReadRecoveryPublicKey(got.PublicKey)
		if err != nil || !bytes.Equal(spki, born.SPKI) || !bytes.Equal(got.SPKI, born.SPKI) || got.Slot != born.Slot {
			t.Error(row, err, got.Slot, born.Slot)
		}
		noSecret(t, seen.value, got, &got, c, *c)

		// Proven once: no second PIN and no second agreement, and the key is not called unproven.
		verifies = b.received(yubikeytest.Verify)
		again, err := c.ProveAgreement(ctx, pin, func() { touched++ })
		if !errors.Is(err, ErrEnded) || errors.Is(err, ErrNotProven) || again.PublicKey != nil || touched != 1 ||
			b.received(yubikeytest.Verify) != verifies {
			t.Error(row, "a second proof:", err)
		}
	}
	secretsKept(t, b)
}

func TestAFailedProof(t *testing.T) {
	for name, tc := range map[string]struct {
		pin     []byte
		before  func(t *testing.T, b *bench, c *Card) // after the birth of the key
		touch   func(b *bench)                        // while the person is asked to touch
		change  func(card []byte)
		want    error
		touched int
		uses    int // commands of the agreement that reached the card
		spent   bool
		left    int // tries of the PIN after it
	}{
		"a wrong PIN":     {pin: wrong, want: yubikey.ErrCardWrongSecret, spent: true, left: 2},
		"the factory PIN": {pin: []byte("123456"), want: ErrFactoryPIN, left: 3},
		"a PIN of five":   {pin: []byte("13579"), left: 3},
		"two tries left": {before: func(t *testing.T, _ *bench, c *Card) { spendPIN(t, c, 1) },
			want: ErrTriesLow, left: 2},
		"the last try": {before: func(t *testing.T, _ *bench, c *Card) { spendPIN(t, c, 2) },
			want: ErrTriesLow, left: 1},
		"the card pulled before": {before: func(_ *testing.T, b *bench, _ *Card) {
			b.sim.PullBefore(yubikeytest.Point{})
		}, left: 3},
		"the card pulled at the PIN": {before: func(_ *testing.T, b *bench, _ *Card) {
			b.sim.PullBefore(yubikeytest.Point{Command: yubikeytest.Verify})
		}, left: 3},
		"the card pulled before the agreement": {touch: func(b *bench) {
			b.sim.PullBefore(yubikeytest.Point{Command: yubikeytest.Authenticate})
		}, touched: 1, left: 3},
		"the card pulled during the agreement": {touch: func(b *bench) {
			b.sim.PullAfter(yubikeytest.Point{Command: yubikeytest.Authenticate})
		}, touched: 1, uses: 1, left: 3},
		"no touch": {touch: func(b *bench) { b.step = noTouchWait; b.sim.NoTouch() },
			want: ErrTouchOrPIN, touched: 1, uses: 1, left: 3},
		"a sooner refusal": {touch: func(b *bench) { b.sim.NoTouch() },
			want: ErrAgreeRefused, touched: 1, uses: 1, left: 3},
		"another result": {change: func(card []byte) { card[len(card)-1] ^= 1 },
			want: ErrAgreement, touched: 1, uses: 1, left: 3},
		"no result": {change: func(card []byte) { clear(card) },
			want: ErrAgreement, touched: 1, uses: 1, left: 3},
		"another key in the slot": {before: func(t *testing.T, _ *bench, c *Card) {
			if err := c.setup.DeleteKey(ctx, c.Slot(), c.born, oldKey); err != nil {
				t.Fatal(err)
			}
			if _, err := c.setup.MakeKey(ctx, "backup-recovery", oldKey); err != nil {
				t.Fatal(err)
			}
		}, want: ErrOtherKey, left: 3},
		"no key in the slot": {before: func(t *testing.T, _ *bench, c *Card) {
			if err := c.setup.DeleteKey(ctx, c.Slot(), c.born, oldKey); err != nil {
				t.Fatal(err)
			}
		}, want: ErrOtherKey, left: 3},
		"a closed card": {before: func(_ *testing.T, _ *bench, c *Card) { _ = c.Close() }, want: ErrEnded, left: 3},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t, ready())
			seen := b.watch(tc.change)
			c := b.open(JobBirth)
			born, _, err := c.MakeKey(ctx, oldKey)
			if err != nil {
				t.Fatal(err)
			}
			if tc.pin == nil {
				tc.pin = pin
			}
			if tc.before != nil {
				tc.before(t, b, c)
			}
			uses, touched := b.received(yubikeytest.Authenticate), 0
			got, err := c.ProveAgreement(ctx, tc.pin, func() {
				touched++
				if tc.touch != nil {
					tc.touch(b)
				}
			})
			if !errors.Is(err, ErrNotProven) || (tc.want != nil && !errors.Is(err, tc.want)) {
				t.Fatal(err)
			}
			var e *Error
			if !errors.As(err, &e) || e.Outcome != Unchanged || e.TryMayBeSpent != tc.spent {
				t.Error(err)
			}
			// The caller can name the key for its delete, and has nothing to publish.
			if got.PublicKey != nil || got.Slot != "89" || !bytes.Equal(got.SPKI, born.SPKI) {
				t.Errorf("%+v", got)
			}
			if touched != tc.touched || b.received(yubikeytest.Authenticate)-uses != tc.uses {
				t.Errorf("%d touches, %d uses of the key", touched, b.received(yubikeytest.Authenticate)-uses)
			}
			if left := b.sim.State().PIN.TriesLeft; left != tc.left {
				t.Errorf("%d tries left", left)
			}
			if seen.card != nil && (!allZero(seen.card) || !allZero(seen.software)) {
				t.Error("a shared secret is kept")
			}
			noSecret(t, seen.value, err, e, *e, got, c)
		})
	}
}

// spendPIN gives the card n wrong PINs, behind the back of package rootcard.
func spendPIN(t *testing.T, c *Card, n int) {
	t.Helper()
	for range n {
		if err := c.svc.Unlocker().Unlock(ctx, wrong, yubikey.PINHoldOperation); !errors.Is(err, yubikey.ErrCardWrongSecret) {
			t.Fatal(err)
		}
	}
}

// After the PIN was sent, nothing of the proof is sent again, also with another PIN and a card that is back.
func TestAProofIsNotRepeated(t *testing.T) {
	for name, tc := range map[string]func(b *bench){
		"a missed touch":    func(b *bench) { b.step = noTouchWait; b.sim.NoTouch() },
		"an unclear answer": func(b *bench) { b.sim.PullAfter(yubikeytest.Point{Command: yubikeytest.Authenticate}) },
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t, ready())
			c, born := b.recovery(3)
			if _, err := c.ProveAgreement(ctx, pin, func() { tc(b) }); !errors.Is(err, ErrNotProven) {
				t.Fatal(err)
			}
			b.sim.Touch()
			b.sim.Insert()
			verifies, uses := b.received(yubikeytest.Verify), b.received(yubikeytest.Authenticate)
			for _, p := range [][]byte{pin, []byte("864209")} {
				got, err := c.ProveAgreement(ctx, p, func() { t.Error("a touch was asked for") })
				if !errors.Is(err, ErrEnded) || !errors.Is(err, ErrNotProven) || got.PublicKey != nil || !bytes.Equal(got.SPKI, born.SPKI) {
					t.Error(err)
				}
			}
			if b.received(yubikeytest.Verify) != verifies || b.received(yubikeytest.Authenticate) != uses {
				t.Error("the card was asked again")
			}
		})
	}
}

// A ceremony that was stopped before the proof has a key that is not proven.
func TestAStoppedProof(t *testing.T) {
	b := newBench(t, ready())
	c, born := b.recovery(3)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	verifies := b.received(yubikeytest.Verify)
	// Many times: the driver takes or refuses an ended context by chance.
	for range 64 {
		got, err := c.ProveAgreement(cancelled, pin, func() { t.Error("a touch was asked for") })
		if !errors.Is(err, context.Canceled) || !errors.Is(err, ErrNotProven) || got.PublicKey != nil ||
			!bytes.Equal(got.SPKI, born.SPKI) || b.received(yubikeytest.Verify) != verifies {
			t.Fatal(err)
		}
	}
	// Nothing was sent, so the proof is still open.
	if _, err := c.ProveAgreement(ctx, pin, nil); !errors.Is(err, ErrOptions) || !errors.Is(err, ErrNotProven) {
		t.Error(err)
	}
	if _, err := c.ProveAgreement(ctx, pin, func() {}); err != nil {
		t.Error(err)
	}
}

// The context ends inside touch, so no operation follows the PIN: the driver is told to forget it.
func TestAStopAtTheTouchLeavesNoPIN(t *testing.T) {
	b := newBench(t, ready())
	c, _ := b.recovery(3)
	stopped, cancel := context.WithCancel(ctx)
	defer cancel()
	if _, err := c.ProveAgreement(stopped, pin, cancel); !errors.Is(err, ErrNotProven) {
		t.Fatal(err)
	}
	if st, err := c.svc.Unlocker().Status(ctx); err != nil || !st.Locked {
		t.Error("the PIN is held:", st, err)
	}
}

// endsWhen is a context whose Err says that it ended once ended is true. The driver waits on Done, which never closes.
type endsWhen struct {
	context.Context
	ended func() bool
}

func (c endsWhen) Err() error {
	if c.ended() {
		return context.Canceled
	}
	return nil
}

// Between the PIN and the touch the context ends, or the card says that one try is left: nobody is asked to touch.
func TestNoTouchAfterAStopBetweenThePINAndTheTouch(t *testing.T) {
	for name, tc := range map[string]struct {
		ctx  func(b *bench, verifies int) context.Context
		want error
	}{
		// The second VERIFY of the proof is the PIN.
		"the context ended": {func(b *bench, verifies int) context.Context {
			return endsWhen{ctx, func() bool { return b.received(yubikeytest.Verify) >= verifies+2 }}
		}, context.Canceled},
		// The third is the reading of the counter before the touch.
		"one try left": {func(b *bench, _ int) context.Context {
			b.sim.Answer(yubikeytest.Point{Command: yubikeytest.Verify, N: 3}, 0x63C1, false)
			return ctx
		}, ErrTriesLow},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t, ready())
			c, _ := b.recovery(3)
			uses := b.received(yubikeytest.Authenticate)
			_, err := c.ProveAgreement(tc.ctx(b, b.received(yubikeytest.Verify)), pin, func() { t.Error("a touch was asked for") })
			if !errors.Is(err, tc.want) || !errors.Is(err, ErrNotProven) || b.received(yubikeytest.Authenticate) != uses {
				t.Error(err)
			}
		})
	}
}

func TestSameSecret(t *testing.T) {
	want := []byte{1, 2, 3, 4}
	for name, got := range map[string][]byte{
		"nothing": nil, "empty": {}, "short": {1, 2, 3}, "longer": {1, 2, 3, 4, 0},
		"the first byte": {0, 2, 3, 4}, "the last byte": {1, 2, 3, 5},
	} {
		if sameSecret(got, want) {
			t.Error(name, "is taken")
		}
	}
	if !sameSecret(slices.Clone(want), want) || sameSecret(nil, nil) {
		t.Error("the same secret is refused, or two empty ones are taken")
	}
}

// A key that this run made is not named once it is deleted, or once a later MakeKey may have changed the slot.
func TestAnEarlierKeyIsNotNamed(t *testing.T) {
	none := func(t *testing.T, c *Card) {
		t.Helper()
		got, err := c.ProveAgreement(ctx, pin, func() { t.Error("a touch was asked for") })
		if !errors.Is(err, ErrAbsent) || errors.Is(err, ErrNotProven) || got.Slot != "" || got.SPKI != nil {
			t.Error(err, got)
		}
	}
	deleted := func(t *testing.T, c *Card, spki []byte) {
		t.Helper()
		if _, err := c.DeleteHalfBorn(ctx, c.Slot(), spki, [][]byte{}, oldKey); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("deleted", func(t *testing.T) {
		b := newBench(t, ready())
		c, born := b.recovery(3)
		deleted(t, c, born.SPKI)
		none(t, c)
	})
	t.Run("a later key that is not accepted", func(t *testing.T) {
		b := newBench(t, ready())
		c, born := b.recovery(3)
		// Behind the back of package rootcard, so that the delete does not forget the key.
		if err := c.setup.DeleteKey(ctx, c.Slot(), born.SPKI, oldKey); err != nil {
			t.Fatal(err)
		}
		b.claim = func(s *attesttest.Slot) { s.Policy = []byte{2, 2} }
		if _, out, err := c.MakeKey(ctx, oldKey); !errors.Is(err, ErrNotAccepted) || out != Changed {
			t.Fatal(out, err)
		}
		none(t, c)
	})
	t.Run("a later call with an unknown outcome", func(t *testing.T) {
		b := newBench(t, ready())
		c, born := b.recovery(3)
		if err := c.setup.DeleteKey(ctx, c.Slot(), born.SPKI, oldKey); err != nil {
			t.Fatal(err)
		}
		b.sim.PullAfter(yubikeytest.Point{Command: yubikeytest.GenerateKey})
		if _, out, err := c.MakeKey(ctx, oldKey); err == nil || out == Unchanged {
			t.Fatal(out, err)
		}
		b.sim.Insert()
		none(t, c)
	})
	t.Run("a second key after a deleted one", func(t *testing.T) {
		b := newBench(t, ready())
		c, born := b.recovery(3)
		deleted(t, c, born.SPKI)
		next, _, err := c.MakeKey(ctx, oldKey)
		if err != nil {
			t.Fatal(err)
		}
		got, err := c.ProveAgreement(ctx, pin, func() {})
		if err != nil || !bytes.Equal(got.SPKI, next.SPKI) || bytes.Equal(got.SPKI, born.SPKI) || got.PublicKey == nil {
			t.Error(err, got)
		}
	})
	// The PIN was sent for the first key: the second one needs a new Open.
	t.Run("a second key after a sent PIN", func(t *testing.T) {
		b := newBench(t, ready())
		b.watch(func(card []byte) { card[0] ^= 1 })
		c := b.open(JobBirth)
		born, _, err := c.MakeKey(ctx, oldKey)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.ProveAgreement(ctx, pin, func() {}); !errors.Is(err, ErrAgreement) {
			t.Fatal(err)
		}
		deleted(t, c, born.SPKI)
		next, _, err := c.MakeKey(ctx, oldKey)
		if err != nil {
			t.Fatal(err)
		}
		verifies := b.received(yubikeytest.Verify)
		got, err := c.ProveAgreement(ctx, []byte("864209"), func() { t.Error("a touch was asked for") })
		if !errors.Is(err, ErrEnded) || !errors.Is(err, ErrNotProven) || !bytes.Equal(got.SPKI, next.SPKI) ||
			b.received(yubikeytest.Verify) != verifies {
			t.Error(err)
		}
	})
}

// Only a birth of a key that agrees, after it made the key, proves one. A refusal sends nothing.
func TestOnlyABornAgreementKeyIsProven(t *testing.T) {
	b := newBench(t, ready())
	refuse := func(c *Card, want error) {
		t.Helper()
		verifies, uses := b.received(yubikeytest.Verify), b.received(yubikeytest.Authenticate)
		got, err := c.ProveAgreement(ctx, pin, func() { t.Error("a touch was asked for") })
		if !errors.Is(err, want) || got.Slot != "" || got.SPKI != nil || got.PublicKey != nil {
			t.Error(err)
		}
		if b.received(yubikeytest.Verify) != verifies || b.received(yubikeytest.Authenticate) != uses {
			t.Error("the card was asked")
		}
	}
	for _, p := range []string{"x509-root", "openpgp-primary"} {
		c := b.openFor(3, p, JobBirth)
		if _, _, err := c.MakeKey(ctx, oldKey); err != nil {
			t.Fatal(err)
		}
		refuse(c, ErrJob)
		// The job of a birth unlocks no key that signs.
		wantError(t, c.Unlock(ctx, pin), ErrJob, Unchanged, false, -1)
	}
	c, _ := b.recovery(3)
	wantError(t, c.Unlock(ctx, pin), ErrJob, Unchanged, false, -1)
	refuse(b.openFor(3, "backup-recovery", JobBirth), ErrAbsent) // a new run made no key
	refuse(b.openFor(3, "backup-recovery", JobAdopt), ErrJob)

	// A key that is not accepted is not proven either.
	b.claim = func(s *attesttest.Slot) { s.Policy = []byte{2, 2} } // PIN once
	c = b.openFor(4, "backup-recovery", JobBirth)
	if _, _, err := c.MakeKey(ctx, oldKey); !errors.Is(err, ErrNotAccepted) {
		t.Fatal(err)
	}
	refuse(c, ErrAbsent)
}

func TestReadRecoveryPublicKey(t *testing.T) {
	block := func(kind string, key any, headers map[string]string) []byte {
		der, err := x509.MarshalPKIXPublicKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: kind, Headers: headers, Bytes: der})
	}
	ec := func(curve elliptic.Curve) *ecdsa.PublicKey {
		k, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return &k.PublicKey
	}
	key := ec(elliptic.P384())
	good := block("PUBLIC KEY", key, nil)
	spki, err := ReadRecoveryPublicKey(good)
	want, _ := x509.MarshalPKIXPublicKey(key)
	if err != nil || !bytes.Equal(spki, want) {
		t.Fatal(err)
	}
	x25519, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trailing := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: append(slices.Clone(want), 0)})
	for name, data := range map[string][]byte{
		"nothing":            nil,
		"no PEM":             want,
		"P-256":              block("PUBLIC KEY", ec(elliptic.P256()), nil),
		"P-521":              block("PUBLIC KEY", ec(elliptic.P521()), nil),
		"X25519":             block("PUBLIC KEY", x25519.PublicKey(), nil),
		"Ed25519":            block("PUBLIC KEY", edKey, nil),
		"another block type": block("EC PUBLIC KEY", key, nil),
		"a header":           block("PUBLIC KEY", key, map[string]string{"Comment": "x"}),
		"a byte after DER":   trailing,
		"text before":        append([]byte("key:\n"), good...),
		"text after":         append(slices.Clone(good), "x\n"...),
		"an empty line":      append(slices.Clone(good), '\n'),
		"no last newline":    good[:len(good)-1],
		"CRLF":               bytes.ReplaceAll(good, []byte("\n"), []byte("\r\n")),
		"a second block":     append(slices.Clone(good), good...),
	} {
		if spki, err := ReadRecoveryPublicKey(data); spki != nil || !errors.Is(err, ErrPublicKey) {
			t.Error(name, "is read:", err)
		}
	}
}
