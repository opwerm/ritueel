package attest_test

import (
	"bytes"
	"crypto/x509"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/handoff/evidence/attest"
	"ritueel.id/ritueel/internal/handoff/evidence/attesttest"
)

// The card's own certificate alone leads to the pinned root, for its own applet and not for the other.
func TestACardsOwnCertificateLeadsToThePinnedRoot(t *testing.T) {
	for _, o := range []attesttest.MakerOptions{
		{TokenECDSA: true, Now: clock},
		{Now: clock, UpperIntermediate: true},
	} {
		m := attesttest.NewMaker(t, o)
		b := m.Bundle(t)
		for a, der := range map[attest.Applet][]byte{attest.AppletPIV: m.Token(t).Raw, attest.AppletOpenPGP: m.OpenPGPToken(t).Raw} {
			got, err := b.VerifyToken(a, der, clock)
			if err != nil || got == nil || got.Applet() != a {
				t.Errorf("%s: %v, %v", a, got, err)
			}
			other := attest.AppletPIV
			if a == other {
				other = attest.AppletOpenPGP
			}
			tokenRefused(t, b, other, der, clock)
		}
	}
}

func tokenRefused(t testing.TB, b *attest.Bundle, a attest.Applet, der []byte, now time.Time) {
	t.Helper()
	got, err := b.VerifyToken(a, der, now)
	if got != nil {
		t.Errorf("a result beside a refusal: %v", got)
	}
	wantRefusal(t, err, handoff.CodeProofInvalid)
}

func TestACardsOwnCertificateIsRefused(t *testing.T) {
	m := newMaker(t)
	b := m.Bundle(t)
	good := m.Token(t).Raw

	t.Run("another root", func(t *testing.T) {
		tokenRefused(t, newMaker(t).Bundle(t), attest.AppletPIV, good, clock)
	})
	t.Run("changed", func(t *testing.T) {
		signature := bytes.Clone(good)
		signature[len(signature)-1] ^= 1
		tokenRefused(t, b, attest.AppletPIV, signature, clock)
		name := bytes.Replace(good, []byte("PIV Attestation"), []byte("PIV Attestatiom"), 1)
		if bytes.Equal(name, good) {
			t.Fatal("test setup: nothing was changed")
		}
		tokenRefused(t, b, attest.AppletPIV, name, clock)
		tokenRefused(t, b, attest.AppletPIV, good[:len(good)-1], clock)
		tokenRefused(t, b, attest.AppletPIV, append(bytes.Clone(good), 0), clock)
	})
	t.Run("not valid at the time", func(t *testing.T) {
		tokenRefused(t, b, attest.AppletPIV, good, clock.AddDate(3, 0, 0))
		tokenRefused(t, b, attest.AppletPIV, good, clock.AddDate(-3, 0, 0))
	})
	t.Run("the certificate of a key", func(t *testing.T) {
		leaf, _ := m.PIVChain(t, attesttest.P384(t).Public(), attesttest.Slot{})
		tokenRefused(t, b, attest.AppletPIV, leaf, clock)
	})
	t.Run("a certificate of the maker that no card holds", func(t *testing.T) {
		for _, c := range []*x509.Certificate{m.Root(), m.PIVIntermediate()} {
			tokenRefused(t, b, attest.AppletPIV, c.Raw, clock)
		}
	})
	t.Run("signed by an intermediate that is not pinned, or by the root", func(t *testing.T) {
		root := handIssue(t, "Example Test Root", handKey(t), nil, true, -1, nil)
		inter := handIssue(t, "Example Test Intermediate", handKey(t), root, true, 1, nil)
		stray := handIssue(t, "Example Test Stray", handKey(t), root, true, 1, nil)
		hb, err := attest.NewBundle(attest.BundleSpec{Version: "hand", Roots: [][]byte{root.der}, PIVIntermediates: [][]byte{inter.der}})
		if err != nil {
			t.Fatal(err)
		}
		for _, parent := range []*handCA{stray, root} {
			tokenRefused(t, hb, attest.AppletPIV, handIssue(t, "Example Test Token", handKey(t), parent, true, 0, nil).der, clock)
		}
		// The control: the same under the pinned intermediate passes.
		if _, err := hb.VerifyToken(attest.AppletPIV, handIssue(t, "Example Test Token", handKey(t), inter, true, 0, nil).der, clock); err != nil {
			t.Error(err)
		}
	})
	// No certificate, no clock, no applet and no bundle are the caller's faults and no verdict.
	t.Run("the caller's faults", func(t *testing.T) {
		for _, err := range []error{
			second(b.VerifyToken(attest.AppletPIV, nil, clock)),
			second(b.VerifyToken(attest.AppletPIV, []byte{}, clock)),
			second(b.VerifyToken(attest.AppletPIV, good, time.Time{})),
			second(b.VerifyToken("fido", good, clock)),
			second((&attest.Bundle{}).VerifyToken(attest.AppletPIV, good, clock)),
		} {
			wantPlainError(t, err)
		}
	})
}

func second[T any](_ T, err error) error { return err }
