package attest_test

import (
	"bytes"
	"errors"
	"testing"

	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/handoff/evidence/attest"
	"ritueel.id/ritueel/internal/handoff/evidence/attesttest"
)

// upperMaker is a maker whose applet intermediates stand under one more intermediate, as Yubico's do.
func upperMaker(t testing.TB) *attesttest.Maker {
	t.Helper()
	return attesttest.NewMaker(t, attesttest.MakerOptions{TokenECDSA: true, Now: clock, UpperIntermediate: true})
}

// A chain passes a shared intermediate above its applet's intermediate, and never one in the place of it.
func TestASharedIntermediateStandsAboveTheAppletsOwn(t *testing.T) {
	m := upperMaker(t)
	piv := m.PIVEvidence(t, p384(t), attesttest.Slot{})
	opgp := m.OpenPGPEvidence(t, p384(t))
	b := m.Bundle(t)
	if err := verify(t, b, attest.AppletPIV, piv, clock); err != nil {
		t.Errorf("piv: %v", err)
	}
	if err := verify(t, b, attest.AppletOpenPGP, opgp, clock); err != nil {
		t.Errorf("openpgp: %v", err)
	}
	wantRefusal(t, verify(t, b, attest.AppletPIV, opgp, clock), handoff.CodeProofInvalid)
	wantRefusal(t, verify(t, b, attest.AppletOpenPGP, piv, clock), handoff.CodeProofInvalid)

	for name, mutate := range map[string]func(*attest.BundleSpec){
		"no shared intermediate": func(s *attest.BundleSpec) { s.SharedIntermediates = nil },
		"no applet intermediate": func(s *attest.BundleSpec) { s.PIVIntermediates = nil },
		// The certificate that signed the token's is pinned, but as shared: it does not say the applet.
		"the applet's intermediate pinned as shared": func(s *attest.BundleSpec) {
			s.SharedIntermediates = append(s.SharedIntermediates, s.PIVIntermediates...)
			s.PIVIntermediates = nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := m.Spec()
			mutate(&s)
			b, err := attest.NewBundle(s)
			if err != nil {
				t.Fatal(err)
			}
			wantRefusal(t, verify(t, b, attest.AppletPIV, piv, clock), handoff.CodeProofInvalid)
		})
	}
}

// One certificate, or one key, cannot be shared and an applet's own at the same time; and the shared group
// is part of the digest.
func TestTheSharedGroupOfABundle(t *testing.T) {
	m := upperMaker(t)
	for name, mutate := range map[string]func(*attest.BundleSpec){
		"a piv intermediate":      func(s *attest.BundleSpec) { s.SharedIntermediates = s.PIVIntermediates },
		"an openpgp intermediate": func(s *attest.BundleSpec) { s.SharedIntermediates = s.OpenPGPIntermediates },
		"not a certificate":       func(s *attest.BundleSpec) { s.SharedIntermediates = [][]byte{{0x30, 0x00}} },
	} {
		s := m.Spec()
		mutate(&s)
		if _, err := attest.NewBundle(s); !errors.Is(err, attest.ErrBundle) {
			t.Errorf("%s as shared: %v, want ErrBundle", name, err)
		}
	}

	s := m.Spec()
	with, err := attest.NewBundle(s)
	if err != nil {
		t.Fatal(err)
	}
	if want := digestOf(s.Roots, s.PIVIntermediates, s.OpenPGPIntermediates, s.SharedIntermediates); with.SHA256() != want {
		t.Errorf("digest %s, want %s", with.SHA256(), want)
	}
}

// A byte of an extension that is changed after the token signed is refused: the signature no longer holds.
func TestAnAlteredExtensionIsRefused(t *testing.T) {
	m := upperMaker(t)
	leaf, token := m.PIVChain(t, p384(t), attesttest.Slot{})
	// The firmware extension, .3, holds 5.8.0.
	at := bytes.Index(leaf, []byte{0x04, 0x03, 5, 8, 0})
	if at < 0 {
		t.Fatal("the test's certificate holds no firmware 5.8.0")
	}
	altered := bytes.Clone(leaf)
	altered[at+3] = 9
	b := m.Bundle(t)
	if err := verify(t, b, attest.AppletPIV, attesttest.EvidenceJSON(t, leaf, token), clock); err != nil {
		t.Fatal(err)
	}
	wantRefusal(t, verify(t, b, attest.AppletPIV, attesttest.EvidenceJSON(t, altered, token), clock), handoff.CodeProofInvalid)
}
