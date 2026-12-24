package yubico

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/handoff/evidence/attest"
	"ritueel.id/ritueel/internal/handoff/evidence/attesttest"
)

// The files are the ones that the package's comment names, byte for byte.
func TestTheFilesAreThePublishedOnes(t *testing.T) {
	for want, data := range map[string][]byte{
		"9271d914d48d05487666703586aea27d9a69ad0c8ddf8c2fc4c8734a04285887": rootPEM,
		"ec0172fe38838e3de174aae4e058bb44920be47cebd8d658a0fba1634b82aee1": intermediatePEM,
	} {
		if got := digest(data); got != want {
			t.Errorf("a pinned file has SHA-256 %s, want %s", got, want)
		}
	}
}

func certs(t *testing.T, ders [][]byte) []*x509.Certificate {
	t.Helper()
	var out []*x509.Certificate
	for _, der := range ders {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
	return out
}

func names(t *testing.T, ders [][]byte) []string {
	t.Helper()
	var out []string
	for _, c := range certs(t, ders) {
		out = append(out, c.Subject.CommonName)
	}
	slices.Sort(out)
	return out
}

// Each certificate is in the group of its name, and each file certificate that serves nothing is one of the
// applications that ritueel does not judge: a refresh that adds one of another kind fails here.
func TestEachIntermediateIsInItsGroup(t *testing.T) {
	s, err := spec(rootPEM, intermediatePEM)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		got, want []string
	}{
		"root":   {names(t, s.Roots), []string{"Yubico Attestation Root 1"}},
		"shared": {names(t, s.SharedIntermediates), []string{"Yubico Attestation Intermediate A 1", "Yubico Attestation Intermediate B 1"}},
		"piv":    {names(t, s.PIVIntermediates), []string{"Yubico PIV Attestation A 1", "Yubico PIV Attestation B 1", "Yubico PIV Attestation B2 1"}},
		"openpgp": {names(t, s.OpenPGPIntermediates), []string{
			"Yubico OPGP Attestation A 1", "Yubico OPGP Attestation B 1", "Yubico OPGP Attestation B2 1",
		}},
	} {
		if !slices.Equal(c.got, c.want) {
			t.Errorf("%s: %q, want %q", name, c.got, c.want)
		}
	}
	all, err := attest.CertificatesFromPEM(intermediatePEM)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range certs(t, all) {
		if _, ok := wanted[digest(c.Raw)]; ok {
			continue
		}
		cn := c.Subject.CommonName
		if !strings.HasPrefix(cn, "Yubico FIDO ") && !strings.HasPrefix(cn, "Yubico SD ") && !strings.HasPrefix(cn, "YubiHSM ") {
			t.Errorf("%q serves nothing and is not of an application that is left out", cn)
		}
	}
}

// Every certificate of the set verifies to the pinned root, an applet's intermediate through a shared one, at
// a time after the newest of them began.
func TestEveryPinnedCertificateChainsToTheRoot(t *testing.T) {
	s, err := spec(rootPEM, intermediatePEM)
	if err != nil {
		t.Fatal(err)
	}
	roots, shared := x509.NewCertPool(), x509.NewCertPool()
	for _, c := range certs(t, s.Roots) {
		roots.AddCert(c)
	}
	for _, c := range certs(t, s.SharedIntermediates) {
		shared.AddCert(c)
	}
	at := time.Date(2026, time.December, 24, 0, 0, 0, 0, time.UTC)
	for want, group := range map[int][][]byte{2: s.SharedIntermediates, 3: slices.Concat(s.PIVIntermediates, s.OpenPGPIntermediates)} {
		for _, c := range certs(t, group) {
			chains, err := c.Verify(x509.VerifyOptions{Roots: roots, Intermediates: shared, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
			if err != nil {
				t.Errorf("%s: %v", c.Subject.CommonName, err)
				continue
			}
			if len(chains[0]) != want {
				t.Errorf("%s: a chain of %d certificates, want %d", c.Subject.CommonName, len(chains[0]), want)
			}
		}
	}
	if _, err := Bundle(); err != nil {
		t.Fatal(err)
	}
}

// A made-up maker's chain, however good, does not pass the pinned set.
func TestAChainOfAnotherRootIsRefused(t *testing.T) {
	b, err := Bundle()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.December, 24, 12, 0, 0, 0, time.UTC)
	m := attesttest.NewMaker(t, attesttest.MakerOptions{TokenECDSA: true, Now: now, UpperIntermediate: true})
	key := attesttest.P384(t).Public()
	for applet, evidence := range map[attest.Applet][]byte{
		attest.AppletPIV:     m.PIVEvidence(t, key, attesttest.Slot{}),
		attest.AppletOpenPGP: m.OpenPGPEvidence(t, key),
	} {
		att, err := attest.ParseAttestation(evidence)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.Verify(applet, att, now); err == nil {
			t.Errorf("%s: a chain of a made-up root passed", applet)
		}
	}
}

// Files that are not the ones the package lists give no set at all.
func TestOtherFilesAreRefused(t *testing.T) {
	m := attesttest.NewMaker(t, attesttest.MakerOptions{TokenECDSA: true})
	foreign := pemOf(m.Root().Raw)
	all, err := attest.CertificatesFromPEM(intermediatePEM)
	if err != nil {
		t.Fatal(err)
	}
	without := func(name string) []byte {
		var out []byte
		for _, c := range certs(t, all) {
			if c.Subject.CommonName != name {
				out = append(out, pemOf(c.Raw)...)
			}
		}
		return out
	}
	altered := func() []byte {
		var out []byte
		for i, der := range all {
			if i == 0 {
				der = bytes.Clone(der)
				der[len(der)-1] ^= 1
			}
			out = append(out, pemOf(der)...)
		}
		return out
	}
	for name, c := range map[string]struct{ root, intermediates []byte }{
		"another root":                  {foreign, intermediatePEM},
		"two roots":                     {slices.Concat(rootPEM, foreign), intermediatePEM},
		"a missing shared intermediate": {rootPEM, without("Yubico Attestation Intermediate B 1")},
		"a missing applet intermediate": {rootPEM, without("Yubico OPGP Attestation B2 1")},
		"an altered intermediate":       {rootPEM, altered()},
		"the same certificate twice":    {rootPEM, slices.Concat(intermediatePEM, intermediatePEM)},
		"no intermediate":               {rootPEM, nil},
	} {
		if _, err := spec(c.root, c.intermediates); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func pemOf(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
