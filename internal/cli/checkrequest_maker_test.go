package cli

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/handoff/evidence/attest"
	"ritueel.id/ritueel/internal/handoff/evidence/attesttest"
)

// useVectorMaker makes the command of this test trust the made-up maker of the test vectors instead of the
// certificates that the program carries. A test that calls it must not run in parallel with another.
func useVectorMaker(t *testing.T) {
	t.Helper()
	b := attesttest.VectorBundle(t)
	old := pinnedCertificates
	pinnedCertificates = func() (*attest.Bundle, error) { return b, nil }
	t.Cleanup(func() { pinnedCertificates = old })
}

// With the certificates that the program carries, a card's proof that is good under another root is refused:
// the command trusts no root of a bundle, of a proof or of a flag.
func TestTheCommandRefusesAProofThatDoesNotEndInTheCarriedRoot(t *testing.T) {
	m := crqManifestOf(t)
	now := m.clock(t)
	for _, id := range []string{"x509-piv-valid", "pgp-openpgp-card-valid"} {
		t.Run(id, func(t *testing.T) {
			c := m.byID(t, id)
			dir := crqBundle(t, m, c)
			r := crqRun(t, now, "check", "request", c.stem(t), "--delegation", crqDelegation, "--dir", dir)
			if r.code != ExitRefused || !strings.Contains(r.stderr, "refused: proof-invalid (check 7: the chain does not lead to a pinned root)") {
				t.Errorf("(%d, %q, %q)", int(r.code), r.stdout, r.stderr)
			}
		})
	}
}
