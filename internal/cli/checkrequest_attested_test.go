package cli

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/handoff/evidence/attest"
	"ritueel.id/ritueel/internal/handoff/evidence/attesttest"
)

// What "check request" says of a subkey whose key is on a card: what the maker's attestation shows, and that no card
// was compared, because no delegation of a company bundle names one.

const (
	cardWarningText = "card-not-compared: the delegation names no card, so this command did not compare the serial number of the card in the evidence; any card of the maker passes"
	cardStderrLine  = "ritueel: warning: " + cardWarningText + "\n"
)

// useMadeUpMaker makes the command trust a new made-up maker, whose cards a test can make evidence for. A test that
// calls it must not run in parallel with another.
func useMadeUpMaker(t *testing.T, now time.Time) *attesttest.Maker {
	t.Helper()
	m := attesttest.NewMaker(t, attesttest.MakerOptions{TokenECDSA: true, Now: now})
	b := m.Bundle(t)
	old := pinnedCertificates
	pinnedCertificates = func() (*attest.Bundle, error) { return b, nil }
	t.Cleanup(func() { pinnedCertificates = old })
	return m
}

// withEvidence is a proof file with its store and its evidence changed.
func withEvidence(t testing.TB, proof []byte, store handoff.Store, evidence []byte) []byte {
	t.Helper()
	var p map[string]any
	if err := json.Unmarshal(proof, &p); err != nil {
		t.Fatal(err)
	}
	p["store"], p["evidence"] = string(store), json.RawMessage(evidence)
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestAnAcceptedKeyOnACardIsReportedAndNoCardIsCompared(t *testing.T) {
	m := crqManifestOf(t)
	now := m.clock(t)
	maker := useMadeUpMaker(t, now)
	c := m.byID(t, "pgp-openpgp-card-valid")
	stem := c.stem(t)
	at := "requests/" + stem + "/" + stem + "."
	bundleWith := func(change func(s *attesttest.Slot)) string {
		tree := crqBundleTree(t, m, c)
		tree[at+handoff.FileProof] = withEvidence(t, tree[at+handoff.FileProof], handoff.StoreOpenPGPCard, maker.CardEvidence(t, tree[at+handoff.FileSubkey], change))
		dir := t.TempDir()
		crqWrite(t, dir, tree)
		return dir
	}
	field := func(n int, value []byte) func(s *attesttest.Slot) {
		return func(s *attesttest.Slot) {
			fields := s.Card.With(n, value)
			s.Card = &fields
		}
	}

	dir := bundleWith(nil)
	text := crqRun(t, now, "check", "request", stem, "--delegation", crqDelegation, "--dir", dir)
	if text.code != ExitOK || text.stderr != cardStderrLine+trustSetStderrLine {
		t.Fatalf("(%d, %q, %q)", int(text.code), text.stdout, text.stderr)
	}
	if want := "attested by the card: firmware 5.8.0, touch on\nrequest " + stem + ": accepted\n"; !strings.HasSuffix(text.stdout, want) {
		t.Errorf("standard output %q, want it to end with %q", text.stdout, want)
	}
	js := crqRun(t, now, "check", "request", stem, "--delegation", crqDelegation, "--dir", dir, "--output", "json")
	if w := stringsOf(object(t, js.stdout)["warnings"]); js.code != ExitOK || !slices.Equal(w, []string{cardWarningText, trustSetWarningText}) {
		t.Errorf("json: (%d, %q)", int(js.code), w)
	}
	for _, r := range []result{text, js} {
		if strings.Contains(r.stdout+r.stderr, "12345678") {
			t.Errorf("the serial number of the card is printed: %q %q", r.stdout, r.stderr)
		}
	}

	unread := crqRun(t, now, "check", "request", stem, "--delegation", crqDelegation, "--dir", bundleWith(field(11, attesttest.Octets(t, 1))))
	if want := "touch on\nextensions of the attestation that were not read: 1.3.6.1.4.1.41482.5.11\nrequest "; unread.code != ExitOK || !strings.Contains(unread.stdout, want) {
		t.Errorf("an extension that is not known: (%d, %q, %q)", int(unread.code), unread.stdout, unread.stderr)
	}

	touch := crqRun(t, now, "check", "request", stem, "--delegation", crqDelegation, "--dir", bundleWith(field(attesttest.CardTouch, attesttest.Octets(t, 4))))
	if touch.code != ExitOK || !strings.Contains(touch.stdout, "touch cached, fixed\n") {
		t.Errorf("another touch setting: (%d, %q, %q)", int(touch.code), touch.stdout, touch.stderr)
	}

	// An imported key is refused, and the run says nothing about a card.
	bad := crqRun(t, now, "check", "request", stem, "--delegation", crqDelegation, "--dir", bundleWith(field(attesttest.CardSource, attesttest.Integer(t, 0))))
	if want := trustSetStderrLine + "ritueel: refused: proof-invalid (check 7: the attestation does not say that the card made the key itself)\n"; bad.code != ExitRefused || bad.stderr != want || strings.Contains(bad.stdout, "attested") {
		t.Errorf("an imported key: (%d, %q, %q)", int(bad.code), bad.stdout, bad.stderr)
	}
	// With no delegation the request is not judged, and nothing says that it is attested.
	none := crqRun(t, now, "check", "request", stem, "--dir", dir)
	if none.code != ExitFailure || strings.Contains(none.stdout+none.stderr, "attested") || strings.Contains(none.stderr, "card-not-compared") {
		t.Errorf("no delegation: (%d, %q, %q)", int(none.code), none.stdout, none.stderr)
	}
}

// A software key has no evidence, and an X.509 key in a PIV slot is under a delegation that can name no card: neither
// has the line or the warning.
func TestNoOtherRequestSpeaksOfACard(t *testing.T) {
	useVectorMaker(t)
	m := crqManifestOf(t)
	for _, id := range []string{"pgp-software-valid", "x509-piv-valid", "x509-software-valid"} {
		c := m.byID(t, id)
		r := crqRun(t, m.clock(t), "check", "request", c.stem(t), "--delegation", crqDelegation, "--dir", crqBundle(t, m, c))
		if r.code != ExitOK || r.stderr != trustSetStderrLine || strings.Contains(r.stdout, "attested") {
			t.Errorf("%s: (%d, %q, %q)", id, int(r.code), r.stdout, r.stderr)
		}
	}
}
