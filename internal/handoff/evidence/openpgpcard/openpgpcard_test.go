package openpgpcard_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"maps"
	"strings"
	"sync"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/handoff/evidence/attest"
	"ritueel.id/ritueel/internal/handoff/evidence/attesttest"
	"ritueel.id/ritueel/internal/handoff/evidence/openpgpcard"
	"ritueel.id/ritueel/internal/openpgp"
)

// clock is the time of the vectors, and made the creation time of the subkeys of these tests.
var (
	clock = time.Date(2026, time.November, 15, 12, 0, 0, 0, time.UTC)
	made  = time.Date(2026, time.November, 14, 9, 30, 0, 0, time.UTC)
)

func newMaker(t testing.TB, shared bool) *attesttest.Maker {
	t.Helper()
	return attesttest.NewMaker(t, attesttest.MakerOptions{TokenECDSA: true, Now: clock, SharedIntermediate: shared})
}

func newVerifier(t testing.TB, b *attest.Bundle) *openpgpcard.Verifier {
	t.Helper()
	v, err := openpgpcard.New(b)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func p384(t testing.TB) *ecdsa.PublicKey {
	t.Helper()
	k, ok := attesttest.P384(t).Public().(*ecdsa.PublicKey)
	if !ok {
		t.Fatal("not an ECDSA key")
	}
	return k
}

// subkey is the subkey file of a new key, made at the creation time of these tests.
func subkey(t testing.TB) []byte {
	t.Helper()
	return attesttest.SubkeyFile(t, p384(t), made)
}

func keyOf(t testing.TB, file []byte) *openpgp.Subkey {
	t.Helper()
	s, err := openpgp.ReadSubkey(file)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func requestOf(file []byte) *handoff.Request {
	return &handoff.Request{Stem: "example", Files: map[string][]byte{handoff.FileSubkey: file}}
}

func proofOf(store handoff.Store, evidence []byte) *handoff.Proof {
	return &handoff.Proof{Handoff: 1, Type: handoff.TypeOpenPGP, Store: store, Capabilities: []string{"sign"}, Evidence: evidence}
}

// verifyCard runs the verifier on the evidence for the subkey of the file.
func verifyCard(t testing.TB, v *openpgpcard.Verifier, file, evidence []byte) (*handoff.Evidence, error) {
	t.Helper()
	return v.Verify(t.Context(), requestOf(file), proofOf(handoff.StoreOpenPGPCard, evidence), clock)
}

func wantRefusal(t testing.TB, ev *handoff.Evidence, err error, code handoff.Code) string {
	t.Helper()
	if ev != nil {
		t.Errorf("evidence beside an error: %+v", ev)
	}
	var ce *handoff.CodeError
	if !errors.As(err, &ce) {
		t.Fatalf("error %v is not a *handoff.CodeError", err)
	}
	if ce.Code != code {
		t.Fatalf("code %q (%s), want %q", ce.Code, ce.Detail, code)
	}
	for _, w := range []string{"Example", "acme", "YubiKey", "OPGP", "Intermediate", "x509:", "2026", "CN=", "12345678"} {
		if strings.Contains(ce.Detail, w) {
			t.Errorf("the detail %q holds %q, which comes from a certificate or from Go", ce.Detail, w)
		}
	}
	if ce.Detail == "" {
		t.Error("a refusal with no detail")
	}
	return ce.Detail
}

func wantPlainError(t testing.TB, ev *handoff.Evidence, err error) {
	t.Helper()
	if ev != nil {
		t.Errorf("evidence beside an error: %+v", ev)
	}
	if err == nil {
		t.Fatal("no error, want a fault of the caller")
	}
	var ce *handoff.CodeError
	if errors.As(err, &ce) {
		t.Fatalf("a fault of the caller is a refusal: %v", err)
	}
}

func done() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

// changed is a change of a slot that changes its fields.
func changed(f func(c attesttest.CardFields) attesttest.CardFields) func(s *attesttest.Slot) {
	return func(s *attesttest.Slot) {
		fields := f(*s.Card)
		s.Card = &fields
	}
}

// with is a change of a slot that writes one value as it is, and without one that leaves a field out.
func with(n int, value []byte) func(s *attesttest.Slot) {
	return changed(func(c attesttest.CardFields) attesttest.CardFields { return c.With(n, value) })
}

func without(n int) func(s *attesttest.Slot) {
	return changed(func(c attesttest.CardFields) attesttest.CardFields { return c.Without(n) })
}

// The page, section openpgp-card: a chain to a pinned root of the maker, and what the card says of the key.
func TestAGoodCardGivesTheKeyAndWhatItSays(t *testing.T) {
	m := newMaker(t, false)
	b := m.Bundle(t)
	v := newVerifier(t, b)
	file := subkey(t)
	ev, err := verifyCard(t, v, file, m.CardEvidence(t, file, nil))
	if err != nil {
		t.Fatal(err)
	}
	s := keyOf(t, file)
	if !ev.Key.Equal(s.PublicKey()) {
		t.Error("the key is not the attested key")
	}
	if ev.Firmware != "5.8.0" || ev.Serial != "12345678" || ev.TouchPolicy != "on" {
		t.Errorf("evidence %+v", ev)
	}
	if ev.PINPolicy != "" || ev.Unprotected || len(ev.SignPrincipals) != 0 {
		t.Errorf("the attestation of a card says none of these: %+v", ev)
	}
	want := map[string]string{
		attest.DetailSlot:          "signature",
		attest.DetailSerial:        "12345678",
		attest.DetailFingerprint:   s.Fingerprint(),
		attest.DetailCreated:       "2026-11-14T09:30:00Z",
		attest.DetailFormFactor:    "1",
		attest.DetailPolicyRead:    "false",
		attest.DetailBundleVersion: b.Version(),
		attest.DetailBundleSHA256:  b.SHA256(),
	}
	if !maps.Equal(ev.Details, want) {
		t.Errorf("details %v, want %v", ev.Details, want)
	}
}

// What a card may say in another way, and is accepted: the edge of the firmware, every touch setting, no form
// factor, and an extension that is not known, which is named.
func TestWhatIsAcceptedAndReported(t *testing.T) {
	m := newMaker(t, false)
	v := newVerifier(t, m.Bundle(t))
	firmware := func(want string) func(ev *handoff.Evidence) bool {
		return func(ev *handoff.Evidence) bool { return ev.Firmware == want }
	}
	touch := func(want string) func(ev *handoff.Evidence) bool {
		return func(ev *handoff.Evidence) bool { return ev.TouchPolicy == want }
	}
	for _, tc := range []struct {
		name   string
		change func(s *attesttest.Slot)
		check  func(ev *handoff.Evidence) bool
	}{
		{"firmware 5.7.4", with(attesttest.CardFirmware, attesttest.Octets(t, 5, 7, 4)), firmware("5.7.4")},
		{"firmware 5.10.0", with(attesttest.CardFirmware, attesttest.Octets(t, 5, 10, 0)), firmware("5.10.0")},
		{"firmware 6.0.0", with(attesttest.CardFirmware, attesttest.Octets(t, 6, 0, 0)), firmware("6.0.0")},
		{"touch off", with(attesttest.CardTouch, attesttest.Octets(t, 0)), touch("off")},
		{"touch on, fixed", with(attesttest.CardTouch, attesttest.Octets(t, 2)), touch("on, fixed")},
		{"touch cached", with(attesttest.CardTouch, attesttest.Octets(t, 3)), touch("cached")},
		{"touch cached, fixed", with(attesttest.CardTouch, attesttest.Octets(t, 4)), touch("cached, fixed")},
		{"no form factor", without(attesttest.CardFormFactor), func(ev *handoff.Evidence) bool {
			_, ok := ev.Details[attest.DetailFormFactor]
			return !ok
		}},
		{"two extensions that are not known", changed(func(c attesttest.CardFields) attesttest.CardFields {
			return c.With(11, []byte{1}).With(10, []byte{1})
		}), func(ev *handoff.Evidence) bool {
			return ev.Details[attest.DetailUnread] == "1.3.6.1.4.1.41482.5.10 1.3.6.1.4.1.41482.5.11"
		}},
		{"the extensions of a piv slot beside them", func(s *attesttest.Slot) { s.PIVExtensions, s.Firmware = true, []byte{4, 0, 0} }, firmware("5.8.0")},
		{"another serial number", with(attesttest.CardSerial, attesttest.Integer(t, 87654321)), func(ev *handoff.Evidence) bool { return ev.Serial == "87654321" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := subkey(t)
			ev, err := verifyCard(t, v, file, m.CardEvidence(t, file, tc.change))
			if err != nil {
				t.Fatal(err)
			}
			if !tc.check(ev) {
				t.Errorf("evidence %+v", ev)
			}
		})
	}
}

// Evidence whose chain is good and that says the wrong thing, or not everything, is refused with proof-invalid
// and words that name what was wrong and no value.
func TestWhatTheCardSaysIsJudged(t *testing.T) {
	m := newMaker(t, false)
	v := newVerifier(t, m.Bundle(t))
	zero := attesttest.Octets(t, make([]byte, 20)...)
	noTime := attesttest.Octets(t, 0, 0, 0, 0)
	critical := func(n int) func(s *attesttest.Slot) {
		return changed(func(c attesttest.CardFields) attesttest.CardFields {
			if _, ok := c.Values[n]; !ok {
				c = c.With(n, []byte{1})
			}
			c.Critical = map[int]bool{n: true}
			return c
		})
	}
	for _, tc := range []struct {
		name   string
		change func(s *attesttest.Slot)
		words  string
	}{
		{"no extension", func(s *attesttest.Slot) { s.Card = nil }, "does not say the source"},
		{"the extensions of a piv slot alone", func(s *attesttest.Slot) { s.Card, s.PIVExtensions = nil, true }, "does not say the source"},
		{"an imported key", with(attesttest.CardSource, attesttest.Integer(t, 0)), "made the key itself"},
		{"a source that is not known", with(attesttest.CardSource, attesttest.Integer(t, 2)), "made the key itself"},
		{"firmware 5.7.3", with(attesttest.CardFirmware, attesttest.Octets(t, 5, 7, 3)), "older than 5.7.4"},
		{"firmware 5.2.7", with(attesttest.CardFirmware, attesttest.Octets(t, 5, 2, 7)), "older than 5.7.4"},
		{"firmware 4.99.99", with(attesttest.CardFirmware, attesttest.Octets(t, 4, 99, 99)), "older than 5.7.4"},
		{"no firmware", without(attesttest.CardFirmware), "does not say the firmware"},
		{"no serial number", without(attesttest.CardSerial), "does not say the serial number"},
		{"no touch setting", without(attesttest.CardTouch), "does not say the touch setting"},
		{"a touch setting that is not known", with(attesttest.CardTouch, attesttest.Octets(t, 9)), "not one that is known"},
		{"bytes after a value", with(attesttest.CardSerial, append(attesttest.Integer(t, 12345678), 0)), "serial number in the attestation"},
		{"another fingerprint", with(attesttest.CardFingerprint, attesttest.Octets(t, append(make([]byte, 19), 1)...)), "not that of the subkey"},
		{"no fingerprint on the card", with(attesttest.CardFingerprint, zero), "held no fingerprint"},
		{"another creation time", with(attesttest.CardCreated, attesttest.Octets(t, 0x67, 0, 0, 0)), "not that of the subkey"},
		{"no creation time on the card", with(attesttest.CardCreated, noTime), "no creation time"},
		{"neither of the two on the card", changed(func(c attesttest.CardFields) attesttest.CardFields {
			return c.With(attesttest.CardFingerprint, zero).With(attesttest.CardCreated, noTime)
		}), "held no fingerprint or no creation time"},
		{"a critical extension that is not known", critical(10), ""},
		{"a critical extension that is known", critical(attesttest.CardSource), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := subkey(t)
			ev, err := verifyCard(t, v, file, m.CardEvidence(t, file, tc.change))
			if got := wantRefusal(t, ev, err, handoff.CodeProofInvalid); !strings.Contains(got, tc.words) {
				t.Errorf("detail %q, want it to hold %q", got, tc.words)
			}
		})
	}
}

// The subject of the key's certificate names the slot, and the slot is the one of the capability.
func TestTheSubjectIsTheSlotOfTheCapability(t *testing.T) {
	m := newMaker(t, false)
	v := newVerifier(t, m.Bundle(t))
	const sig, aut, dec = "YubiKey OPGP Attestation SIG", "YubiKey OPGP Attestation AUT", "YubiKey OPGP Attestation DEC"
	run := func(t *testing.T, capabilities []string, change func(s *attesttest.Slot)) (*handoff.Evidence, error) {
		t.Helper()
		file := subkey(t)
		p := proofOf(handoff.StoreOpenPGPCard, m.CardEvidence(t, file, change))
		p.Capabilities = capabilities
		return v.Verify(t.Context(), requestOf(file), p, clock)
	}
	for _, tc := range []struct{ subject, capability, slot string }{
		{sig, "sign", "signature"}, {aut, "authenticate", "authentication"},
		{sig, "authenticate", ""}, {aut, "sign", ""}, {dec, "sign", ""}, {dec, "authenticate", ""},
		{"YubiKey PIV Attestation 9c", "sign", ""}, {"nonsense", "sign", ""}, {sig + " ", "sign", ""}, {"yubikey opgp attestation sig", "sign", ""},
	} {
		t.Run(tc.subject+" for "+tc.capability, func(t *testing.T) {
			ev, err := run(t, []string{tc.capability}, func(s *attesttest.Slot) { s.Subject = tc.subject })
			if tc.slot == "" {
				wantRefusal(t, ev, err, handoff.CodeProofInvalid)
				return
			}
			if err != nil || ev.Details[attest.DetailSlot] != tc.slot {
				t.Errorf("evidence %+v, error %v, want the slot %s", ev, err, tc.slot)
			}
		})
	}
	commonName := asn1.ObjectIdentifier{2, 5, 4, 3}
	for name, change := range map[string]func(s *attesttest.Slot){
		"an empty subject": func(s *attesttest.Slot) {
			s.Tweak, s.Check = func(c *x509.Certificate) { c.RawSubject = []byte{0x30, 0x00} }, attesttest.CheckNone
		},
		"an organisation beside the name": func(s *attesttest.Slot) {
			s.Tweak = func(c *x509.Certificate) { c.Subject = pkix.Name{CommonName: sig, Organization: []string{"b"}} }
		},
		"two common names": func(s *attesttest.Slot) {
			s.Tweak = func(c *x509.Certificate) {
				c.Subject = pkix.Name{ExtraNames: []pkix.AttributeTypeAndValue{{Type: commonName, Value: sig}, {Type: commonName, Value: aut}}}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			ev, err := run(t, []string{"sign"}, change)
			wantRefusal(t, ev, err, handoff.CodeProofInvalid)
		})
	}
	// A proof with no capability has none that the slot could be of.
	ev, err := run(t, nil, nil)
	wantRefusal(t, ev, err, handoff.CodeProofInvalid)
}

// Evidence of another key is returned with that key, so that check 8 answers with its own code, and what the
// card says of the source and the firmware is judged all the same.
func TestEvidenceOfAnotherKeyIsReturnedForCheckEight(t *testing.T) {
	m := newMaker(t, false)
	v := newVerifier(t, m.Bundle(t))
	file, other := subkey(t), subkey(t)
	ev, err := verifyCard(t, v, file, m.CardEvidence(t, other, nil))
	if err != nil {
		t.Fatal(err)
	}
	if ev.Key.Equal(keyOf(t, file).PublicKey()) || !ev.Key.Equal(keyOf(t, other).PublicKey()) {
		t.Error("the key is not the attested one")
	}
	ev, err = verifyCard(t, v, file, m.CardEvidence(t, other, with(attesttest.CardSource, attesttest.Integer(t, 0))))
	wantRefusal(t, ev, err, handoff.CodeProofInvalid)
	// The same key with another creation time is another subkey: its fingerprint is not that of the request.
	later := attesttest.SubkeyFile(t, keyOf(t, file).PublicKey(), made.Add(time.Second))
	ev, err = verifyCard(t, v, file, m.CardEvidence(t, later, nil))
	wantRefusal(t, ev, err, handoff.CodeProofInvalid)
}

// The chain uses the OpenPGP intermediates only. A piv chain offered as openpgp-card evidence is refused when
// the maker has one intermediate for each applet; the opposite is refused too.
func TestAPIVChainIsNotAnOpenPGPCardChain(t *testing.T) {
	m := newMaker(t, false)
	v := newVerifier(t, m.Bundle(t))
	file := subkey(t)
	fields := attesttest.CardFieldsOf(t, file)
	ev, err := verifyCard(t, v, file, m.PIVEvidence(t, keyOf(t, file).PublicKey(), attesttest.Slot{Subject: "YubiKey OPGP Attestation SIG", Card: &fields}))
	wantRefusal(t, ev, err, handoff.CodeProofInvalid)

	// Only the piv intermediate pinned for openpgp-card: the card's own chain does not pass.
	s := m.Spec()
	s.OpenPGPIntermediates = nil
	b, err := attest.NewBundle(s)
	if err != nil {
		t.Fatal(err)
	}
	ev, err = verifyCard(t, newVerifier(t, b), file, m.CardEvidence(t, file, nil))
	wantRefusal(t, ev, err, handoff.CodeProofInvalid)
	// And the piv intermediate in the openpgp group alone does not serve the openpgp chain.
	s = m.Spec()
	s.OpenPGPIntermediates = s.PIVIntermediates
	s.PIVIntermediates = nil // a bundle that holds one in both groups is refused
	b, err = attest.NewBundle(s)
	if err != nil {
		t.Fatal(err)
	}
	ev, err = verifyCard(t, newVerifier(t, b), file, m.CardEvidence(t, file, nil))
	wantRefusal(t, ev, err, handoff.CodeProofInvalid)
}

// With one intermediate that serves both applets and is pinned for both, the other applet's chain would
// pass for this one. The bundle refuses such a spec, so no verifier is made from it.
func TestASharedIntermediateIsRefusedBeforeAVerifierExists(t *testing.T) {
	m := newMaker(t, true)
	b, err := attest.NewBundle(m.Spec())
	if b != nil || !errors.Is(err, attest.ErrBundle) {
		t.Fatalf("bundle %v, error %v", b, err)
	}
	if v, err := openpgpcard.New(b); err == nil || v != nil {
		t.Errorf("a verifier from no bundle: %v, %v", v, err)
	}
}

// Every failure of the chain of the piv verifier is a failure here, with fields that are all right: an unpinned
// issuer, an expired or a not yet valid certificate, and the key that is not P-384.
func TestTheChainAndTheKeyAreChecked(t *testing.T) {
	m := newMaker(t, false)
	v := newVerifier(t, m.Bundle(t))
	file := subkey(t)
	fields := attesttest.CardFieldsOf(t, file)
	day := 24 * time.Hour
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	window := func(from, to time.Duration) func(c *x509.Certificate) {
		return func(c *x509.Certificate) { c.NotBefore, c.NotAfter = clock.Add(from), clock.Add(to) }
	}
	cases := map[string][]byte{
		"an unpinned issuer":           m.CardEvidence(t, file, func(s *attesttest.Slot) { s.UnpinnedIssuer = true }),
		"an expired leaf":              m.CardEvidence(t, file, func(s *attesttest.Slot) { s.Tweak = window(-2*day, -day) }),
		"a leaf that is not yet valid": m.CardEvidence(t, file, func(s *attesttest.Slot) { s.Tweak = window(day, 2*day) }),
		"an expired token":             m.CardEvidence(t, file, func(s *attesttest.Slot) { s.TokenTweak = window(-2*day, -day) }),
		"signed by another key":        m.CardEvidence(t, file, func(s *attesttest.Slot) { s.OtherSigner = true }),
		"a P-256 key":                  m.OpenPGPEvidenceWith(t, p256.Public(), attesttest.Slot{Card: &fields}),
		"an RSA key":                   m.OpenPGPEvidenceWith(t, rsaKey.Public(), attesttest.Slot{Card: &fields}),
		"a token with path length 1": m.CardEvidence(t, file, func(s *attesttest.Slot) {
			s.TokenTweak = func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = 1, false }
		}),
		"another maker's card":           newMaker(t, false).CardEvidence(t, file, nil),
		"a shape that is not the page's": []byte(`{"attestation":["AA=="]}`),
		"no evidence":                    nil,
	}
	for name, ev := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := verifyCard(t, v, file, ev)
			code := handoff.CodeProofInvalid
			if name == "a shape that is not the page's" || name == "no evidence" {
				code = handoff.CodeMalformed
			}
			wantRefusal(t, got, err, code)
		})
	}
}

// A chain that the evidence completes is refused: the entries from the third are not helpers.
func TestExtraEntriesAreNotHelpers(t *testing.T) {
	m := newMaker(t, false)
	s := m.Spec()
	opgp := s.OpenPGPIntermediates[0]
	s.OpenPGPIntermediates = nil
	b, err := attest.NewBundle(s)
	if err != nil {
		t.Fatal(err)
	}
	file := subkey(t)
	fields := attesttest.CardFieldsOf(t, file)
	leaf, token := m.OpenPGPChain(t, keyOf(t, file).PublicKey(), attesttest.Slot{Card: &fields})
	ev, err := verifyCard(t, newVerifier(t, b), file, attesttest.EvidenceJSON(t, leaf, token, opgp, s.Roots[0]))
	wantRefusal(t, ev, err, handoff.CodeProofInvalid)
	// With the right bundle an extra entry changes nothing.
	good, err := verifyCard(t, newVerifier(t, m.Bundle(t)), file, attesttest.EvidenceJSON(t, leaf, token, opgp))
	if err != nil || good == nil {
		t.Errorf("a good chain with an extra entry: %v", err)
	}
}

// The result is a copy.
func TestTheResultSharesNothing(t *testing.T) {
	m := newMaker(t, false)
	v := newVerifier(t, m.Bundle(t))
	file := subkey(t)
	evid := m.CardEvidence(t, file, nil)
	first, err := verifyCard(t, v, file, evid)
	if err != nil {
		t.Fatal(err)
	}
	first.Key.X.SetInt64(1) //nolint:staticcheck // the coordinates are the only way to change a key in place
	first.Details[attest.DetailPolicyRead] = "true"
	second, err := verifyCard(t, v, file, evid)
	if err != nil {
		t.Fatal(err)
	}
	if !second.Key.Equal(keyOf(t, file).PublicKey()) || second.Details[attest.DetailPolicyRead] != "false" {
		t.Errorf("a change to a returned value reached the next answer: %+v", second)
	}
}

// The faults of the caller are errors that are not refusals.
func TestFaultsOfTheCaller(t *testing.T) {
	m := newMaker(t, false)
	v := newVerifier(t, m.Bundle(t))
	file := subkey(t)
	ev := m.CardEvidence(t, file, nil)
	r, good := requestOf(file), proofOf(handoff.StoreOpenPGPCard, ev)
	var nilV *openpgpcard.Verifier
	var noCtx context.Context
	got, err := nilV.Verify(t.Context(), r, good, clock)
	wantPlainError(t, got, err)
	got, err = (&openpgpcard.Verifier{}).Verify(t.Context(), r, good, clock)
	wantPlainError(t, got, err)
	got, err = v.Verify(noCtx, r, good, clock)
	wantPlainError(t, got, err)
	got, err = v.Verify(done(), r, good, clock)
	wantPlainError(t, got, err)
	got, err = v.Verify(t.Context(), r, nil, clock)
	wantPlainError(t, got, err)
	for _, store := range []handoff.Store{handoff.StorePIV, handoff.StoreKMS, handoff.StoreSoftware, ""} {
		got, err = v.Verify(t.Context(), r, proofOf(store, ev), clock)
		wantPlainError(t, got, err)
	}
	for _, typ := range []handoff.Type{handoff.TypeX509, handoff.TypeSSH, ""} {
		p := proofOf(handoff.StoreOpenPGPCard, ev)
		p.Type = typ
		got, err = v.Verify(t.Context(), r, p, clock)
		wantPlainError(t, got, err)
	}
	for _, r := range []*handoff.Request{nil, {}, requestOf(nil), requestOf([]byte("no packet")), requestOf(file[:len(file)-1])} {
		got, err = v.Verify(t.Context(), r, good, clock)
		wantPlainError(t, got, err)
	}
	got, err = v.Verify(t.Context(), r, good, time.Time{})
	wantPlainError(t, got, err)
	if got, err := verifyCard(t, v, file, ev); err != nil || got == nil {
		t.Errorf("the good call after the faults: %v", err)
	}
}

func TestNewRefusesNoBundle(t *testing.T) {
	if v, err := openpgpcard.New(nil); err == nil || v != nil {
		t.Errorf("New(nil): %v, %v", v, err)
	}
	if zero, err := openpgpcard.New(&attest.Bundle{}); err == nil {
		file := subkey(t)
		got, err := verifyCard(t, zero, file, newMaker(t, false).CardEvidence(t, file, nil))
		wantPlainError(t, got, err)
	}
}

// 32 goroutines call one verifier on the same input; the results are compared with the first.
func TestConcurrentUse(t *testing.T) {
	m := newMaker(t, false)
	v := newVerifier(t, m.Bundle(t))
	file := subkey(t)
	evid := m.CardEvidence(t, file, nil)
	const n = 32
	results := make([]*handoff.Evidence, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], errs[i] = v.Verify(t.Context(), requestOf(file), proofOf(handoff.StoreOpenPGPCard, evid), clock)
		}()
	}
	wg.Wait()
	for i := range n {
		if errs[i] != nil {
			t.Fatalf("goroutine %d: %v", i, errs[i])
		}
		if !results[0].Key.Equal(results[i].Key) || !maps.Equal(results[0].Details, results[i].Details) {
			t.Errorf("goroutine %d got %+v, the first got %+v", i, results[i], results[0])
		}
	}
}

// The vectors: two openpgp-card cases are accepted, each with the slot of its capability. The one with a chain
// to another root is refused with proof-invalid. The one of an SSH CA key is not read: the verifier is for a subkey.
func TestTheEvidenceOfEveryOpenPGPCardVectorCase(t *testing.T) {
	b := attesttest.VectorBundle(t)
	v := newVerifier(t, b)
	// The slot of an accepted case; a refused case and the SSH CA key have none.
	want := map[string]string{
		"pgp-openpgp-card-valid":           "signature",
		"pgp-openpgp-card-authenticate":    "authentication",
		"pgp-openpgp-card-untrusted-chain": "",
		"ssh-openpgp-card":                 "",
	}
	seen := 0
	for _, stem := range attesttest.VectorEvidenceStems(t) {
		p := attesttest.VectorProof(t, stem)
		if p.Store != handoff.StoreOpenPGPCard {
			continue
		}
		seen++
		t.Run(stem, func(t *testing.T) {
			slot, ok := want[stem]
			if !ok {
				t.Fatal("a case that this test does not know")
			}
			r := attesttest.VectorRequest(t, stem)
			ev, err := v.Verify(t.Context(), r, p, clock)
			if p.Type != handoff.TypeOpenPGP {
				wantPlainError(t, ev, err)
				return
			}
			if slot == "" {
				wantRefusal(t, ev, err, handoff.CodeProofInvalid)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			packet, _, err := openpgp.SplitSubkeyFile(r.Files[handoff.FileSubkey], handoff.MaxPrimaries)
			if err != nil {
				t.Fatal(err)
			}
			s := keyOf(t, packet)
			if !ev.Key.Equal(s.PublicKey()) {
				t.Error("the key is not the attested key")
			}
			if ev.Firmware != "5.8.0" || ev.Serial != "12345678" || ev.TouchPolicy != "on" {
				t.Errorf("evidence %+v", ev)
			}
			if ev.PINPolicy != "" || ev.Unprotected || len(ev.SignPrincipals) != 0 {
				t.Errorf("the attestation of a card says none of these: %+v", ev)
			}
			details := map[string]string{
				attest.DetailSlot:          slot,
				attest.DetailSerial:        "12345678",
				attest.DetailFingerprint:   s.Fingerprint(),
				attest.DetailCreated:       s.Created().UTC().Format(time.RFC3339),
				attest.DetailFormFactor:    "1",
				attest.DetailPolicyRead:    "false",
				attest.DetailBundleVersion: b.Version(),
				attest.DetailBundleSHA256:  b.SHA256(),
			}
			if !maps.Equal(ev.Details, details) {
				t.Errorf("details %v, want %v", ev.Details, details)
			}
		})
	}
	if seen != len(want) {
		t.Errorf("%d openpgp-card cases in the vectors, want %d", seen, len(want))
	}
}

// The evidence of a piv vector offered as openpgp-card evidence: the other applet's chain does not pass.
func TestAPIVVectorIsNotAnOpenPGPCardVector(t *testing.T) {
	v := newVerifier(t, attesttest.VectorBundle(t))
	file := subkey(t)
	for _, stem := range attesttest.VectorEvidenceStems(t) {
		p := attesttest.VectorProof(t, stem)
		if p.Store != handoff.StorePIV {
			continue
		}
		p.Store, p.Type = handoff.StoreOpenPGPCard, handoff.TypeOpenPGP
		ev, err := v.Verify(t.Context(), requestOf(file), p, clock)
		wantRefusal(t, ev, err, handoff.CodeProofInvalid)
	}
}
