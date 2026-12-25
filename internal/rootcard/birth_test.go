package rootcard

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"atoom.id/key/yubikey"
	"atoom.id/key/yubikey/yubikeytest"

	"ritueel.id/ritueel/internal/handoff/evidence/attest"
	"ritueel.id/ritueel/internal/handoff/evidence/attesttest"
)

// secretsKept says that a birth or a signature left the PUK, the management key and the PIN as they were.
func secretsKept(t *testing.T, b *bench) {
	t.Helper()
	st := b.sim.State()
	if !b.sim.PINIs(pin) || !b.sim.PUKIs(puk) || !b.sim.ManagementKeyIs(oldKey) || st.PUK.TriesLeft != 3 {
		t.Error("a secret of the card changed")
	}
	if b.received(yubikeytest.ChangeReference)+b.received(yubikeytest.ResetRetryCounter)+b.received(yubikeytest.SetManagementKey) != 0 {
		t.Error("a PIN, a PUK or a management key was set")
	}
}

func TestBirth(t *testing.T) {
	b := newBench(t, ready())
	c := b.open(JobBirth)
	if out, err := c.WritePlaceholder(ctx, oldKey); err != nil || out != Changed {
		t.Fatal(out, err)
	}
	written := b.received(yubikeytest.PutData)
	if out, err := c.WritePlaceholder(ctx, oldKey); err != nil || out != Unchanged {
		t.Fatal(out, err)
	}
	if b.received(yubikeytest.PutData) != written {
		t.Error("the placeholder was written again")
	}
	born, out, err := c.MakeKey(ctx, oldKey)
	if err != nil || out != Changed {
		t.Fatal(out, err)
	}
	if born.Slot != "83" || born.Evidence == nil || born.Evidence.Serial != "7654321" || len(born.Attestation) == 0 || len(born.Signer) == 0 {
		t.Fatalf("%+v", born)
	}
	// The attestation is the one that MakeKey of the driver gave: the card is not asked again. 0xF9 is ATTEST.
	if n := b.received(yubikeytest.Command(0xF9)); n != 1 {
		t.Errorf("the card was asked for an attestation %d times", n)
	}
	s, slot := look(t, c)
	if slot.Key != Yes || slot.PINPolicy != "always" || slot.TouchPolicy != "always" || slot.Origin != "generated" ||
		slot.Algorithm != "P-384" || slot.Certificate != Placeholder || !slices.Equal(slot.SPKI, born.SPKI) {
		t.Errorf("%+v", slot)
	}
	for _, other := range s.Slots {
		if other.Slot != "83" && (other.Key != No || other.Certificate != NoCertificate) {
			t.Errorf("slot %s was written", other.Slot)
		}
	}
	_, out, err = c.MakeKey(ctx, oldKey)
	if out != Unchanged || err == nil || b.received(yubikeytest.GenerateKey) != 1 {
		t.Error("a second key in the slot:", out, err)
	}
	secretsKept(t, b)
}

// The chain of the simulated card does not pass ritueel's check as it is: its attestation certificate has no path
// length. So the tests reissue it. When this test fails, take the chain of the card and the maker of Sim.Vendor in
// the place of the reissue, here and in package rootcardtest.
func TestTheSimulatedTokenHasNoPathLength(t *testing.T) {
	b := newBench(t, ready())
	b.edit = func(o *Options) {
		o.attest = func(leaf, signer []byte) ([]byte, []byte, *attest.Bundle, error) {
			v := b.sim.Vendor()
			spec := attest.BundleSpec{Version: "simulated", Roots: [][]byte{v.Root.Raw}}
			for _, c := range v.Intermediates {
				spec.PIVIntermediates = append(spec.PIVIntermediates, c.Raw)
			}
			trust, err := attest.NewBundle(spec)
			return leaf, signer, trust, err
		}
		o.now = time.Now
	}
	_, _, err := b.open(JobBirth).MakeKey(ctx, oldKey)
	if !errors.Is(err, ErrNotAccepted) || !strings.Contains(err.Error(), "path length 0") {
		t.Fatal(err)
	}
}

func TestAnotherCertificateIsLeft(t *testing.T) {
	b := newBench(t, ready())
	setup, err := b.raw().CardSetup()
	if err != nil {
		t.Fatal(err)
	}
	if err := setup.WriteCertificate(ctx, yubikey.CardCertificateWrite{Slot: "83", Certificate: []byte("something else")}, oldKey); err != nil {
		t.Fatal(err)
	}
	c := b.open(JobBirth)
	written := b.received(yubikeytest.PutData)
	_, err = c.WritePlaceholder(ctx, oldKey)
	wantError(t, err, ErrOccupied, Unchanged, false, -1)
	if _, slot := look(t, c); slot.Certificate != OtherCertificate || b.received(yubikeytest.PutData) != written {
		t.Error(slot.Certificate)
	}
}

func TestAKeyThatIsNotAccepted(t *testing.T) {
	for name, claim := range map[string]func(*attesttest.Slot){
		"PIN once":         func(s *attesttest.Slot) { s.Policy = []byte{2, 2} },
		"touch never":      func(s *attesttest.Slot) { s.Policy = []byte{3, 1} },
		"another card":     func(s *attesttest.Slot) { s.Serial = []byte{0x02, 0x01, 0x05} },
		"another slot":     func(s *attesttest.Slot) { s.Subject = "YubiKey PIV Attestation 87" },
		"old firmware":     func(s *attesttest.Slot) { s.Firmware = []byte{5, 7, 3} },
		"no policy":        func(s *attesttest.Slot) { s.Omit = map[string]bool{attesttest.ExtPolicy: true} },
		"the pinned maker": nil,
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t, ready())
			b.claim = claim
			if claim == nil {
				// ritueel's own check with the pinned set of the real maker.
				b.edit = func(o *Options) { o.attest = nil }
			}
			c := b.open(JobBirth)
			born, out, err := c.MakeKey(ctx, oldKey)
			if out != Changed {
				t.Error(out)
			}
			wantError(t, err, ErrNotAccepted, Changed, false, -1)
			if born.Evidence != nil || len(born.SPKI) == 0 {
				t.Fatalf("%+v", born)
			}
			if out, err := c.DeleteHalfBorn(ctx, born.Slot, born.SPKI, [][]byte{}, oldKey); err != nil || out != Changed {
				t.Fatal(out, err)
			}
		})
	}
}

func TestDeleteOfAHalfBornKey(t *testing.T) {
	b := newBench(t, ready())
	first := b.born()
	c := b.open(JobBirth)
	if out, err := c.WritePlaceholder(ctx, oldKey); err != nil || out != Changed {
		t.Fatal(out, err)
	}
	other, err := x509.MarshalPKIXPublicKey(attesttest.P384(t).Public())
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.DeleteHalfBorn(ctx, "83", other, [][]byte{}, oldKey)
	wantError(t, err, nil, Unchanged, false, -1)
	if errors.Is(err, ErrAbsent) {
		t.Error("another key read as none:", err)
	}
	_, err = c.DeleteHalfBorn(ctx, "83", nil, [][]byte{}, oldKey)
	wantError(t, err, nil, Unchanged, false, -1)
	_, err = c.DeleteHalfBorn(ctx, "87", first.SPKI, [][]byte{}, oldKey)
	wantError(t, err, ErrJob, Unchanged, false, -1)
	// A key that the bundle holds is a finished root, placeholder or not.
	asked := b.received(yubikeytest.AnyCommand)
	_, err = c.DeleteHalfBorn(ctx, "83", first.SPKI, [][]byte{other, first.SPKI}, oldKey)
	wantError(t, err, ErrBundleKey, Unchanged, false, -1)
	_, err = c.DeleteHalfBorn(ctx, "83", first.SPKI, nil, oldKey)
	wantError(t, err, ErrOptions, Unchanged, false, -1)
	// An entry that cannot be read may be that key in another form.
	text := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: first.SPKI})
	for _, held := range [][]byte{nil, text, []byte(base64.StdEncoding.EncodeToString(first.SPKI))} {
		_, err = c.DeleteHalfBorn(ctx, "83", first.SPKI, [][]byte{other, held}, oldKey)
		wantError(t, err, ErrOptions, Unchanged, false, -1)
	}
	if b.received(yubikeytest.AnyCommand) != asked || b.received(yubikeytest.DeleteKey) != 0 {
		t.Fatal("a delete reached the card")
	}
	if out, err := c.DeleteHalfBorn(ctx, "83", first.SPKI, [][]byte{other}, oldKey); err != nil || out != Changed {
		t.Fatal(out, err)
	}
	if _, slot := look(t, c); slot.Key != No || slot.Certificate != Placeholder {
		t.Errorf("%+v", slot)
	}
	// Now the slot holds no key.
	_, err = c.DeleteHalfBorn(ctx, "83", first.SPKI, [][]byte{}, oldKey)
	wantError(t, err, ErrAbsent, Unchanged, false, -1)
	secretsKept(t, b)
}

func TestAStoppedBirth(t *testing.T) {
	for name, tc := range map[string]struct {
		after bool
		key   Answer
	}{"pulled before": {false, No}, "pulled after": {true, Yes}} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t, ready())
			c := b.open(JobBirth)
			point := yubikeytest.Point{Command: yubikeytest.GenerateKey}
			if tc.after {
				b.sim.PullAfter(point)
			} else {
				b.sim.PullBefore(point)
			}
			_, out, err := c.MakeKey(ctx, oldKey)
			if out != Unknown || !errors.Is(err, yubikey.ErrCardOutcomeUnknown) {
				t.Fatal(out, err)
			}
			b.sim.Insert()
			c = b.open(JobBirth)
			_, slot := look(t, c)
			if slot.Key != tc.key {
				t.Fatal(slot.Key)
			}
			if tc.key == Yes {
				if out, err := c.DeleteHalfBorn(ctx, "83", slot.SPKI, [][]byte{}, oldKey); err != nil || out != Changed {
					t.Fatal(out, err)
				}
			}
			secretsKept(t, b)
		})
	}
}

func TestStopsOfTheOtherWrites(t *testing.T) {
	b := newBench(t, ready())
	c := b.open(JobBirth)
	// The certificate is sent in parts. A card pulled after the first part has nothing.
	b.sim.PullAfter(yubikeytest.Point{Command: yubikeytest.PutData})
	out, err := c.WritePlaceholder(ctx, oldKey)
	if out != Unchanged || err == nil {
		t.Fatal(out, err)
	}
	b.sim.Insert()
	if _, slot := look(t, c); slot.Certificate != NoCertificate {
		t.Fatal(slot.Certificate)
	}
	// Pulled after the last part, it has the certificate, and nobody was told.
	b.sim.PullAfter(yubikeytest.Point{Command: yubikeytest.PutData, N: 2})
	out, err = c.WritePlaceholder(ctx, oldKey)
	if out != Unknown || err == nil {
		t.Fatal(out, err)
	}
	b.sim.Insert()
	if _, slot := look(t, c); slot.Certificate != Placeholder {
		t.Fatal(slot.Certificate)
	}
	born, _, err := c.MakeKey(ctx, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	b.sim.PullAfter(yubikeytest.Point{Command: yubikeytest.DeleteKey})
	out, err = c.DeleteHalfBorn(ctx, "83", born.SPKI, [][]byte{}, oldKey)
	if out != Unknown || err == nil {
		t.Fatal(out, err)
	}
	b.sim.Insert()
	if _, slot := look(t, c); slot.Key != No || slot.Certificate != Placeholder {
		t.Errorf("%+v", slot)
	}
}

func TestNoTouchAndAWrongKeyAtABirth(t *testing.T) {
	b := newBench(t, ready())
	c := b.open(JobBirth)
	_, out, err := c.MakeKey(ctx, badKey)
	if out != Unchanged || err == nil {
		t.Fatal(out, err)
	}
	b.sim.NoTouch()
	_, out, err = c.MakeKey(ctx, oldKey)
	if out != Unchanged || !errors.Is(err, yubikey.ErrCardNoTouch) {
		t.Fatal(out, err)
	}
	b.sim.Touch()
	asked := b.received(yubikeytest.Authenticate)
	_, _, err = c.MakeKey(ctx, oldKey)
	wantError(t, err, ErrSentBefore, Unchanged, false, -1)
	_, err = c.WritePlaceholder(ctx, oldKey)
	wantError(t, err, ErrSentBefore, Unchanged, false, -1)
	some, err := x509.MarshalPKIXPublicKey(attesttest.P384(t).Public())
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.DeleteHalfBorn(ctx, "83", some, [][]byte{}, badKey)
	wantError(t, err, ErrSentBefore, Unchanged, false, -1)
	if b.received(yubikeytest.Authenticate) != asked || b.received(yubikeytest.GenerateKey)+b.received(yubikeytest.PutData) != 0 {
		t.Error("a refused key was sent again, or something was written")
	}
	secretsKept(t, b)
}
