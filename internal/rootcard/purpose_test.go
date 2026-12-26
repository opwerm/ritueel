package rootcard

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"reflect"
	"slices"
	"testing"

	"connectrpc.com/connect"

	keyv1alpha1 "atoom.id/key/gen/atoom/key/v1alpha1"
	"atoom.id/key/purpose"
	"atoom.id/key/yubikey"
	"atoom.id/key/yubikey/yubikeytest"

	"ritueel.id/ritueel/internal/handoff/evidence/attest"
	"ritueel.id/ritueel/internal/handoff/evidence/attesttest"
	"ritueel.id/ritueel/internal/keystore/port"
)

// builtPurposes are the keys of a row that are built, with their slots in rows 2 to 6. Look names the column of
// each by its purpose.
var builtPurposes = []struct {
	name      string
	slots     map[int]string
	algorithm string
	signs     bool
}{
	{"x509-root", map[int]string{2: "82", 3: "86", 4: "8a", 5: "8e", 6: "92"}, "ES384", true},
	{"openpgp-primary", map[int]string{2: "83", 3: "87", 4: "8b", 5: "8f", 6: "93"}, "ES384", true},
	{"backup-recovery", map[int]string{2: "85", 3: "89", 4: "8d", 5: "91", 6: "95"}, "ECDH-P384", false},
}

// openFor opens the card for the key of a row and purpose.
func (b *bench) openFor(row int, name string, job Job) *Card {
	b.t.Helper()
	b.edit = func(o *Options) { o.Row, o.Purpose = row, name }
	return b.open(job)
}

func slotsOf(t *testing.T, c *Card) []SlotState {
	t.Helper()
	s, err := c.Look(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return s.Slots
}

// sameBut holds every root slot but one to what it was.
func sameBut(t *testing.T, before, after []SlotState, slot string) {
	t.Helper()
	if len(before) != 20 || len(after) != 20 {
		t.Fatalf("%d and %d root slots", len(before), len(after))
	}
	for i := range before {
		if before[i].Slot != slot && !reflect.DeepEqual(before[i], after[i]) {
			t.Errorf("slot %s changed: %+v, then %+v", before[i].Slot, before[i], after[i])
		}
	}
}

func slotOfState(t *testing.T, slots []SlotState, slot string) SlotState {
	t.Helper()
	i := slices.IndexFunc(slots, func(s SlotState) bool { return s.Slot == slot })
	if i < 0 {
		t.Fatalf("no slot %s", slot)
	}
	return slots[i]
}

// Each built purpose of rows 2 and 3 is born on one card, beside those before it, and no other slot changes: not at
// the birth, not at the delete of a half-born key, and not at the birth after it.
func TestEachPurposeIsBornInItsOwnSlot(t *testing.T) {
	b := newBench(t, ready())
	for _, row := range []int{2, 3} {
		for _, p := range builtPurposes {
			slot := p.slots[row]
			c := b.openFor(row, p.name, JobBirth)
			if c.Slot() != slot {
				t.Fatalf("row %d, %s: slot %s, want %s", row, p.name, c.Slot(), slot)
			}
			d := b.declared[0]
			if d.Name != p.name || d.Algorithm != p.algorithm || d.Slot != slot || d.PINPolicy != "always" ||
				d.TouchPolicy != "always" || d.Allows(purpose.Sign) != p.signs || d.Allows(purpose.Agree) == p.signs {
				t.Fatalf("row %d, %s: the driver was told %+v", row, p.name, d)
			}
			before := slotsOf(t, c)
			if out, err := c.WritePlaceholder(ctx, oldKey); err != nil || out != Changed {
				t.Fatal(row, p.name, out, err)
			}
			born, out, err := c.MakeKey(ctx, oldKey)
			if err != nil || out != Changed || born.Slot != slot || born.Evidence == nil || born.Evidence.Details["slot"] != slot {
				t.Fatal(row, p.name, out, err, born)
			}
			after := slotsOf(t, c)
			got := slotOfState(t, after, slot)
			if got.Row != row || got.Column != p.name || got.Key != Yes || got.PINPolicy != "always" || got.TouchPolicy != "always" ||
				got.Algorithm != "P-384" || got.Origin != "generated" || got.Certificate != Placeholder || !slices.Equal(got.SPKI, born.SPKI) {
				t.Errorf("row %d, %s: %+v", row, p.name, got)
			}
			sameBut(t, before, after, slot)
			if err := c.CheckAttestation(ctx, born.SPKI); err != nil {
				t.Error(row, p.name, err)
			}
			if out, err := c.DeleteHalfBorn(ctx, slot, born.SPKI, [][]byte{}, oldKey); err != nil || out != Changed {
				t.Fatal(row, p.name, out, err)
			}
			sameBut(t, before, slotsOf(t, c), slot)
			if _, out, err := c.MakeKey(ctx, oldKey); err != nil || out != Changed {
				t.Fatal(row, p.name, out, err)
			}
			sameBut(t, before, slotsOf(t, c), slot)
		}
	}
	secretsKept(t, b)
}

// An open of one key can do nothing to the key of another purpose or row on the same card.
func TestAnOpenDoesNotReachAnotherKey(t *testing.T) {
	b := newBench(t, ready())
	born := map[string]Born{}
	for _, p := range builtPurposes {
		k, _, err := b.openFor(2, p.name, JobBirth).MakeKey(ctx, oldKey)
		if err != nil {
			t.Fatal(p.name, err)
		}
		born[p.name] = k
	}
	for _, p := range builtPurposes {
		for _, row := range []int{2, 3} {
			c := b.openFor(row, p.name, JobBirth)
			before := slotsOf(t, c)
			asked := b.received(yubikeytest.DeleteKey) + b.received(yubikeytest.PutData)
			for name, k := range born {
				if k.Slot == c.Slot() {
					continue
				}
				_, err := c.DeleteHalfBorn(ctx, k.Slot, k.SPKI, [][]byte{}, oldKey)
				wantError(t, err, ErrJob, Unchanged, false, -1)
				// The attestation of another key is not one of this slot.
				if err := c.CheckAttestation(ctx, k.SPKI); err == nil {
					t.Error("row", row, p.name, "holds the key of", name)
				}
				err = c.setup.WriteCertificate(ctx, yubikey.CardCertificateWrite{Slot: k.Slot, Certificate: []byte("x")}, oldKey)
				if err == nil {
					t.Error("row", row, p.name, "wrote into the slot of", name)
				}
				if name != p.name {
					if _, err := c.setup.MakeKey(ctx, name, oldKey); err == nil {
						t.Error("row", row, p.name, "made", name)
					}
				}
			}
			if b.received(yubikeytest.DeleteKey)+b.received(yubikeytest.PutData) != asked {
				t.Error("row", row, p.name, ": a write reached the card")
			}
			sameBut(t, before, slotsOf(t, c), "")
		}
	}
}

// The rule of each job for each purpose, verb by verb: its own slot and purpose, and no other.
func TestTheRuleHoldsToOneSlotAndPurpose(t *testing.T) {
	// A slot of no built key makes nothing, also with an empty purpose.
	for _, slot := range []string{"9a", "84", "94", ""} {
		if rule(JobBirth, slot)(ctx, yubikey.CardCall{Verb: "MakeKey"}) == nil {
			t.Errorf("slot %q: MakeKey with an empty purpose is allowed", slot)
		}
	}
	for _, row := range []int{2, 3, 4, 5, 6} {
		for _, p := range builtPurposes {
			decl, err := port.CardPurposeNamed(row, p.name)
			if err != nil || decl.Slot != p.slots[row] {
				t.Fatal(row, p.name, decl.Slot, err)
			}
			allow := func(job Job, call yubikey.CardCall) bool { return rule(job, decl.Slot)(ctx, call) == nil }
			for _, verb := range []string{"WriteCertificate", "DeleteKey", "ReadUnacceptedAttestation"} {
				for _, other := range []string{"9a", "82", "83", "84", "85", "86", "87", "88", "89", "8b", "8d", "91", "95", ""} {
					if got := allow(JobBirth, yubikey.CardCall{Verb: verb, Slot: other}); got != (other == decl.Slot) {
						t.Errorf("row %d, %s: %s in slot %q is allowed: %v", row, p.name, verb, other, got)
					}
					if allow(JobSign, yubikey.CardCall{Verb: verb, Slot: other}) || allow(JobAdopt, yubikey.CardCall{Verb: verb, Slot: other}) {
						t.Errorf("row %d, %s: %s for another job", row, p.name, verb)
					}
				}
			}
			for _, other := range []string{"x509-root", "openpgp-primary", "ssh-break-glass", "backup-recovery", ""} {
				if got := allow(JobBirth, yubikey.CardCall{Verb: "MakeKey", Purpose: other}); got != (other == p.name) {
					t.Errorf("row %d, %s: MakeKey of %q is allowed: %v", row, p.name, other, got)
				}
			}
		}
	}
}

// What is not built, and what a key does not do, is refused before the driver starts.
func TestOpenRefusesAPurpose(t *testing.T) {
	for label, tc := range map[string]struct {
		row   int
		name  string
		job   Job
		want  error
		cause error
	}{
		"ssh, birth":          {3, "ssh-break-glass", JobBirth, ErrOptions, port.ErrCardNotBuilt},
		"ssh, signature":      {2, "ssh-break-glass", JobSign, ErrOptions, port.ErrCardNotBuilt},
		"ssh, adoption":       {2, "ssh-break-glass", JobAdopt, ErrOptions, port.ErrCardNotBuilt},
		"backup signs":        {2, "backup-recovery", JobSign, ErrJob, nil},
		"backup signs, row 3": {3, "backup-recovery", JobSign, ErrJob, nil},
		"an unknown purpose":  {2, "wrapping", JobBirth, ErrOptions, port.ErrCardPurpose},
		"the word for no key": {2, "empty", JobBirth, ErrOptions, port.ErrCardPurpose},
		"row 1":               {1, "x509-root", JobBirth, ErrOptions, port.ErrCardPurpose},
		"row 7":               {7, "backup-recovery", JobBirth, ErrOptions, port.ErrCardPurpose},
	} {
		o := Options{Serial: serial, Row: tc.row, Purpose: tc.name, Job: tc.job,
			start: func(yubikey.Options) (*yubikey.Service, error) {
				t.Errorf("%s: the driver was started", label)
				return nil, errors.New("no")
			}}
		c, err := Open(ctx, o)
		if c != nil || !errors.Is(err, tc.want) || (tc.cause != nil && !errors.Is(err, tc.cause)) {
			t.Errorf("%s: %v", label, err)
		}
	}
}

func TestSignWithTheX509Root(t *testing.T) {
	b := newBench(t, ready())
	born, _, err := b.openFor(3, "x509-root", JobBirth).MakeKey(ctx, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	c := b.openFor(3, "x509-root", JobSign)
	if err := c.Unlock(ctx, pin); err != nil {
		t.Fatal(err)
	}
	s, err := c.Signer(ctx, born.SPKI, func() {})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := s.Sign(nil, digest[:], crypto.SHA384)
	if err != nil || !ecdsa.VerifyASN1(s.Public().(*ecdsa.PublicKey), digest[:], sig) {
		t.Fatal(err)
	}
}

// The driver serves the backup recovery key to an agreement in the run that made it, after the PIN, and never to a
// signature. Package rootcard has no agreement yet, so the driver is asked itself.
func TestTheDriverAgreesInTheRunOfTheBirth(t *testing.T) {
	b := newBench(t, ready())
	c := b.openFor(2, "backup-recovery", JobBirth)
	born, _, err := c.MakeKey(ctx, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.svc.Unlocker().Unlock(context.Background(), slices.Clone(pin), yubikey.PINHoldSession); err != nil {
		t.Fatal(err)
	}
	peer, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.svc.Ecdh(ctx, connect.NewRequest(&keyv1alpha1.EcdhRequest{Purpose: "backup-recovery", PeerPublic: peer.PublicKey().Bytes()}))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParsePKIXPublicKey(born.SPKI)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := parsed.(*ecdsa.PublicKey).ECDH()
	if err != nil {
		t.Fatal(err)
	}
	want, err := peer.ECDH(pub)
	if err != nil || !slices.Equal(res.Msg.GetSharedSecret(), want) {
		t.Error("the card and the peer do not agree", err)
	}
	if _, err := c.svc.Sign(ctx, connect.NewRequest(&keyv1alpha1.SignRequest{Purpose: "backup-recovery", Digest: digest[:]})); err == nil {
		t.Error("the backup recovery key signed")
	}
}

// Each built purpose refuses a key whose attestation states another policy or another slot.
func TestAKeyOfAPurposeThatIsNotAccepted(t *testing.T) {
	for _, p := range builtPurposes {
		for name, claim := range map[string]func(*attesttest.Slot){
			"PIN once":     func(s *attesttest.Slot) { s.Policy = []byte{2, 2} },
			"touch never":  func(s *attesttest.Slot) { s.Policy = []byte{3, 1} },
			"another slot": func(s *attesttest.Slot) { s.Subject = "YubiKey PIV Attestation 88" },
		} {
			t.Run(p.name+", "+name, func(t *testing.T) {
				b := newBench(t, ready())
				b.claim = claim
				c := b.openFor(3, p.name, JobBirth)
				born, _, err := c.MakeKey(ctx, oldKey)
				wantError(t, err, ErrNotAccepted, Changed, false, -1)
				if born.Evidence != nil {
					t.Error("accepted")
				}
				if err := c.CheckAttestation(ctx, born.SPKI); !errors.Is(err, ErrNotAccepted) {
					t.Error(err)
				}
			})
		}
	}
}

// An attestation of a key that is not on P-384 is refused, also when the key is the one that was asked about.
func TestAnotherAlgorithmIsNotAccepted(t *testing.T) {
	for _, p := range builtPurposes {
		for _, curve := range []elliptic.Curve{elliptic.P384(), elliptic.P256()} {
			key, err := ecdsa.GenerateKey(curve, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			b := newBench(t, ready())
			maker := attesttest.NewMaker(t, attesttest.MakerOptions{TokenECDSA: true, Now: b.now})
			leaf, token := maker.PIVChain(t, &key.PublicKey, attesttest.Slot{
				Subject: "YubiKey PIV Attestation " + p.slots[2], Firmware: []byte{5, 7, 4},
				Serial: []byte{0x02, 0x03, 0x74, 0xcb, 0xb1}, Policy: []byte{3, 2},
			})
			b.edit = func(o *Options) {
				o.Row, o.Purpose = 2, p.name
				o.attest = func([]byte, []byte) ([]byte, []byte, *attest.Bundle, error) { return leaf, token, maker.Bundle(t), nil }
			}
			c := b.open(JobBirth)
			err = c.accept(ctx, &Born{Slot: c.Slot(), SPKI: spki})
			// The control: the same attestation of a key on P-384 is accepted.
			if (curve == elliptic.P384()) != (err == nil) {
				t.Errorf("%s, %s: %v", p.name, curve.Params().Name, err)
			}
		}
	}
}
