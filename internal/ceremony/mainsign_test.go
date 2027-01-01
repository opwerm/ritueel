package ceremony_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootcard/rootcardtest"
)

const (
	rsPIN    = "48151623"
	rsSerial = 101
)

var (
	rsAt     = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	rsDigest = sha512.Sum384([]byte("made-up content"))
)

// rsKit is a simulated root card with a born published key, the certificate of that key, and what the signer says.
type rsKit struct {
	t      *testing.T
	card   *rootcardtest.Card
	cert   []byte
	said   []string
	asked  int
	answer string
	opens  int
	// unlocks counts the calls that give the card a PIN. The card's count of VERIFY also holds the looks at the tries.
	unlocks int
	// onOpen runs after a card was opened.
	onOpen func()
	// noSigner, when set, is what the card says to a request for the signer.
	noSigner error
	// firmware, when set, is what the card says of its firmware.
	firmware string
}

func (c rsCard) Look(ctx context.Context) (rootcard.State, error) {
	s, err := c.Card.Look(ctx)
	if c.k.firmware != "" {
		s.Firmware = c.k.firmware
	}
	return s, err
}

func (c rsCard) Signer(ctx context.Context, attested []byte, touch func()) (crypto.Signer, error) {
	if c.k.noSigner != nil {
		return nil, c.k.noSigner
	}
	return c.Card.Signer(ctx, attested, touch)
}

// rsCard counts the PINs that go to the card.
type rsCard struct {
	*rootcard.Card
	k *rsKit
}

func (c rsCard) Unlock(ctx context.Context, pin []byte) error {
	c.k.unlocks++
	return c.Card.Unlock(ctx, pin)
}

// tries is the number of tries of the PIN that the card says it has left.
func (k *rsKit) tries() int {
	k.t.Helper()
	c := k.card.Open(rootcard.JobSign)
	defer func() { _ = c.Close() }()
	st, err := c.Look(context.Background())
	if err != nil {
		k.t.Fatal(err)
	}
	return st.PIN.TriesLeft
}

func (k *rsKit) PIN(_ context.Context, card, serial string) ([]byte, error) {
	k.asked++
	if card != "root-a" || serial != "101" {
		k.t.Errorf("the PIN was asked for %q, serial %q", card, serial)
	}
	return []byte(k.answer), nil
}

// rsBirth makes a key on the card and the certificate that the key signs itself.
func rsBirth(t *testing.T, c *rootcardtest.Card) []byte {
	t.Helper()
	ctx := context.Background()
	birth := c.Open(rootcard.JobBirth)
	born, _, err := birth.MakeKey(ctx, mmkKeys[0])
	if err != nil {
		t.Fatal(err)
	}
	_ = birth.Close()
	sign := c.Open(rootcard.JobSign)
	if err := sign.Unlock(ctx, []byte(rsPIN)); err != nil {
		t.Fatal(err)
	}
	s, err := sign.Signer(ctx, born.SPKI, func() {})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := openpgp.PlanPersonPrimary(s.Public(), openpgp.PersonPrimaryParams{CreationTime: rsAt, CeremonyTime: rsAt,
		ExpiresAt: rsAt.AddDate(3, 0, 0), UserIDs: []openpgp.NewIdentity{{Name: "Quokka Tester", Address: "quokka@example.org"}}})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := openpgp.NewPersonPrimary(rand.Reader, s, plan)
	if err != nil {
		t.Fatal(err)
	}
	_ = sign.Close()
	return cert
}

func rsNew(t *testing.T) *rsKit {
	t.Helper()
	c := rootcardtest.New(t, rootcardtest.Options{Serial: rsSerial, PIN: rsPIN, PUK: "87654321", ManagementKey: mmkKeys[0]})
	return &rsKit{t: t, card: c, cert: rsBirth(t, c), answer: rsPIN}
}

func (k *rsKit) in() ceremony.RootSignerIn {
	return ceremony.RootSignerIn{
		Card: "root-a", Serial: "101", Row: 2, Certificate: k.cert, DayCardSerial: "202", MinFirmware: "5.7.4", Touches: 2,
		Prompts: k, Say: func(format string, args ...any) { k.said = append(k.said, fmt.Sprintf(format, args...)) },
		Open: func(ctx context.Context, serial uint32, row int) (ceremony.RootSignCard, error) {
			if serial != rsSerial || row != 2 {
				return nil, rootcard.ErrNoCard
			}
			k.opens++
			c, err := rootcard.Open(ctx, k.card.Options(rootcard.JobSign))
			if err != nil {
				return nil, err
			}
			k.t.Cleanup(func() { _ = c.Close() })
			if k.onOpen != nil {
				k.onOpen()
			}
			return rsCard{Card: c, k: k}, nil
		},
	}
}

func (k *rsKit) signer(edit ...func(*ceremony.RootSignerIn)) *ceremony.RootSigner {
	k.t.Helper()
	in := k.in()
	for _, e := range edit {
		e(&in)
	}
	r, err := ceremony.NewRootSigner(in)
	if err != nil {
		k.t.Fatal(err)
	}
	k.t.Cleanup(r.Release)
	return r
}

// opened is a signer after its proof and its second open, with the key that the card gave.
func (k *rsKit) opened() (*ceremony.RootSigner, crypto.Signer) {
	k.t.Helper()
	r := k.signer()
	if err := r.Prove(context.Background()); err != nil {
		k.t.Fatal(err)
	}
	s, err := r.Open(context.Background())
	if err != nil {
		k.t.Fatal(err)
	}
	return r, s
}

// quiet fails when a line or an error holds a secret.
func (k *rsKit) quiet(errs ...error) {
	k.t.Helper()
	text := strings.Join(k.said, "\n")
	for _, e := range errs {
		if e != nil {
			text += "\n" + e.Error()
		}
	}
	for _, secret := range []string{rsPIN, "999999", "87654321"} {
		if strings.Contains(text, secret) {
			k.t.Errorf("a secret is in a text: %s", text)
		}
	}
}

func rsSign(r *ceremony.RootSigner, s crypto.Signer, what string) ([]byte, error) {
	if err := r.Next(what); err != nil {
		return nil, err
	}
	return s.Sign(nil, rsDigest[:], crypto.SHA384)
}

func rsStopped(t *testing.T, err error, at ceremony.RootStopPoint) {
	t.Helper()
	var stop *ceremony.RootStopError
	if !errors.As(err, &stop) || stop.Point != at || !strings.Contains(stop.Msg, "no key was changed on the root card") {
		t.Errorf("not a stop at %s: %v", at, err)
	}
}

func TestRootSignerSignsTwice(t *testing.T) {
	k := rsNew(t)
	r := k.signer()
	if err := r.Prove(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r.IsOpen() || k.asked != 1 || k.unlocks != 1 {
		t.Fatalf("after the proof: open %v, asked %d, PIN given %d times", r.IsOpen(), k.asked, k.unlocks)
	}
	held := ceremony.HeldRootPIN(r)
	s, err := r.Open(context.Background())
	if err != nil || !r.IsOpen() || k.unlocks != 2 {
		t.Fatal(err, r.IsOpen(), k.unlocks)
	}
	if _, err := r.Open(context.Background()); err == nil {
		t.Error("the card was opened a second time")
	}
	if _, err := s.Sign(nil, rsDigest[:], crypto.SHA384); err == nil || len(k.said) != 0 {
		t.Error("a signature that was not announced was made")
	}
	asked := k.card.Received(rootcardtest.Authenticate)
	for _, what := range []string{"the binding of a made-up subkey", "the binding of another"} {
		sig, err := rsSign(r, s, what)
		if err != nil || !ecdsa.VerifyASN1(s.Public().(*ecdsa.PublicKey), rsDigest[:], sig) {
			t.Fatal(err)
		}
	}
	want := []string{
		"touch 1 of 2: touch the root card root-a, serial 101, when it blinks, to sign the binding of a made-up subkey",
		"touch 2 of 2: touch the root card root-a, serial 101, when it blinks, to sign the binding of another",
	}
	if !slices.Equal(k.said, want) || k.card.Received(rootcardtest.Authenticate)-asked != 2 {
		t.Errorf("lines %q, commands %d", k.said, k.card.Received(rootcardtest.Authenticate)-asked)
	}
	if err := r.Next("a third"); err == nil {
		t.Error("a third signature was announced")
	}
	if err := r.Close(); err != nil || r.IsOpen() {
		t.Fatal(err)
	}
	if _, err := s.Sign(nil, rsDigest[:], crypto.SHA384); !errors.Is(err, rootcard.ErrEnded) {
		t.Error("a signature after close:", err)
	}
	// open again: the old signer stays dead and the PIN is not asked again
	again, err := r.Open(context.Background())
	if err != nil || k.asked != 1 {
		t.Fatal(err)
	}
	if _, err := s.Sign(nil, rsDigest[:], crypto.SHA384); !errors.Is(err, rootcard.ErrEnded) || again == nil {
		t.Error("the signer of an earlier open signed:", err)
	}
	r.Release()
	if r.IsOpen() || !bytes.Equal(held, make([]byte, len(rsPIN))) || ceremony.HeldRootPIN(r) != nil {
		t.Error("the PIN was not wiped")
	}
	if _, err := r.Open(context.Background()); err == nil {
		t.Error("opened after Release")
	}
	k.quiet()
}

// The binding that the adopted issuer makes with this signer verifies under the certificate of the published key.
func TestRootSignerBindsASubkey(t *testing.T) {
	k := rsNew(t)
	r, s := k.opened()
	key, err := openpgp.ParseHeldDigest(fmt.Sprintf("%x", sha256.Sum256(k.cert)))
	if err != nil {
		t.Fatal(err)
	}
	read, err := openpgp.ReadForeignCertificate(k.cert, key)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := openpgp.NewAdoptedIssuer(read, s)
	if err != nil {
		t.Fatal(err)
	}
	primary, err := openpgp.AdoptedPrimaryKey(read)
	if err != nil {
		t.Fatal(err)
	}
	private, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := openpgp.NewSubkey(&private.PublicKey, rsAt)
	if err != nil {
		t.Fatal(err)
	}
	backs, err := openpgp.BackSign(rsDigestSigner{private}, sub, []*openpgp.PrimaryKey{primary}, rsAt)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Next("a binding"); err != nil {
		t.Fatal(err)
	}
	b, err := openpgp.BindAdoptedSubkey(rand.Reader, issuer, openpgp.AdoptedBindParams{CeremonyTime: rsAt.Add(time.Hour),
		Subkey: sub.Packet(), BackSig: backs[0], Capability: "sign"})
	if err != nil {
		t.Fatal(err)
	}
	// MergeBindings reads the result again, which verifies every signature under the certificate
	if _, err := openpgp.MergeBindings(k.cert, key, b); err != nil {
		t.Fatal(err)
	}
}

type rsDigestSigner struct{ k *ecdsa.PrivateKey }

func (s rsDigestSigner) Sign(digest []byte) ([]byte, error) {
	r, v, err := ecdsa.Sign(rand.Reader, s.k, digest)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 96)
	r.FillBytes(out[:48])
	v.FillBytes(out[48:])
	return out, nil
}

func TestRootSignerRefusesBeforeThePIN(t *testing.T) {
	// a certificate of a key that is in no card
	private, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := openpgp.PlanPersonPrimary(&private.PublicKey, openpgp.PersonPrimaryParams{CreationTime: rsAt, CeremonyTime: rsAt,
		ExpiresAt: rsAt.AddDate(3, 0, 0), UserIDs: []openpgp.NewIdentity{{Name: "Quokka Tester", Address: "quokka@example.org"}}})
	if err != nil {
		t.Fatal(err)
	}
	other, err := openpgp.NewPersonPrimary(rand.Reader, private, plan)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		edit   func(k *rsKit, in *ceremony.RootSignerIn)
		reason string
		words  string
	}{
		"no such card": {func(_ *rsKit, in *ceremony.RootSignerIn) { in.Serial = "999" }, ceremony.ReasonCardUnknown, "was not found"},
		"another serial": {func(k *rsKit, in *ceremony.RootSignerIn) {
			open := in.Open
			in.Serial, in.Open = "999", func(ctx context.Context, _ uint32, row int) (ceremony.RootSignCard, error) {
				return open(ctx, rsSerial, row)
			}
		}, ceremony.ReasonCardUnknown, "is not the card of the plan"},
		"factory secret": {func(_ *rsKit, in *ceremony.RootSignerIn) { in.Open = rsFails(rootcard.ErrFactory) }, ceremony.ReasonPINDefault, "factory"},
		"old firmware":   {func(_ *rsKit, in *ceremony.RootSignerIn) { in.Open = rsFails(rootcard.ErrFirmware) }, ceremony.ReasonFirmwareOld, "older"},
		"older than the policy": {func(_ *rsKit, in *ceremony.RootSignerIn) { in.MinFirmware = "9.0.0" }, ceremony.ReasonFirmwareOld,
			"policy"},
		"another key": {func(_ *rsKit, in *ceremony.RootSignerIn) { in.Certificate = other }, ceremony.ReasonCardUnknown,
			"does not hold the published key"},
	} {
		t.Run(name, func(t *testing.T) {
			k := rsNew(t)
			r := k.signer(func(in *ceremony.RootSignerIn) { tc.edit(k, in) })
			err := r.Prove(context.Background())
			if err == nil || !slices.Contains(rsReasons(err), tc.reason) || !strings.Contains(err.Error(), tc.words) ||
				!strings.Contains(err.Error(), "no key was changed on the root card") {
				t.Errorf("%v (%v)", err, rsReasons(err))
			}
			if k.asked != 0 || k.unlocks != 0 || r.IsOpen() {
				t.Error("the PIN was asked or sent, or the card stayed open")
			}
			if _, err := r.Open(context.Background()); err == nil {
				t.Error("opened after a refusal")
			}
			k.quiet(err)
		})
	}
}

func TestRootSignerRefusesTheDayCard(t *testing.T) {
	k := rsNew(t)
	in := k.in()
	in.DayCardSerial = "101"
	if _, err := ceremony.NewRootSigner(in); err == nil || !slices.Contains(rsReasons(err), ceremony.ReasonCardUnknown) {
		t.Error(err)
	}
}

func TestRootSignerPINNotTaken(t *testing.T) {
	t.Run("one try left", func(t *testing.T) {
		k := rsNew(t)
		wrong := k.card.Open(rootcard.JobSign)
		_ = wrong.Unlock(context.Background(), []byte("999999"))
		_ = wrong.Close()
		if n := k.tries(); n != 2 {
			t.Fatal(n)
		}
		err := k.signer().Prove(context.Background())
		if !slices.Contains(rsReasons(err), ceremony.ReasonPINTriesLow) || !strings.Contains(err.Error(), "ritueel cards check-pin ") {
			t.Error(err)
		}
		if k.asked != 0 || k.unlocks != 0 || k.tries() != 2 {
			t.Error("the PIN was asked or sent")
		}
	})
	t.Run("wrong", func(t *testing.T) {
		k := rsNew(t)
		k.answer = "999999"
		r := k.signer()
		err := r.Prove(context.Background())
		if !slices.Contains(rsReasons(err), ceremony.ReasonWrongPIN) || !strings.Contains(err.Error(), "no key was changed") {
			t.Error(err)
		}
		if again := r.Prove(context.Background()); !errors.Is(again, err) {
			t.Error("a second proof:", again)
		}
		if k.asked != 1 || k.unlocks != 1 || k.tries() != 2 || r.IsOpen() || ceremony.HeldRootPIN(r) != nil {
			t.Error("the wrong PIN was asked or sent again, or kept")
		}
		k.quiet(err)
	})
}

func TestRootSignerStopsAtASignature(t *testing.T) {
	for name, tc := range map[string]struct {
		at     ceremony.RootStopPoint
		before func(k *rsKit)
		cancel bool
	}{
		"missed touch": {ceremony.RootStopTouch, func(k *rsKit) { k.card.NoTouch() }, false},
		"pulled before the command": {ceremony.RootStopNotAsked, func(k *rsKit) {
			k.card.PullBefore(rootcardtest.Point{Command: rootcardtest.Verify})
		}, false},
		"unknown answer": {ceremony.RootStopUnknown, func(k *rsKit) {
			k.card.PullAfter(rootcardtest.Point{Command: rootcardtest.Authenticate})
		}, false},
		"interrupted": {ceremony.RootStopNotAsked, func(*rsKit) {}, true},
	} {
		t.Run(name, func(t *testing.T) {
			k := rsNew(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r := k.signer()
			if err := r.Prove(ctx); err != nil {
				t.Fatal(err)
			}
			held := ceremony.HeldRootPIN(r)
			s, err := r.Open(ctx)
			if err != nil {
				t.Fatal(err)
			}
			tc.before(k)
			if tc.cancel {
				cancel()
			}
			sig, err := rsSign(r, s, "a binding")
			if sig != nil {
				t.Fatal("signed")
			}
			rsStopped(t, err, tc.at)
			if r.IsOpen() || !errors.Is(r.Stopped(), err) || !bytes.Equal(held, make([]byte, len(rsPIN))) {
				t.Error("the card stayed open, or the PIN was kept")
			}
			k.card.Touch()
			k.card.Insert()
			asked, lines, opens := k.card.Received(rootcardtest.Authenticate), len(k.said), k.opens
			if _, again := rsSign(r, s, "a binding"); !errors.Is(again, err) {
				t.Error("a second signature:", again)
			}
			if _, again := s.Sign(nil, rsDigest[:], crypto.SHA384); !errors.Is(again, err) {
				t.Error("the signer went on:", again)
			}
			if _, again := r.Open(context.Background()); !errors.Is(again, err) {
				t.Error("opened again:", again)
			}
			if k.card.Received(rootcardtest.Authenticate) != asked || len(k.said) != lines || k.opens != opens {
				t.Error("the card was asked again")
			}
			k.quiet(err)
		})
	}
}

// A card that gives no signer for the key stops the proof, before the run writes anything: no line, no signature.
// A run that is interrupted between two signatures does not say that nothing was signed.
func TestRootSignerInterruptedAfterASignature(t *testing.T) {
	k := rsNew(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := k.signer()
	if err := r.Prove(ctx); err != nil {
		t.Fatal(err)
	}
	s, err := r.Open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rsSign(r, s, "a binding"); err != nil {
		t.Fatal(err)
	}
	cancel()
	_, err = rsSign(r, s, "another")
	rsStopped(t, err, ceremony.RootStopNotAsked)
	if msg := err.Error(); strings.Contains(strings.ReplaceAll(msg, "nothing was signed for it", ""), "nothing was signed") ||
		!strings.Contains(msg, "1 signature of the root card was made before it") {
		t.Error(msg)
	}
}

func TestRootSignerAsksForTheSignerAtTheProof(t *testing.T) {
	k := rsNew(t)
	k.noSigner = errors.New("the key is refused")
	asked := k.card.Received(rootcardtest.Authenticate)
	r := k.signer()
	err := r.Prove(context.Background())
	if err == nil || !strings.Contains(err.Error(), "nothing was written") || !errors.Is(err, k.noSigner) {
		t.Error(err)
	}
	if len(k.said) != 0 || k.card.Received(rootcardtest.Authenticate) != asked || r.IsOpen() || ceremony.HeldRootPIN(r) != nil {
		t.Error("a touch line, a signature, an open card or a kept PIN")
	}
}

// No stop of the second open says that nothing was written: the run has written by then.
func TestRootSignerStopsOfTheSecondOpenKnowOfTheWrite(t *testing.T) {
	for name, change := range map[string]func(k *rsKit, r *ceremony.RootSigner){
		"pulled": func(k *rsKit, _ *ceremony.RootSigner) {
			k.onOpen = func() { k.card.PullBefore(rootcardtest.Point{Command: rootcardtest.AnyCommand}) }
		},
		"no signer":   func(k *rsKit, _ *ceremony.RootSigner) { k.noSigner = errors.New("the key is refused") },
		"another PIN": func(_ *rsKit, r *ceremony.RootSigner) { copy(ceremony.HeldRootPIN(r), "999999") },
		"tries low": func(k *rsKit, _ *ceremony.RootSigner) {
			c := k.card.Open(rootcard.JobSign)
			_ = c.Unlock(context.Background(), []byte("999999"))
			_ = c.Close()
		},
		"older than the policy": func(k *rsKit, _ *ceremony.RootSigner) { k.firmware = "1.0.0" },
	} {
		t.Run(name, func(t *testing.T) {
			k := rsNew(t)
			r := k.signer()
			if err := r.Prove(context.Background()); err != nil {
				t.Fatal(err)
			}
			change(k, r)
			_, err := r.Open(context.Background())
			var stop *ceremony.RootStopError
			if !errors.As(err, &stop) || strings.Contains(stop.Msg, "nothing was written") || !strings.Contains(stop.Msg, "no key was changed") {
				t.Error(err)
			}
			k.quiet(err)
		})
	}
}

func TestRootSignerWords(t *testing.T) {
	k := rsNew(t)
	if text := fmt.Sprintf("%v %+v", *k.signer(), k.signer()); strings.Contains(text, "101") {
		t.Error("a member is printed:", text)
	}
	for _, card := range []string{"", "Root-A", "root a", "root-a\n", "../root-a"} {
		in := k.in()
		in.Card = card
		if _, err := ceremony.NewRootSigner(in); err == nil {
			t.Errorf("the name %q is taken", card)
		}
	}
	r, s := k.opened()
	for _, what := range []string{strings.Repeat("a", 201), "two  spaces", "a\nline"} {
		if err := r.Next(what); err == nil {
			t.Errorf("%q is taken", what)
		}
	}
	if _, err := rsSign(r, s, strings.Repeat("a", 200)); err != nil {
		t.Fatal(err)
	}
	k.card.NoTouch()
	_, err := rsSign(r, s, "a binding")
	rsStopped(t, err, ceremony.RootStopTouch)
	for _, w := range []string{"no signature was made for it", "1 signature of the root card was made before it"} {
		if !strings.Contains(fmt.Sprint(err), w) {
			t.Errorf("the words miss %q: %v", w, err)
		}
	}
}

// What changed between the proof and the second open stops the run, and the PIN is not sent to another key or again.
func TestRootSignerStopsAtTheSecondOpen(t *testing.T) {
	t.Run("pulled", func(t *testing.T) {
		k := rsNew(t)
		r := k.signer()
		if err := r.Prove(context.Background()); err != nil {
			t.Fatal(err)
		}
		k.onOpen = func() { k.card.PullBefore(rootcardtest.Point{Command: rootcardtest.AnyCommand}) }
		_, err := r.Open(context.Background())
		rsStopped(t, err, ceremony.RootStopOpen)
		if r.IsOpen() || ceremony.HeldRootPIN(r) != nil {
			t.Error("open, or the PIN was kept")
		}
	})
	t.Run("another PIN", func(t *testing.T) {
		k := rsNew(t)
		r := k.signer()
		if err := r.Prove(context.Background()); err != nil {
			t.Fatal(err)
		}
		copy(ceremony.HeldRootPIN(r), "999999") // as if the card had got another PIN meanwhile
		_, err := r.Open(context.Background())
		rsStopped(t, err, ceremony.RootStopPIN)
		_, _ = r.Open(context.Background())
		if k.unlocks != 2 || k.tries() != 2 {
			t.Error("the PIN was sent again")
		}
		k.quiet(err)
	})
}

// rsFails is an open that the driver refuses.
func rsFails(err error) func(context.Context, uint32, int) (ceremony.RootSignCard, error) {
	return func(context.Context, uint32, int) (ceremony.RootSignCard, error) { return nil, err }
}

func rsReasons(err error) []string {
	var backend *ceremony.BackendError
	if errors.As(err, &backend) {
		return backend.Reasons
	}
	return refusedReasons(err)
}
