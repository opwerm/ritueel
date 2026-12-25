package openpgp_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"math/big"
	"slices"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/verifier"
)

// The writers of a subkey request: the packet of a key that a card made, and its back-signatures through a
// signer that answers as a card does. What they write is held to the tests' own writer, to the readers of the
// package, and to gpgv and sqv.

// rawCard is a signer that answers with r and s, 48 bytes each. answer, when set, makes the answer of the call
// with that number, counted from 1.
type rawCard struct {
	key     *ecdsa.PrivateKey
	digests [][]byte
	answer  func(call int, digest []byte) ([]byte, error)
}

func (c *rawCard) Sign(digest []byte) ([]byte, error) {
	c.digests = append(c.digests, bytes.Clone(digest))
	if c.answer != nil {
		return c.answer(len(c.digests), digest)
	}
	return rawSign(c.key, digest)
}

func rawSign(k *ecdsa.PrivateKey, digest []byte) ([]byte, error) {
	r, s, err := ecdsa.Sign(rand.Reader, k, digest)
	if err != nil {
		return nil, err
	}
	return rawOf(r, s), nil
}

func rawOf(r, s *big.Int) []byte {
	out := make([]byte, 96)
	r.FillBytes(out[:48])
	s.FillBytes(out[48:])
	return out
}

func cardSubkey(t testing.TB, k *ecdsa.PrivateKey, at time.Time) *openpgp.Subkey {
	t.Helper()
	sub, err := openpgp.NewSubkey(&k.PublicKey, at)
	if err != nil {
		t.Fatalf("NewSubkey: %v", err)
	}
	return sub
}

func mustPrimary(t testing.TB, k *ecdsa.PrivateKey, at time.Time) *openpgp.PrimaryKey {
	t.Helper()
	p, err := openpgp.NewPrimaryKey(&k.PublicKey, at)
	if err != nil {
		t.Fatalf("NewPrimaryKey: %v", err)
	}
	return p
}

func TestNewSubkeyWritesThePacketOfThePageAndItsFingerprint(t *testing.T) {
	for name, at := range map[string]time.Time{
		"the time of the tests": subAt, "the first second": time.Unix(1, 0), "the last second": time.Unix(1<<32-1, 0),
		"another zone": subAt.In(time.FixedZone("x", 3600)),
	} {
		t.Run(name, func(t *testing.T) {
			k := genKey(t)
			sub := cardSubkey(t, k, at)
			if want := wrap(tagSubkey, keyBody(&k.PublicKey, at)); !bytes.Equal(sub.Packet(), want) {
				t.Errorf("the packet is\n% x, want\n% x", sub.Packet(), want)
			}
			if want := hexLower(fingerprint(&k.PublicKey, at)); sub.Fingerprint() != want {
				t.Errorf("the fingerprint is %s, want %s", sub.Fingerprint(), want)
			}
			if !sub.Created().Equal(at) || !sub.PublicKey().Equal(&k.PublicKey) {
				t.Errorf("created %v, want %v, or another key", sub.Created(), at)
			}
			sub.Packet()[10] ^= 1
			if !bytes.Equal(sub.Packet(), wrap(tagSubkey, keyBody(&k.PublicKey, at))) {
				t.Error("a change of the copy changes the subkey")
			}
		})
	}
	var none *openpgp.Subkey
	if none.Packet() != nil || (&openpgp.Subkey{}).Packet() != nil {
		t.Error("a subkey with no key has a packet")
	}
}

func TestNewSubkeyRefuses(t *testing.T) {
	good := &genKey(t).PublicKey
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		pub *ecdsa.PublicKey
		at  time.Time
	}{
		"no key":                 {nil, subAt},
		"an empty key":           {&ecdsa.PublicKey{}, subAt},
		"a key with no point":    {&ecdsa.PublicKey{Curve: elliptic.P384()}, subAt},
		"a key with no ordinate": {abscissaOnly(t), subAt},
		"a point off the curve":  {offCurve(t), subAt},
		"a key on P-256":         {&p256.PublicKey, subAt},
		"no time":                {good, time.Time{}},
		"the time zero":          {good, time.Unix(0, 0)},
		"a time after 2106":      {good, time.Unix(1<<32, 0)},
		"a fraction of a second": {good, subAt.Add(time.Millisecond)},
	} {
		t.Run(name, func(t *testing.T) {
			sub, err := openpgp.NewSubkey(c.pub, c.at)
			if !errors.Is(err, openpgp.ErrParams) || sub != nil {
				t.Errorf("subkey %v, error %v, want an ErrParams alone", sub, err)
			}
		})
	}
}

// Under a primary of each kind the packet is the one that the tests' own writer makes, the certifier's check
// takes it, the digest that the signer is given is the one of the standard, and the primary binds the subkey.
func TestBackSignMakesTheBackSignatureOfThePageUnderAPrimaryOfEachKind(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		k, a := fkAdopted(t, b)
		primary, err := openpgp.AdoptedPrimaryKey(k)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range abCapabilities {
			t.Run(c.name, func(t *testing.T) {
				card := &rawCard{key: genKey(t)}
				sub := cardSubkey(t, card.key, abSubAt)
				at := abSubAt.Add(20 * time.Second)
				sigs, err := openpgp.BackSign(card, sub, []*openpgp.PrimaryKey{primary}, at)
				if err != nil || len(sigs) != 1 {
					t.Fatalf("BackSign: %d packets, %v", len(sigs), err)
				}
				own := abRequestOf(t, b, card.key, abSubAt, creationAt(at))
				if !bytes.Equal(sub.Packet(), own.Packet) {
					t.Error("the subkey packet is not that of the tests' own writer")
				}
				// An ECDSA value is random, so the bytes up to the two numbers are compared: the header (2), the fields
				// and the two areas (8 + 29 + 10) and the hash tag (2). The one-octet length of the header is left out.
				const n = 2 + 8 + 29 + 10 + 2
				if got := sigs[0]; got[0] != own.BackSig[0] || !bytes.Equal(got[2:n], own.BackSig[2:n]) {
					t.Errorf("the packet begins\n% x, want\n% x", got[:n], own.BackSig[:n])
				}
				if err := openpgp.VerifyBackSignature(sigs[0], primary, sub, at); err != nil {
					t.Errorf("the check of the certifier: %v", err)
				}
				info := parseSig(t, splitPackets(t, sigs[0])[0].Body)
				if len(card.digests) != 1 || len(card.digests[0]) != 48 || !bytes.Equal(card.digests[0][:2], info.Tag) {
					t.Fatalf("the signer was given % x, and the packet has the tag % x", card.digests, info.Tag)
				}
				if !ecdsa.Verify(&card.key.PublicKey, card.digests[0], info.R, info.S) {
					t.Error("the numbers of the packet are not a signature of the digest that the signer was given")
				}
				abBind(t, a, openpgp.AdoptedBindParams{CeremonyTime: adTime, Subkey: sub.Packet(), BackSig: sigs[0], Capability: c.name})
			})
		}
	})
}

func TestBackSignMakesOneSignatureForEachPrimaryInTheOrderOfTheList(t *testing.T) {
	card := &rawCard{key: genKey(t)}
	sub := cardSubkey(t, card.key, subAt)
	var primaries []*openpgp.PrimaryKey
	for range 3 {
		primaries = append(primaries, mustPrimary(t, genKey(t), created))
	}
	sigs, err := openpgp.BackSign(card, sub, primaries, subAt)
	if err != nil || len(sigs) != 3 || len(card.digests) != 3 {
		t.Fatalf("%d signatures and %d calls, %v", len(sigs), len(card.digests), err)
	}
	for i, sig := range sigs {
		for j, p := range primaries {
			if err := openpgp.VerifyBackSignature(sig, p, sub, subAt); (err == nil) != (i == j) {
				t.Errorf("signature %d with primary %d: %v", i+1, j+1, err)
			}
		}
	}
}

func TestBackSignRefusesItsParametersBeforeItAsksTheSigner(t *testing.T) {
	k, pk := genKey(t), genKey(t)
	sub, primary := cardSubkey(t, k, subAt), mustPrimary(t, pk, created)
	card := &rawCard{key: k}
	var noCard *rawCard
	one := []*openpgp.PrimaryKey{primary}
	for name, c := range map[string]struct {
		s         openpgp.DigestSigner
		sub       *openpgp.Subkey
		primaries []*openpgp.PrimaryKey
		at        time.Time
	}{
		"no signer":                       {nil, sub, one, subAt},
		"a signer that is a nil pointer":  {noCard, sub, one, subAt},
		"no subkey":                       {card, nil, one, subAt},
		"a zero subkey":                   {card, &openpgp.Subkey{}, one, subAt},
		"no primaries":                    {card, sub, nil, subAt},
		"a nil primary":                   {card, sub, []*openpgp.PrimaryKey{primary, nil}, subAt},
		"a zero primary":                  {card, sub, []*openpgp.PrimaryKey{primary, {}}, subAt},
		"a primary twice":                 {card, sub, []*openpgp.PrimaryKey{primary, mustPrimary(t, pk, created)}, subAt},
		"the subkey's own key":            {card, sub, []*openpgp.PrimaryKey{primary, mustPrimary(t, k, created)}, subAt},
		"no time":                         {card, sub, one, time.Time{}},
		"a fraction of a second":          {card, sub, one, subAt.Add(time.Nanosecond)},
		"a time after 2106":               {card, sub, one, time.Unix(1<<32, 0)},
		"a second before the subkey":      {card, sub, one, subAt.Add(-time.Second)},
		"a second before the last of two": {card, sub, []*openpgp.PrimaryKey{primary, mustPrimary(t, genKey(t), subAt.Add(time.Second))}, subAt},
	} {
		t.Run(name, func(t *testing.T) {
			sigs, err := openpgp.BackSign(c.s, c.sub, c.primaries, c.at)
			if !errors.Is(err, openpgp.ErrParams) || errors.Is(err, openpgp.ErrSignature) || sigs != nil {
				t.Errorf("%d signatures, error %v, want an ErrParams alone", len(sigs), err)
			}
		})
	}
	if len(card.digests) != 0 {
		t.Errorf("the signer was asked %d times", len(card.digests))
	}
}

func TestBackSignUsesNoAnswerThatDoesNotVerify(t *testing.T) {
	k, other := genKey(t), genKey(t)
	n := elliptic.P384().Params().N
	sub := cardSubkey(t, k, subAt)
	primaries := []*openpgp.PrimaryKey{mustPrimary(t, genKey(t), created), mustPrimary(t, genKey(t), created)}
	errCard := errors.New("no touch")
	good := func(d []byte) []byte {
		raw, err := rawSign(k, d)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	var first []byte
	for name, bad := range map[string]func(digest []byte) ([]byte, error){
		"an error":                    func([]byte) ([]byte, error) { return nil, errCard },
		"an error beside a signature": func(d []byte) ([]byte, error) { return good(d), errCard },
		"nothing":                     func([]byte) ([]byte, error) { return nil, nil },
		"95 bytes":                    func(d []byte) ([]byte, error) { return good(d)[:95], nil },
		"97 bytes":                    func(d []byte) ([]byte, error) { return append(good(d), 0), nil },
		"a DER signature":             func(d []byte) ([]byte, error) { return ecdsa.SignASN1(rand.Reader, k, d) },
		"zeros":                       func([]byte) ([]byte, error) { return make([]byte, 96), nil },
		"r alone":                     func(d []byte) ([]byte, error) { return append(good(d)[:48], make([]byte, 48)...), nil },
		"s before r": func(d []byte) ([]byte, error) {
			raw := good(d)
			return slices.Concat(raw[48:], raw[:48]), nil
		},
		"a changed bit": func(d []byte) ([]byte, error) {
			raw := good(d)
			raw[95] ^= 1
			return raw, nil
		},
		"the order of the curve": func([]byte) ([]byte, error) { return rawOf(n, n), nil },
		"another key":            func(d []byte) ([]byte, error) { return rawSign(other, d) },
		"another digest":         func([]byte) ([]byte, error) { return good(make([]byte, 48)), nil },
		"the digest that it changed first": func(d []byte) ([]byte, error) {
			d[0] ^= 1
			return good(d), nil
		},
		"the first signature again": func([]byte) ([]byte, error) { return first, nil },
		"a panic":                   func([]byte) ([]byte, error) { panic("the card is gone") },
	} {
		// The bad answer comes at the first signature, and at the second one after a good first.
		for at := 1; at <= 2; at++ {
			if at == 1 && name == "the first signature again" {
				continue
			}
			card := &rawCard{key: k}
			card.answer = func(call int, d []byte) ([]byte, error) {
				if call == at {
					return bad(d)
				}
				first = good(d)
				return first, nil
			}
			sigs, err := openpgp.BackSign(card, sub, primaries, subAt)
			if !errors.Is(err, openpgp.ErrSignature) || errors.Is(err, openpgp.ErrParams) || sigs != nil {
				t.Errorf("%s at signature %d: %d signatures, error %v, want an ErrSignature alone", name, at, len(sigs), err)
			}
			if wantCause := name == "an error" || name == "an error beside a signature"; errors.Is(err, errCard) != wantCause {
				t.Errorf("%s at signature %d: the error of the signer is in the error: %v", name, at, !wantCause)
			}
			if len(card.digests) != at {
				t.Errorf("%s at signature %d: the signer was asked %d times: it is never asked again", name, at, len(card.digests))
			}
		}
	}
}

// The card writes a number that is short with leading zeros, and OpenPGP writes it without.
func TestBackSignTakesNumbersWithLeadingZeros(t *testing.T) {
	k := genKey(t)
	sub, primary := cardSubkey(t, k, subAt), mustPrimary(t, genKey(t), created)
	for name, place := range map[string]int{"r": 0, "s": 48} {
		card := &rawCard{answer: func(_ int, d []byte) ([]byte, error) {
			for range 100000 {
				if raw, err := rawSign(k, d); err != nil || raw[place] == 0 {
					return raw, err
				}
			}
			return nil, errors.New("no short number")
		}}
		sigs, err := openpgp.BackSign(card, sub, []*openpgp.PrimaryKey{primary}, subAt)
		if err != nil {
			t.Fatalf("a short %s: %v", name, err)
		}
		if err := openpgp.VerifyBackSignature(sigs[0], primary, sub, subAt); err != nil {
			t.Errorf("a short %s: %v", name, err)
		}
	}
}

// gpgv and sqv take a signature by a signing subkey that was made here, and refuse it when the binding embeds a
// back-signature that was changed.
func TestGpgvAndSqvTakeASubkeyWhoseBackSignatureACardMade(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		now := nowSec()
		boundAt := now.Add(-2 * time.Hour)
		old, _ := adAdopt(t, adMake(t, b), false, now.Add(-3*time.Hour))
		k, err := fkReadCertificate(old)
		if err != nil {
			t.Fatal(err)
		}
		a, err := openpgp.NewAdoptedIssuer(k, fkStdSigner(t, b))
		if err != nil {
			t.Fatal(err)
		}
		primary, err := openpgp.AdoptedPrimaryKey(k)
		if err != nil {
			t.Fatal(err)
		}
		card := &rawCard{key: genKey(t)}
		sub := cardSubkey(t, card.key, boundAt)
		sigs, err := openpgp.BackSign(card, sub, []*openpgp.PrimaryKey{primary}, boundAt)
		if err != nil {
			t.Fatal(err)
		}
		bound := abBind(t, a, openpgp.AdoptedBindParams{CeremonyTime: boundAt, Subkey: sub.Packet(), BackSig: sigs[0], Capability: "sign"})
		cert := abMerge(t, old, bound)
		m := subkeyMaterial{Key: card.key, Created: boundAt}
		sig := world{sub: m}.signMessage(t, now.Add(-time.Hour), message)
		fp := k.Primary.Fingerprint
		if err := verifier.GPGVVerify(t, cert, sig, message, fp); err != nil {
			t.Errorf("gpgv: %v", err)
		}
		if err := verifier.SQVVerify(t, cert, sig, message, fp, now); err != nil {
			t.Errorf("sqv: %v", err)
		}
		// The control: the embedded back-signature with one bit of its last number changed. The binding does not cover
		// it, so only a tool that checks the back-signature itself refuses.
		back := splitPackets(t, sigs[0])[0].Body
		i := bytes.LastIndex(cert, back)
		if i < 0 {
			t.Fatal("the certificate does not embed the back-signature")
		}
		bad := bytes.Clone(cert)
		bad[i+len(back)-1] ^= 1
		if gpgvAccepts(t, bad, sig, message, fp) {
			t.Error("gpgv accepts a changed back-signature")
		}
		if sqvAccepts(t, bad, sig, message, fp, now) {
			t.Error("sqv accepts a changed back-signature")
		}
	})
}
