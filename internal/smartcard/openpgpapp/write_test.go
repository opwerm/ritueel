package openpgpapp

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/handoff/evidence/attest"
	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// The tests of the methods that write to a card and use its keys, against the model card. The model is not a
// card: they show what the layer sends and refuses, not what a card does.

var errCut = errors.New("test: the answer is lost")

// cutTransport loses one exchange: the one with the number at, counted from the moment it is armed. GET
// RESPONSE is not counted, so that the number is that of the command. With
// delivered the card gets the command and only its answer is lost. alter changes an answer.
type cutTransport struct {
	Transport
	at, n     int
	delivered bool
	alter     func(command, answer []byte) []byte
}

func (c *cutTransport) Transmit(command []byte, budget time.Duration) ([]byte, error) {
	more := len(command) > 1 && command[1] == 0xC0
	if !more {
		c.n++
	}
	if !more && c.n == c.at {
		if c.delivered {
			_, _ = c.Transport.Transmit(command, budget)
		}
		return nil, errCut
	}
	copied := append([]byte(nil), command...)
	out, err := c.Transport.Transmit(command, budget)
	if err == nil && c.alter != nil {
		out = c.alter(copied, out)
	}
	return out, err
}

func openModel(t testing.TB, c *openpgpcardtest.Card, o Options) (*Session, *cutTransport) {
	t.Helper()
	tr := &cutTransport{Transport: c.Transport()}
	s, err := Open(tr, 1, o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, tr
}

func secret(text string) apdu.Secret { return apdu.NewSecret([]byte(text)) }

func userPIN() apdu.Secret  { return secret(openpgpcardtest.FactoryUserPIN) }
func adminPIN() apdu.Secret { return secret(openpgpcardtest.FactoryAdminPIN) }

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// ready is a session on the card with the three verifications.
func ready(t testing.TB, c *openpgpcardtest.Card) (*Session, *cutTransport) {
	t.Helper()
	s, tr := openModel(t, c, Options{})
	must(t, s.VerifyPIN(PINAdmin, adminPIN(), PINOptions{}))
	must(t, s.VerifyPIN(PINSignature, userPIN(), PINOptions{}))
	must(t, s.VerifyPIN(PINUser, userPIN(), PINOptions{}))
	return s, tr
}

// sent is the number of commands with the instruction that reached the card.
func sent(c *openpgpcardtest.Card, ins byte) int {
	n := 0
	for _, l := range c.Log() {
		if l.INS == ins {
			n++
		}
	}
	return n
}

// writes are the commands that change what the card holds.
func writes(c *openpgpcardtest.Card) int {
	n := sent(c, 0xDA) + sent(c, 0xFB) + sent(c, 0x24)
	for _, l := range c.Log() {
		if l.INS == 0x47 && l.P1 == 0x80 {
			n++
		}
	}
	return n
}

var testFingerprint = [20]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}

var testTime = time.Date(2026, time.March, 4, 5, 6, 7, 0, time.UTC)

func TestAReadOnlySessionRefusesEveryWriteBeforeTheTransport(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{})
	c.SetKey(openpgpcardtest.Signature, openpgpcardtest.Key{})
	s, tr := openModel(t, c, Options{ReadOnly: true})
	before := tr.n
	calls := map[string]func() error{
		"verify":      func() error { return s.VerifyPIN(PINAdmin, adminPIN(), PINOptions{}) },
		"change user": func() error { return s.ChangeUserPIN(userPIN(), secret("654321"), PINOptions{}) },
		"change admin": func() error {
			return s.ChangeAdminPIN(adminPIN(), secret("87654321"), PINOptions{})
		},
		"generate": func() error {
			_, err := s.GenerateKey(SlotSignature, Ed25519, GenerateOptions{Overwrite: &[20]byte{}})
			return err
		},
		"metadata": func() error {
			return s.WriteKeyMetadata(SlotSignature, testFingerprint, testTime, MetadataOptions{})
		},
		"touch": func() error { return s.SetTouch(SlotSignature, TouchOn, TouchOptions{}) },
		"touch fixed": func() error {
			return s.SetTouch(SlotSignature, TouchFixed, TouchOptions{Permanent: true})
		},
		"sign":         func() error { _, err := s.Sign(make([]byte, 48)); return err },
		"authenticate": func() error { _, err := s.Authenticate(make([]byte, 48)); return err },
		"decipher":     func() error { _, err := s.Decipher(make([]byte, 32)); return err },
		"attest":       func() error { _, err := s.Attest(SlotSignature); return err },
	}
	for name, call := range calls {
		if err := call(); !errors.Is(err, ErrReadOnly) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if tr.n != before || s.Dead() {
		t.Errorf("%d commands reached the transport", tr.n-before)
	}
	if _, err := s.PublicKey(SlotSignature); err != nil {
		t.Errorf("reading a public key: %v", err)
	}
}

func tries(t testing.TB, s *Session) PINTries {
	t.Helper()
	p, err := s.PINTries()
	must(t, err)
	return p
}

func TestPINTriesAreCountedAndTheLastOneIsKept(t *testing.T) {
	for _, tc := range []struct {
		ref   PINRef
		right apdu.Secret
		wrong string
		left  func(PINTries) int
	}{
		{PINSignature, userPIN(), "Xk9#mQ7!", func(p PINTries) int { return p.User }},
		{PINUser, userPIN(), "Xk9#mQ7!", func(p PINTries) int { return p.User }},
		{PINAdmin, adminPIN(), "Zr4&vT8$", func(p PINTries) int { return p.Admin }},
	} {
		c := openpgpcardtest.New(openpgpcardtest.Options{})
		s, _ := openModel(t, c, Options{})
		wrong := secret(tc.wrong)
		for want := 2; want >= 1; want-- {
			err := s.VerifyPIN(tc.ref, wrong, PINOptions{})
			var refused *StatusError
			if !errors.Is(err, ErrWrongPIN) || !errors.As(err, &refused) || tc.left(tries(t, s)) != want {
				t.Fatalf("%v: %v", tc.ref, err)
			}
			qaNoPIN(t, "a wrong PIN", []byte(tc.wrong), fmt.Sprintf("%v %+v %#v", err, err, err))
		}
		n := sent(c, 0x20)
		if n != 2 {
			t.Fatalf("%v: %d attempts for two calls", tc.ref, n)
		}
		// One try is left: neither the right PIN nor a wrong one is sent without the option.
		if err := s.VerifyPIN(tc.ref, tc.right, PINOptions{}); !errors.Is(err, ErrLastTry) || sent(c, 0x20) != n {
			t.Fatalf("%v: the last try: %v", tc.ref, err)
		}
		if err := s.VerifyPIN(tc.ref, wrong, PINOptions{LastTry: true}); !errors.Is(err, ErrWrongPIN) || sent(c, 0x20) != n+1 {
			t.Fatalf("%v: %v", tc.ref, err)
		}
		if err := s.VerifyPIN(tc.ref, tc.right, PINOptions{LastTry: true}); !errors.Is(err, ErrPINBlocked) || sent(c, 0x20) != n+1 {
			t.Fatalf("%v: a blocked PIN: %v", tc.ref, err)
		}
	}
}

func TestTheRightPINPutsTheTriesBack(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{})
	c.SetTries(1, 0, 1)
	s, _ := openModel(t, c, Options{})
	must(t, s.VerifyPIN(PINSignature, userPIN(), PINOptions{LastTry: true}))
	must(t, s.VerifyPIN(PINAdmin, adminPIN(), PINOptions{LastTry: true}))
	if p := tries(t, s); p.User != 3 || p.Admin != 3 {
		t.Errorf("%+v", p)
	}
}

func TestPINsOfAWrongLengthOrFormAreNotSent(t *testing.T) {
	for name, tc := range map[string]struct {
		options openpgpcardtest.Options
		call    func(*Session) error
		want    error
	}{
		"user too short": {call: func(s *Session) error { return s.VerifyPIN(PINUser, secret("12345"), PINOptions{}) }, want: ErrPINLength},
		"admin too short": {call: func(s *Session) error {
			return s.VerifyPIN(PINAdmin, secret("1234567"), PINOptions{})
		}, want: ErrPINLength},
		"wiped": {call: func(s *Session) error {
			p := userPIN()
			p.Wipe()
			return s.VerifyPIN(PINUser, p, PINOptions{})
		}, want: ErrPINLength},
		"over 127": {call: func(s *Session) error {
			return s.VerifyPIN(PINUser, secret(strings.Repeat("1", 128)), PINOptions{})
		}, want: ErrPINLength},
		"over the card's longest": {openpgpcardtest.Options{MaxPINLength: 10}, func(s *Session) error {
			return s.VerifyPIN(PINUser, secret("12345678901"), PINOptions{})
		}, ErrPINLength},
		"new PIN over the card's longest": {openpgpcardtest.Options{MaxPINLength: 10}, func(s *Session) error {
			return s.ChangeUserPIN(userPIN(), secret("12345678901"), PINOptions{})
		}, ErrPINLength},
		"new user PIN too short": {call: func(s *Session) error {
			return s.ChangeUserPIN(userPIN(), secret("12345"), PINOptions{})
		}, want: ErrPINLength},
		"new admin PIN too short": {call: func(s *Session) error {
			return s.ChangeAdminPIN(adminPIN(), secret("1234567"), PINOptions{})
		}, want: ErrPINLength},
		"old PIN too short": {call: func(s *Session) error {
			return s.ChangeUserPIN(secret("12345"), secret("654321"), PINOptions{})
		}, want: ErrPINLength},
		"a key derivation function": {openpgpcardtest.Options{KDF: []byte{0x81, 0x01, 0x03}}, func(s *Session) error {
			return s.VerifyPIN(PINUser, userPIN(), PINOptions{})
		}, ErrPINFormat},
		"PIN block format 2": {openpgpcardtest.Options{MaxPINLength: 0x80 | 12}, func(s *Session) error {
			return s.VerifyPIN(PINUser, userPIN(), PINOptions{})
		}, ErrPINFormat},
		"no such PIN": {call: func(s *Session) error { return s.VerifyPIN(PINRef(0), userPIN(), PINOptions{}) }, want: ErrBadArgument},
	} {
		c := openpgpcardtest.New(tc.options)
		s, _ := openModel(t, c, Options{})
		if err := tc.call(s); !errors.Is(err, tc.want) || sent(c, 0x20)+sent(c, 0x24) != 0 {
			t.Errorf("%s: %v, %d sent", name, err, sent(c, 0x20)+sent(c, 0x24))
		}
	}
	// The object that says there is no function is a card that takes the PIN as it is.
	c := openpgpcardtest.New(openpgpcardtest.Options{KDF: []byte{0x81, 0x01, 0x00}})
	s, _ := openModel(t, c, Options{})
	must(t, s.VerifyPIN(PINUser, userPIN(), PINOptions{}))
}

func TestChangeOfThePINs(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{})
	s, _ := openModel(t, c, Options{})
	must(t, s.ChangeUserPIN(userPIN(), secret("654321"), PINOptions{}))
	must(t, s.ChangeAdminPIN(adminPIN(), secret("87654321"), PINOptions{}))
	must(t, s.VerifyPIN(PINUser, secret("654321"), PINOptions{}))
	must(t, s.VerifyPIN(PINAdmin, secret("87654321"), PINOptions{}))
	if err := s.ChangeUserPIN(secret("Xk9#mQ"), secret("Zr4&vT"), PINOptions{}); !errors.Is(err, ErrWrongPIN) {
		t.Fatal(err)
	}
	c.SetTries(1, 0, 1)
	n := sent(c, 0x24)
	for _, err := range []error{
		s.ChangeUserPIN(secret("654321"), secret("Zr4&vT"), PINOptions{}),
		s.ChangeAdminPIN(secret("87654321"), secret("Zr4&vT8$"), PINOptions{}),
	} {
		if !errors.Is(err, ErrLastTry) {
			t.Error(err)
		}
	}
	if sent(c, 0x24) != n {
		t.Error("a change was sent with one try left")
	}
}

// A PIN is in no text of any error, the lost exchange included, and the card may have counted the attempt.
func TestALostPINCommandSaysSoAndShowsNoPIN(t *testing.T) {
	const old, next = "Xk9#mQ7!", "Zr4&vT8$"
	change := func(s *Session) error { return s.ChangeUserPIN(secret(old), secret(next), PINOptions{}) }
	for name, tc := range map[string]struct {
		call     func(*Session) error
		at, sent int
	}{
		"verify":                       {func(s *Session) error { return s.VerifyPIN(PINUser, secret(old), PINOptions{}) }, 3, 1},
		"the verification of a change": {change, 3, 1},
		"change":                       {change, 4, 2},
	} {
		call := tc.call
		c := openpgpcardtest.New(openpgpcardtest.Options{})
		s, tr := openModel(t, c, Options{})
		must(t, s.ChangeUserPIN(userPIN(), secret(old), PINOptions{}))
		before := sent(c, 0x20) + sent(c, 0x24)
		// The PW status bytes, the function, then the commands with a PIN.
		tr.n, tr.at, tr.delivered = 0, tc.at, true
		err := call(s)
		var lost *LostError
		if !errors.As(err, &lost) || !lost.OutcomeUnknown || !errors.Is(err, errCut) || !errors.Is(err, ErrSessionDead) ||
			!strings.Contains(err.Error(), "may") {
			t.Fatalf("%s: %v", name, err)
		}
		for _, pin := range []string{old, next} {
			qaNoPIN(t, name, []byte(pin), fmt.Sprintf("%v %+v %#v %s", err, err, err, err))
		}
		if err := call(s); !errors.Is(err, ErrSessionDead) {
			t.Errorf("%s again: %v", name, err)
		}
		if n := sent(c, 0x20) + sent(c, 0x24) - before; n != tc.sent {
			t.Errorf("%s: sent %d times", name, n)
		}
	}
}

// An old PIN with a character too many holds the right one at its beginning, and a card would take it.
func TestAnOldPINThatIsTooLongChangesNothing(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{})
	s, _ := openModel(t, c, Options{})
	for _, err := range []error{
		s.ChangeUserPIN(secret(openpgpcardtest.FactoryUserPIN+"7"), secret("999999"), PINOptions{}),
		s.ChangeAdminPIN(secret(openpgpcardtest.FactoryAdminPIN+"9"), secret("99999999"), PINOptions{}),
	} {
		if !errors.Is(err, ErrWrongPIN) {
			t.Error(err)
		}
	}
	if sent(c, 0x24) != 0 {
		t.Error("the change was sent")
	}
	must(t, s.VerifyPIN(PINUser, userPIN(), PINOptions{}))
	must(t, s.VerifyPIN(PINAdmin, adminPIN(), PINOptions{}))
}

// A failure of the work itself says nothing of what is left of the key that was there.
func TestAFailedGenerationSaysThatTheKeyMayBeGone(t *testing.T) {
	for _, sw := range [][]byte{{0x65, 0x81}, {0x64, 0x00}, {0x6F, 0x00}} {
		c := openpgpcardtest.New(openpgpcardtest.Options{})
		s, tr := ready(t, c)
		_, err := s.GenerateKey(SlotSignature, Ed25519, GenerateOptions{})
		must(t, err)
		tr.alter = func(command, answer []byte) []byte {
			if command[1] == 0x47 && command[2] == 0x80 {
				return sw
			}
			return answer
		}
		_, err = s.GenerateKey(SlotSignature, Ed25519, GenerateOptions{Overwrite: &[20]byte{}})
		if err == nil || !strings.Contains(err.Error(), "may hold a new key") {
			t.Errorf("%X: %v", sw, err)
		}
	}
}

func TestDecipherRefusesABadPointAndASecretOfZeros(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{})
	s, tr := ready(t, c)
	_, err := s.GenerateKey(SlotDecryption, ECDHP384, GenerateOptions{})
	must(t, err)
	n := sent(c, 0x2A)
	off := bytes.Repeat([]byte{0x44}, 97)
	off[0] = 0x04
	if _, err := s.Decipher(off); !errors.Is(err, ErrBadArgument) || sent(c, 0x2A) != n {
		t.Errorf("a point off the curve: %v", err)
	}
	_, err = s.GenerateKey(SlotDecryption, X25519, GenerateOptions{Overwrite: &[20]byte{}})
	must(t, err)
	tr.alter = func(command, answer []byte) []byte {
		if command[1] == 0x2A {
			return append(make([]byte, 32), 0x90, 0x00)
		}
		return answer
	}
	peer, err := ecdh.X25519().GenerateKey(rand.Reader)
	must(t, err)
	if out, err := s.Decipher(peer.PublicKey().Bytes()); !errors.Is(err, ErrUnexpectedData) || out != nil {
		t.Errorf("a secret of zeros: %v", err)
	}
}

var generations = []struct {
	slot      Slot
	model     openpgpcardtest.Slot
	algorithm Algorithm
}{
	{SlotSignature, openpgpcardtest.Signature, Ed25519},
	{SlotSignature, openpgpcardtest.Signature, ECDSAP384},
	{SlotAuthentication, openpgpcardtest.Authentication, Ed25519},
	{SlotAuthentication, openpgpcardtest.Authentication, ECDSAP384},
	{SlotDecryption, openpgpcardtest.Decryption, X25519},
	{SlotDecryption, openpgpcardtest.Decryption, ECDHP384},
}

// p384Key reads the point of a P-384 public key.
func p384Key(t testing.TB, b []byte) *ecdsa.PublicKey {
	t.Helper()
	k, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), b)
	must(t, err)
	return k
}

// The whole life of each kind of key: born, described, used, attested.
func TestLifeOfEveryKind(t *testing.T) {
	for _, g := range generations {
		t.Run(g.slot.String()+" "+g.algorithm.String(), func(t *testing.T) {
			c := openpgpcardtest.New(openpgpcardtest.Options{})
			s, _ := ready(t, c)
			key, err := s.GenerateKey(g.slot, g.algorithm, GenerateOptions{})
			must(t, err)
			read, err := s.PublicKey(g.slot)
			must(t, err)
			if key.Algorithm != g.algorithm || read.Algorithm != g.algorithm || !bytes.Equal(read.Bytes, key.Bytes) {
				t.Fatalf("%v and %v", key, read)
			}
			must(t, s.WriteKeyMetadata(g.slot, testFingerprint, testTime, MetadataOptions{}))
			must(t, s.SetTouch(g.slot, TouchOff, TouchOptions{}))
			keys, err := s.KeySlots()
			must(t, err)
			if k := keys[g.slot-1]; k.Origin != KeyGenerated || k.Fingerprint != testFingerprint || !k.Created.Equal(testTime) {
				t.Errorf("%+v", k)
			}

			digest := sha512.Sum384([]byte("a message"))
			switch g.slot {
			case SlotDecryption:
				useForDecryption(t, s, key)
			default:
				use := s.Sign
				if g.slot == SlotAuthentication {
					use = s.Authenticate
				}
				sig, err := use(digest[:])
				must(t, err)
				if g.algorithm == Ed25519 {
					if !ed25519.Verify(key.Bytes, digest[:], sig) {
						t.Error("the signature does not verify")
					}
				} else if !ecdsa.Verify(p384Key(t, key.Bytes), digest[:], new(big.Int).SetBytes(sig[:48]), new(big.Int).SetBytes(sig[48:])) {
					t.Error("the signature does not verify")
				}
			}

			a, err := s.Attest(g.slot)
			must(t, err)
			checkAttestation(t, a, c, key)
			if c.OffList() != 0 {
				t.Errorf("the model refused %d commands", c.OffList())
			}
		})
	}
}

func useForDecryption(t *testing.T, s *Session, key PublicKey) {
	t.Helper()
	curve := ecdh.X25519()
	if key.Algorithm == ECDHP384 {
		curve = ecdh.P384()
	}
	peer, err := curve.GenerateKey(rand.Reader)
	must(t, err)
	card, err := curve.NewPublicKey(key.Bytes)
	must(t, err)
	want, err := peer.ECDH(card)
	must(t, err)
	got, err := s.Decipher(peer.PublicKey().Bytes())
	must(t, err)
	if !bytes.Equal(got, want) {
		t.Error("the two sides do not agree")
	}
}

// checkAttestation reads the two certificates as the maker verifier does (the first half of check 7) and
// holds the key's certificate to the key.
func checkAttestation(t *testing.T, a Attestation, c *openpgpcardtest.Card, key PublicKey) {
	t.Helper()
	evidence, err := json.Marshal(map[string][]string{"attestation": {
		base64.StdEncoding.EncodeToString(a.Key), base64.StdEncoding.EncodeToString(a.Card),
	}})
	must(t, err)
	parsed, err := attest.ParseAttestation(evidence)
	must(t, err)
	if err := parsed.Leaf.CheckSignatureFrom(parsed.Token); err != nil {
		t.Error(err)
	}
	if !bytes.Equal(a.Card, c.AttestationCertificate()) {
		t.Error("the second certificate is not the card's own")
	}
	// A certificate keeps no public key for X25519; the key is read from its own bytes.
	public, err := x509.ParsePKIXPublicKey(parsed.Leaf.RawSubjectPublicKeyInfo)
	must(t, err)
	var got []byte
	switch k := public.(type) {
	case ed25519.PublicKey:
		got = k
	case *ecdh.PublicKey:
		got = k.Bytes()
	case *ecdsa.PublicKey:
		got, err = k.Bytes()
		must(t, err)
	}
	if !bytes.Equal(got, key.Bytes) {
		t.Errorf("the certificate is of another key (%T)", public)
	}
}

func TestAnImportedKeyIsNotAttestedThroughTheSession(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{})
	c.SetKey(openpgpcardtest.Decryption, openpgpcardtest.Key{Imported: true})
	s, _ := ready(t, c)
	var refused *StatusError
	if _, err := s.Attest(SlotDecryption); !errors.As(err, &refused) || refused.SW != 0x6985 {
		t.Error(err)
	}
}

func TestAnOccupiedSlotIsOverwrittenOnlyByItsFingerprint(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  openpgpcardtest.Key
	}{
		{"with a fingerprint", openpgpcardtest.Key{Fingerprint: testFingerprint, Created: testTime}},
		{"born and never finished", openpgpcardtest.Key{}},
		{"imported", openpgpcardtest.Key{Imported: true, Fingerprint: testFingerprint}},
	} {
		c := openpgpcardtest.New(openpgpcardtest.Options{})
		c.SetKey(openpgpcardtest.Signature, tc.key)
		s, _ := ready(t, c)
		before := c.PublicKey(openpgpcardtest.Signature)
		other := tc.key.Fingerprint
		other[19] ^= 1
		for _, o := range []GenerateOptions{{}, {Overwrite: &other}} {
			// Another algorithm would delete the key with the write of the attributes: nothing is written.
			for _, a := range []Algorithm{ECDSAP384, Ed25519} {
				if _, err := s.GenerateKey(SlotSignature, a, o); !errors.Is(err, ErrSlotOccupied) {
					t.Fatalf("%s: %v", tc.name, err)
				}
			}
		}
		if writes(c) != 0 || !before.Equal(c.PublicKey(openpgpcardtest.Signature)) {
			t.Fatalf("%s: %d writes", tc.name, writes(c))
		}
		named := tc.key.Fingerprint
		_, err := s.GenerateKey(SlotSignature, ECDSAP384, GenerateOptions{Overwrite: &named})
		must(t, err)
		if before.Equal(c.PublicKey(openpgpcardtest.Signature)) {
			t.Errorf("%s: the key is the old one", tc.name)
		}
	}
}

func TestArgumentsThatNoMethodTakes(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{})
	s, _ := ready(t, c)
	_, err := s.GenerateKey(SlotSignature, Ed25519, GenerateOptions{})
	must(t, err)
	_, err = s.GenerateKey(SlotDecryption, X25519, GenerateOptions{})
	must(t, err)
	written := writes(c)
	gen := func(slot Slot, a Algorithm) error { _, err := s.GenerateKey(slot, a, GenerateOptions{}); return err }
	for name, err := range map[string]error{
		"a fourth slot":          gen(Slot(4), Ed25519),
		"the attestation slot":   gen(Slot(0x81), ECDSAP384),
		"X25519 to sign":         gen(SlotAuthentication, X25519),
		"Ed25519 to decrypt":     gen(SlotDecryption, Ed25519),
		"no algorithm":           gen(SlotSignature, 0),
		"no fingerprint":         s.WriteKeyMetadata(SlotSignature, [20]byte{}, testTime, MetadataOptions{}),
		"no time":                s.WriteKeyMetadata(SlotSignature, testFingerprint, time.Time{}, MetadataOptions{}),
		"a time after 2106":      s.WriteKeyMetadata(SlotSignature, testFingerprint, time.Date(2107, 1, 1, 0, 0, 0, 0, time.UTC), MetadataOptions{}),
		"a fraction of a second": s.WriteKeyMetadata(SlotSignature, testFingerprint, testTime.Add(time.Millisecond), MetadataOptions{}),
		"metadata of slot 4":     s.WriteKeyMetadata(Slot(4), testFingerprint, testTime, MetadataOptions{}),
		"fixed without naming":   s.SetTouch(SlotSignature, TouchFixed, TouchOptions{}),
		"cached fixed likewise":  s.SetTouch(SlotSignature, TouchCachedFixed, TouchOptions{}),
		"no touch setting":       s.SetTouch(SlotSignature, TouchNotReported, TouchOptions{Permanent: true}),
		"touch of slot 4":        s.SetTouch(Slot(4), TouchOn, TouchOptions{}),
		"a digest of 20":         second(s.Sign(make([]byte, 20))),
		"a short peer":           second(s.Decipher(make([]byte, 31))),
		"a P-384 peer":           second(s.Decipher(make([]byte, 97))),
		"attest slot 4":          second(s.Attest(Slot(4))),
	} {
		if !errors.Is(err, ErrBadArgument) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if writes(c) != written || sent(c, 0x2A) != 0 {
		t.Errorf("%d writes", writes(c)-written)
	}
}

func second[T any](_ T, err error) error { return err }

func TestASlotThatTheCardDoesNotReportIsNotWritten(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{})
	s, tr := ready(t, c)
	tr.alter = func(command, answer []byte) []byte {
		if bytes.HasPrefix(command, []byte{0x00, 0xCA, 0x00, 0xDE}) {
			return []byte{0x6A, 0x88}
		}
		// The key information, inside 6E or its continuation, goes under a tag that nothing reads.
		return bytes.Replace(answer, []byte{0xDE, 0x08, 0x01}, []byte{0xDD, 0x08, 0x01}, 1)
	}
	if _, err := s.GenerateKey(SlotSignature, Ed25519, GenerateOptions{}); !errors.Is(err, ErrSlotUnknown) || writes(c) != 0 {
		t.Error(err)
	}
}

func TestAGenerationWithoutTheAdminPINWritesNothing(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{})
	s, _ := openModel(t, c, Options{})
	var refused *StatusError
	if _, err := s.GenerateKey(SlotSignature, Ed25519, GenerateOptions{}); !errors.As(err, &refused) || refused.Status() != apdu.StatusSecurityNotSatisfied {
		t.Error(err)
	}
	if c.PublicKey(openpgpcardtest.Signature) != nil || c.Public(openpgpcardtest.Signature) != nil || s.Dead() {
		t.Error("something was made")
	}
}

// The generation is stopped at each of its exchanges, once with the command lost and once with only the
// answer lost, and a second run reads what is there and finishes: with nothing named when the slot is empty,
// and with the fingerprint that the slot shows when it is not.
func TestAStopAtEachStepOfAGeneration(t *testing.T) {
	// 1 the data for the slots, 2 the data for the attributes, 3 the attributes, 4 the data again,
	// 5 the generation.
	const steps = 5
	for _, delivered := range []bool{false, true} {
		for at := 1; at <= steps; at++ {
			name := fmt.Sprintf("exchange %d, delivered %v", at, delivered)
			c := openpgpcardtest.New(openpgpcardtest.Options{})
			s, tr := ready(t, c)
			tr.n, tr.at, tr.delivered = 0, at, delivered
			_, err := s.GenerateKey(SlotSignature, Ed25519, GenerateOptions{})
			var lost *LostError
			if !errors.As(err, &lost) || !s.Dead() {
				t.Fatalf("%s: %v", name, err)
			}
			attributesWritten := at > 3 || (at == 3 && delivered)
			made := at == 5 && delivered
			// The error says what may have happened from the first write on.
			if says := strings.Contains(err.Error(), "may") || strings.Contains(err.Error(), "was") || strings.Contains(err.Error(), "were"); says != (at >= 3) {
				t.Errorf("%s: %v", name, err)
			}
			if lost.OutcomeUnknown != (at == 3 || at == 5) {
				t.Errorf("%s: unknown %v", name, lost.OutcomeUnknown)
			}
			if _, err := s.GenerateKey(SlotSignature, Ed25519, GenerateOptions{}); !errors.Is(err, ErrSessionDead) {
				t.Errorf("%s, the dead session: %v", name, err)
			}
			if (c.Public(openpgpcardtest.Signature) != nil) != made {
				t.Fatalf("%s: a key was made: %v", name, !made)
			}

			again, _ := ready(t, c)
			keys, err := again.KeySlots()
			must(t, err)
			n := sent(c, 0xDA)
			_, err = again.GenerateKey(SlotSignature, Ed25519, GenerateOptions{})
			if made {
				if !errors.Is(err, ErrSlotOccupied) || keys[0].HasFingerprint() {
					t.Fatalf("%s, the second run: %v", name, err)
				}
				found := keys[0].Fingerprint
				_, err = again.GenerateKey(SlotSignature, Ed25519, GenerateOptions{Overwrite: &found})
			}
			must(t, err)
			// Attributes that are already as wanted are not written again.
			if wrote := sent(c, 0xDA) - n; (wrote == 0) != attributesWritten {
				t.Errorf("%s: the second run wrote the attributes %d times", name, wrote)
			}
		}
	}
}

// The generation is the last exchange, so a read that fails after it cannot lose the public key.
func TestAGenerationReturnsTheKeyBeforeAnythingElseIsAsked(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{})
	s, tr := ready(t, c)
	reads := 0
	tr.alter = func(command, answer []byte) []byte {
		if bytes.HasPrefix(command, []byte{0x00, 0x47, 0x81}) {
			reads++
			answer[len(answer)-3] ^= 1
		}
		return answer
	}
	key, err := s.GenerateKey(SlotSignature, Ed25519, GenerateOptions{})
	must(t, err)
	if reads != 0 || !bytes.Equal(key.Bytes, c.Public(openpgpcardtest.Signature).(ed25519.PublicKey)) {
		t.Errorf("%d reads after the birth", reads)
	}
	// The caller finds the difference.
	if read, err := s.PublicKey(SlotSignature); err != nil || bytes.Equal(read.Bytes, key.Bytes) {
		t.Errorf("the read shows the same key: %v", err)
	}
}

func TestWritesThatDoNotReadBackAreErrors(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{})
	s, tr := ready(t, c)
	// Every answer to a write of a data object is success, and nothing was stored: the command goes to a
	// card that never sees it.
	tr.alter = nil
	tr.Transport = &deafToWrites{tr.Transport}
	if err := s.WriteKeyMetadata(SlotSignature, testFingerprint, testTime, MetadataOptions{}); !errors.Is(err, ErrReadBack) {
		t.Error(err)
	}
	if err := s.SetTouch(SlotSignature, TouchOn, TouchOptions{}); !errors.Is(err, ErrReadBack) {
		t.Error(err)
	}
	if _, err := s.GenerateKey(SlotSignature, Ed25519, GenerateOptions{}); !errors.Is(err, ErrReadBack) {
		t.Error(err)
	}
	if sent(c, 0x47) != 0 {
		t.Error("a key was made over attributes that did not read back")
	}
}

type deafToWrites struct{ Transport }

func (d *deafToWrites) Transmit(command []byte, budget time.Duration) ([]byte, error) {
	if len(command) > 1 && command[1] == 0xDA {
		return []byte{0x90, 0x00}, nil
	}
	return d.Transport.Transmit(command, budget)
}

func TestALostWriteSaysWhatMayHaveHappened(t *testing.T) {
	// at counts the exchanges of the call; the one that is lost is a write.
	for name, tc := range map[string]struct {
		at   int
		call func(*Session) error
		says string
	}{
		"fingerprint": {2, func(s *Session) error {
			return s.WriteKeyMetadata(SlotSignature, testFingerprint, testTime, MetadataOptions{})
		}, "out of step"},
		"time": {3, func(s *Session) error {
			return s.WriteKeyMetadata(SlotSignature, testFingerprint, testTime, MetadataOptions{})
		}, "out of step"},
		"touch":       {1, func(s *Session) error { return s.SetTouch(SlotSignature, TouchOn, TouchOptions{}) }, "may have changed"},
		"sign":        {2, func(s *Session) error { return second(s.Sign(make([]byte, 48))) }, "counter may have gone up"},
		"attest":      {1, func(s *Session) error { return second(s.Attest(SlotSignature)) }, "may have been overwritten"},
		"certificate": {3, func(s *Session) error { return second(s.Attest(SlotSignature)) }, "was overwritten and not read"},
	} {
		c := openpgpcardtest.New(openpgpcardtest.Options{})
		c.SetKey(openpgpcardtest.Signature, openpgpcardtest.Key{})
		s, tr := ready(t, c)
		tr.n, tr.at, tr.delivered = 0, tc.at, true
		err := tc.call(s)
		var lost *LostError
		if !errors.As(err, &lost) || !strings.Contains(err.Error(), tc.says) || !s.Dead() {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A fingerprint is written over another one only when the caller names that one, and over none only when the caller
// says so.
func TestAFingerprintIsReplacedOnlyWhenItIsNamed(t *testing.T) {
	old, other := [20]byte{0xAA}, [20]byte{0xBB}
	for name, tc := range map[string]struct {
		shows, named [20]byte
		written      bool
	}{
		"none, and none is named":           {written: true},
		"one, and it is named":              {shows: old, named: old, written: true},
		"one, and none is named":            {shows: old},
		"one, and another is named":         {shows: old, named: other},
		"none, and one is named":            {named: old},
		"one, and the new one is the named": {shows: old, named: testFingerprint},
	} {
		c := openpgpcardtest.New(openpgpcardtest.Options{})
		c.SetKey(openpgpcardtest.Authentication, openpgpcardtest.Key{Fingerprint: tc.shows})
		s, _ := ready(t, c)
		n := writes(c)
		err := s.WriteKeyMetadata(SlotAuthentication, testFingerprint, testTime, MetadataOptions{Replaces: tc.named})
		keys, readErr := s.KeySlots()
		must(t, readErr)
		if tc.written {
			if err != nil || keys[2].Fingerprint != testFingerprint {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if !errors.Is(err, ErrOtherFingerprint) || writes(c) != n || keys[2].Fingerprint != tc.shows {
			t.Errorf("%s: %v, %d writes", name, err, writes(c)-n)
		}
	}
}

func TestTouchSettings(t *testing.T) {
	c := openpgpcardtest.New(openpgpcardtest.Options{})
	s, _ := ready(t, c)
	for _, setting := range []TouchSetting{TouchOn, TouchCached, TouchOff} {
		must(t, s.SetTouch(SlotDecryption, setting, TouchOptions{}))
	}
	must(t, s.SetTouch(SlotSignature, TouchFixed, TouchOptions{Permanent: true}))
	must(t, s.SetTouch(SlotAuthentication, TouchCachedFixed, TouchOptions{Permanent: true}))
	got, err := s.TouchSettings()
	must(t, err)
	if got != [3]TouchSetting{TouchFixed, TouchOff, TouchCachedFixed} {
		t.Errorf("%v", got)
	}
	var refused *StatusError
	if err := s.SetTouch(SlotSignature, TouchOff, TouchOptions{Permanent: true}); !errors.As(err, &refused) {
		t.Errorf("a fixed setting was changed: %v", err)
	}
}

// The permanent row is sent by nothing but sendPermanent.
func TestSendRefusesThePermanentRow(t *testing.T) {
	for _, value := range []byte{0x02, 0x04} {
		f := &fakeTransport{}
		s := newSession(t, f, Options{})
		cmd := apdu.Command{INS: 0xDA, P2: 0xD6, Data: []byte{value, 0x20}}
		if _, err := s.send(cmd); !errors.Is(err, ErrNotAllowed) || f.calls() != 0 {
			t.Error(err)
		}
		ro := newSession(t, f, Options{ReadOnly: true})
		if _, err := ro.sendPermanent(cmd); !errors.Is(err, ErrReadOnly) || f.calls() != 0 {
			t.Error(err)
		}
		// Not for the attestation key, by any way.
		cmd.P2 = 0xD9
		if _, err := s.sendPermanent(cmd); !errors.Is(err, ErrNotAllowed) || f.calls() != 0 {
			t.Error(err)
		}
	}
}
