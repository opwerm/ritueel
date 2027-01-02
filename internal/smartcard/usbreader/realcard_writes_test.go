//go:build realcard

package usbreader_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/handoff/evidence/attest"
	"ritueel.id/ritueel/internal/handoff/evidence/yubico"
	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/usbreader"
)

// testCreated is the time that this test writes for its keys, beside testFingerprints (trial_test.go).
var testCreated = time.Date(2000, time.January, 1, 0, 0, 0, 0, time.UTC)

var testSlots = [3]openpgpapp.Slot{openpgpapp.SlotSignature, openpgpapp.SlotDecryption, openpgpapp.SlotAuthentication}

// testRounds are the kinds of keys, in the order of testSlots. The last round is the profile of a person's key
// (record 0008), so that the card is left with it, except that a real encryption key is loaded and not made there.
var testRounds = []struct {
	name       string
	algorithms [3]openpgpapp.Algorithm
}{
	{"the other kinds", [3]openpgpapp.Algorithm{openpgpapp.Ed25519, openpgpapp.ECDHP384, openpgpapp.Ed25519}},
	{"the profile", [3]openpgpapp.Algorithm{openpgpapp.ECDSAP384, openpgpapp.X25519, openpgpapp.ECDSAP384}},
}

// The full round of the writes on a real test card. It WRITES: it makes three keys in each
// of two rounds, the second over the first, and verifies the factory PINs. Run it by hand on a dedicated test card, never on a card in daily use:
//
//	RITUEEL_TEST_CARD_PORT=<port> RITUEEL_TEST_CARD_SERIAL=<serial> RITUEEL_TEST_CARD_ALLOW_WRITES=yes \
//	  go test -tags realcard -count=1 -v -run TestWritingRealCard ./internal/smartcard/usbreader
//
// The card must have its factory PINs with all tries left, no fixed touch setting and no key but those of an
// earlier run of this test; anything else stops the test before the first write. Only a changed PIN is found by
// trying it, which spends one try of that PIN; everything else is read before any PIN is sent. A run
// that stopped between the birth of a key and the write of its fingerprint leaves a key whose fingerprint is all
// zeros or the one of this test, and the next run overwrites both. The test prints no serial number and no
// fingerprint.
func TestWritingRealCard(t *testing.T) {
	c := usbreader.Choice{Port: os.Getenv("RITUEEL_TEST_CARD_PORT"), Serial: os.Getenv("RITUEEL_TEST_CARD_SERIAL")}
	if c.Port == "" || c.Serial == "" {
		t.Fatal("RITUEEL_TEST_CARD_PORT and RITUEEL_TEST_CARD_SERIAL name the test card: both are required")
	}
	if os.Getenv("RITUEEL_TEST_CARD_ALLOW_WRITES") != "yes" {
		t.Fatal("RITUEEL_TEST_CARD_ALLOW_WRITES=yes is required: this test writes to the card")
	}
	bundle, err := yubico.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	s, err := usbreader.Open(c, openpgpapp.Options{})
	if err != nil {
		// The text of an error of the opening can hold a serial number.
		t.Fatalf("the card was not opened (wrong serial number: %v)", errors.Is(err, openpgpapp.ErrWrongSerial))
	}
	defer func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	}()

	// Everything that can stop the run is read first.
	tries, err := s.PINTries()
	if err != nil {
		t.Fatal(err)
	}
	if tries.User != 3 || tries.Admin != 3 {
		t.Fatalf("the card has not all tries left (%+v): nothing was sent", tries)
	}
	occupied(t, s)
	touch, err := s.TouchSettings()
	if err != nil {
		t.Fatal(err)
	}
	for i, slot := range testSlots {
		if touch[i] == openpgpapp.TouchFixed || touch[i] == openpgpapp.TouchCachedFixed {
			t.Fatalf("the %s slot has a fixed touch setting: nothing was written", slot)
		}
	}

	userPIN, adminPIN := apdu.NewSecret([]byte("123456")), apdu.NewSecret([]byte("12345678"))
	defer userPIN.Wipe()
	defer adminPIN.Wipe()
	verify := func(ref openpgpapp.PINRef, pin apdu.Secret) {
		t.Helper()
		// A card without its factory PINs spends one try here, and the test stops.
		if err := s.VerifyPIN(ref, pin, openpgpapp.PINOptions{}); err != nil {
			t.Fatalf("%v (the factory PINs are required)", err)
		}
	}
	// All of them before the first write: a changed user PIN must not be found after three keys were made.
	verify(openpgpapp.PINSignature, userPIN)
	verify(openpgpapp.PINUser, userPIN)
	verify(openpgpapp.PINAdmin, adminPIN)
	for _, r := range testRounds {
		public := makeKeys(t, s, r.algorithms)
		verify(openpgpapp.PINSignature, userPIN)
		checkSignature(t, "signature", r.algorithms[0], public[0], s.Sign)
		verify(openpgpapp.PINUser, userPIN)
		checkSignature(t, "authentication", r.algorithms[2], public[2], s.Authenticate)
		checkECDH(t, s, r.algorithms[1], public[1])
		for i, slot := range testSlots {
			verify(openpgpapp.PINSignature, userPIN)
			checkAttestation(t, s, bundle, slot, public[i])
		}
		t.Logf("%s: made, used and attested", r.name)
	}

	after, err := s.PINTries()
	if err != nil {
		t.Fatal(err)
	}
	if after.User != 3 || after.Admin != 3 {
		t.Errorf("the tries at the end: %+v", after)
	}
}

// occupied reads which slots hold a key, by the fingerprint to name for an overwrite, and stops at a key that this
// test did not make.
func occupied(t *testing.T, s *openpgpapp.Session) (overwrite [3]*[20]byte) {
	t.Helper()
	keys, err := s.KeySlots()
	if err != nil {
		t.Fatal(err)
	}
	for i, k := range keys {
		if k.Origin == openpgpapp.KeyAbsent {
			continue
		}
		// The trial of the reset loads one key, which is known by its public key.
		if k.Origin == openpgpapp.KeyImported && testSlots[i] == openpgpapp.SlotDecryption {
			if public, err := s.PublicKey(testSlots[i]); err == nil && isLoadedKey(public) {
				overwrite[i] = &k.Fingerprint
				continue
			}
		}
		// An own key without a fingerprint has no time, or the one of the key that it replaced. This test loads no key.
		unfinished := k.Fingerprint == [20]byte{} && (k.Created.IsZero() || k.Created.Equal(testCreated))
		if k.Origin == openpgpapp.KeyImported || k.Fingerprint != testFingerprints[i] && !unfinished {
			t.Fatalf("the %s slot holds a key that this test did not make: it was not touched", testSlots[i])
		}
		overwrite[i] = &k.Fingerprint
	}
	return overwrite
}

func makeKeys(t *testing.T, s *openpgpapp.Session, algorithms [3]openpgpapp.Algorithm) (public [3][]byte) {
	t.Helper()
	overwrite := occupied(t, s)
	for i, slot := range testSlots {
		key, err := s.GenerateKey(slot, algorithms[i], openpgpapp.GenerateOptions{Overwrite: overwrite[i]})
		if err != nil {
			t.Fatalf("%s: %v", slot, err)
		}
		public[i] = key.Bytes
		if read, err := s.PublicKey(slot); err != nil || read.Algorithm != key.Algorithm || !bytes.Equal(read.Bytes, key.Bytes) {
			t.Fatalf("the %s slot does not read back the key that was just made: %v", slot, err)
		}
		if err := s.SetTouch(slot, openpgpapp.TouchOff, openpgpapp.TouchOptions{}); err != nil {
			t.Fatalf("%s: %v", slot, err)
		}
		// The new key shows the fingerprint of the one that it replaced, or none.
		shows := occupied(t, s)[i]
		if shows == nil {
			t.Fatalf("the %s slot shows no key after a birth", slot)
		}
		if err := s.WriteKeyMetadata(slot, testFingerprints[i], testCreated, openpgpapp.MetadataOptions{Replaces: *shows}); err != nil {
			t.Fatalf("%s: %v", slot, err)
		}
	}
	return public
}

func checkSignature(t *testing.T, what string, algorithm openpgpapp.Algorithm, public []byte, sign func([]byte) ([]byte, error)) {
	t.Helper()
	sum := sha512.Sum384([]byte("ritueel real card test, " + what))
	signature, err := sign(sum[:])
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	ok := false
	if algorithm == openpgpapp.Ed25519 {
		ok = ed25519.Verify(public, sum[:], signature)
	} else {
		key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), public)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		ok = ecdsa.Verify(key, sum[:], new(big.Int).SetBytes(signature[:48]), new(big.Int).SetBytes(signature[48:]))
	}
	if !ok {
		t.Errorf("the %s does not verify", what)
	}
}

func checkECDH(t *testing.T, s *openpgpapp.Session, algorithm openpgpapp.Algorithm, public []byte) {
	t.Helper()
	curve := ecdh.X25519()
	if algorithm == openpgpapp.ECDHP384 {
		curve = ecdh.P384()
	}
	peer, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	card, err := curve.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	want, err := peer.ECDH(card)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Decipher(peer.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Error("the two sides of ECDH do not agree")
	}
}

// checkAttestation proves with the maker's certificates that the key of the slot was made on the card. It uses the chain
// rule of the maker verifier and not the verifier of the store openpgp-card, which takes an ECDSA P-384 key only.
func checkAttestation(t *testing.T, s *openpgpapp.Session, bundle *attest.Bundle, slot openpgpapp.Slot, public []byte) {
	t.Helper()
	a, err := s.Attest(slot)
	if err != nil {
		t.Fatalf("%s: %v", slot, err)
	}
	evidence, err := json.Marshal(map[string][]string{"attestation": {
		base64.StdEncoding.EncodeToString(a.Key), base64.StdEncoding.EncodeToString(a.Card),
	}})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := attest.ParseAttestation(evidence)
	if err != nil {
		t.Fatalf("%s: %v", slot, err)
	}
	if err := bundle.Verify(attest.AppletOpenPGP, parsed, time.Now()); err != nil {
		t.Errorf("%s: %v", slot, err)
	}
	// The key is the last field of the public key information, for each kind of key here.
	if info := parsed.Leaf.RawSubjectPublicKeyInfo; !bytes.HasSuffix(info, public) {
		t.Errorf("%s: the certificate is of another key", slot)
	}
}
