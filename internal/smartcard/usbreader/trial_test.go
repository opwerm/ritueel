package usbreader_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"

	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// How the tests on a real card know a test card. It stands in a file without the tag realcard, so that every run checks it:
// these rules keep a key of a person from the trial of the reset (realcard_reset_test.go).

// testFingerprints are what TestWritingRealCard writes for its keys. They are no fingerprints of any key: they are how the
// test knows the keys of its own earlier run.
var testFingerprints = [3][20]byte{
	[20]byte([]byte("ritueel-test-sig-001")),
	[20]byte([]byte("ritueel-test-dec-001")),
	[20]byte([]byte("ritueel-test-aut-001")),
}

// loadedFingerprint is the same for the key that the trial loads. That key is known by its public key, which is the same on
// every card, and not by this.
var loadedFingerprint = [20]byte([]byte("ritueel-test-dec-002"))

// loadedKey is the X25519 private key that the trial loads into the decryption place. Everybody can compute it, so it
// protects nothing.
func loadedKey() [sha256.Size]byte {
	return sha256.Sum256([]byte("ritueel real card test, a loaded key"))
}

// isLoadedKey says whether a public key is the one of loadedKey.
func isLoadedKey(k openpgpapp.PublicKey) bool {
	private := loadedKey()
	key, err := ecdh.X25519().NewPrivateKey(private[:])
	return err == nil && k.Algorithm == openpgpapp.X25519 && bytes.Equal(k.Bytes, key.PublicKey().Bytes())
}

// trialReady says why a step that sends something must not begin on this card, before anything is sent. Each of the three
// places holds a key of these tests or none, and the signature place holds one: an empty card is not known to be a test card.
// The counters are at the start of the step, or where a stop of that step leaves them, so a step that stopped goes on.
func trialReady(step string, p daycard.Part) error {
	if p.Off {
		return errors.New("the GPG part is switched off")
	}
	for i, k := range p.Keys {
		ours := false
		switch k.Origin {
		case openpgpapp.KeyAbsent:
			ours = i != 0
		case openpgpapp.KeyGenerated:
			ours = k.Fingerprint == testFingerprints[i]
		case openpgpapp.KeyImported:
			ours = i == 1 && isLoadedKey(k.Public)
		}
		if !ours {
			return fmt.Errorf("place %d of 3 (signature, decryption, authentication) does not hold a key of these tests", i+1)
		}
	}
	type limits struct{ leastUser, leastAdmin, mostAdmin int }
	l, ok := map[string]limits{
		"key": {2, 2, 3},
		"3":   {0, 2, 3},
		"4":   {2, 0, 3},
		"5":   {2, 0, 3},
		"7":   {0, 0, 0},
	}[step]
	if t := p.Tries; !ok || t.User < l.leastUser || t.User > 3 || t.Admin < l.leastAdmin || t.Admin > l.mostAdmin {
		return fmt.Errorf("the step %q does not begin with the tries %+v", step, t)
	}
	return nil
}

func TestTheTrialKnowsATestCard(t *testing.T) {
	type part = daycard.Part
	private := loadedKey()
	key, err := ecdh.X25519().NewPrivateKey(private[:])
	if err != nil {
		t.Fatal(err)
	}
	loaded := openpgpapp.PublicKey{Algorithm: openpgpapp.X25519, Bytes: key.PublicKey().Bytes()}
	// The card that TestWritingRealCard leaves.
	card := func(change func(*part)) part {
		p := part{Serial: 1, Renewable: true, Tries: openpgpapp.PINTries{User: 3, Admin: 3}}
		for i := range p.Keys {
			p.Keys[i].Origin, p.Keys[i].Fingerprint = openpgpapp.KeyGenerated, testFingerprints[i]
		}
		change(&p)
		return p
	}
	for name, tc := range map[string]struct {
		change func(*part)
		ok     bool
	}{
		"all three are of the test":   {func(*part) {}, true},
		"two empty places":            {func(p *part) { p.Keys[1], p.Keys[2] = absent(), absent() }, true},
		"the loaded key":              {func(p *part) { p.Keys[1].Origin, p.Keys[1].Public = openpgpapp.KeyImported, loaded }, true},
		"no signature key":            {func(p *part) { p.Keys[0] = absent() }, false},
		"a real signature key":        {func(p *part) { p.Keys[0].Fingerprint[0]++ }, false},
		"a real decryption key":       {func(p *part) { p.Keys[1].Fingerprint[0]++ }, false},
		"a real authentication key":   {func(p *part) { p.Keys[2].Fingerprint[0]++ }, false},
		"a key with no fingerprint":   {func(p *part) { p.Keys[2].Fingerprint = [20]byte{} }, false},
		"the key of another place":    {func(p *part) { p.Keys[2].Fingerprint = testFingerprints[1] }, false},
		"another imported key":        {func(p *part) { p.Keys[1].Origin = openpgpapp.KeyImported }, false},
		"the loaded key in the wrong": {func(p *part) { p.Keys[2].Origin, p.Keys[2].Public = openpgpapp.KeyImported, loaded }, false},
		"a place is not reported":     {func(p *part) { p.Keys[2].Origin = openpgpapp.KeyNotReported }, false},
		"switched off":                {func(p *part) { p.Off = true }, false},
	} {
		for _, step := range []string{"key", "3", "4", "5", "7"} {
			p := card(tc.change)
			if step == "7" {
				p.Tries.Admin = 0
			}
			if err := trialReady(step, p); (err == nil) != tc.ok {
				t.Errorf("%s, step %s: %v", name, step, err)
			}
		}
	}
	// The counters from which each step begins or goes on, as user and Admin PIN.
	for step, want := range map[string][][2]int{
		"key": {{2, 2}, {2, 3}, {3, 2}, {3, 3}},
		"3":   {{0, 2}, {0, 3}, {1, 2}, {1, 3}, {2, 2}, {2, 3}, {3, 2}, {3, 3}},
		"4":   {{2, 0}, {2, 1}, {2, 2}, {2, 3}, {3, 0}, {3, 1}, {3, 2}, {3, 3}},
		"5":   {{2, 0}, {2, 1}, {2, 2}, {2, 3}, {3, 0}, {3, 1}, {3, 2}, {3, 3}},
		"7":   {{0, 0}, {1, 0}, {2, 0}, {3, 0}},
		"1":   nil,
	} {
		var got [][2]int
		for user := 0; user <= 4; user++ {
			for admin := 0; admin <= 4; admin++ {
				p := card(func(p *part) { p.Tries.User, p.Tries.Admin = user, admin })
				if trialReady(step, p) == nil {
					got = append(got, [2]int{user, admin})
				}
			}
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("step %s begins with %v, want %v", step, got, want)
		}
	}
}

func absent() daycard.PartKey {
	return daycard.PartKey{KeySlot: openpgpapp.KeySlot{Origin: openpgpapp.KeyAbsent}}
}
