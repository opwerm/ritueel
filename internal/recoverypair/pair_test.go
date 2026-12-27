package recoverypair

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// card stands in for a P-384 key on a card: it answers ECDH and counts the calls.
type card struct {
	*ecdh.PrivateKey
	calls  int
	answer func(*ecdh.PublicKey) ([]byte, error) // in place of the key's own answer
}

func (c *card) ECDH(peer *ecdh.PublicKey) ([]byte, error) {
	c.calls++
	if c.answer != nil {
		return c.answer(peer)
	}
	return c.PrivateKey.ECDH(peer)
}

func newCard(t testing.TB) *card {
	t.Helper()
	k, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &card{PrivateKey: k}
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func newPair(t *testing.T, seed []byte, c *card) Pair {
	t.Helper()
	p, err := NewPair(seed, c.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPairOpensWithBothHalves(t *testing.T) {
	c := newCard(t)
	p := newPair(t, testSeed(), c)
	record, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParsePair(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := back.Test(testSeed(), c); err != nil || c.calls != 1 {
		t.Fatalf("%v, %d calls", err, c.calls)
	}
	if err := back.CheckPaper(testSeed()); err != nil || c.calls != 1 {
		t.Fatal(err)
	}
}

func TestPairRefusals(t *testing.T) {
	c := newCard(t)
	p := newPair(t, testSeed(), c)
	otherSeed := testSeed()
	otherSeed[0] ^= 1
	other := newCard(t)
	answers := func(f func(*ecdh.PublicKey) ([]byte, error)) *card {
		return &card{PrivateKey: c.PrivateKey, answer: f}
	}
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		seed  []byte
		card  ecdh.KeyExchanger
		want  string
		calls int
	}{
		{"another paper", otherSeed, c, "the typed paper is not the ML-KEM half of this pair", 0},
		{"a short seed", testSeed()[:32], c, "the typed paper: mlkem: invalid seed length", 0},
		{"another card", testSeed(), other, "the card's key is not the P-384 half of this pair", 0},
		{"no card", testSeed(), nil, "the card's key is not a P-384 key", 0},
		{"another curve", testSeed(), x, "the card's key is not a P-384 key", 0},
		{"the card fails", testSeed(), answers(func(*ecdh.PublicKey) ([]byte, error) { return nil, errors.New("no touch") }),
			"the card did not answer the key agreement: no touch", 1},
		{"a short answer", testSeed(), answers(func(*ecdh.PublicKey) ([]byte, error) { return make([]byte, 32), nil }),
			"the card answered 32 bytes, not 48", 1},
		{"the public key of the card and the secret of another", testSeed(), answers(other.PrivateKey.ECDH),
			"the two halves do not open the test file: the card's answer is not from its key: ", 1},
	} {
		if f, ok := tc.card.(*card); ok {
			f.calls = 0
		}
		err := p.Test(tc.seed, tc.card)
		if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
		if f, ok := tc.card.(*card); ok && f.calls != tc.calls {
			t.Errorf("%s: the card was asked %d times, not %d", tc.name, f.calls, tc.calls)
		}
	}
	if err := p.CheckPaper(otherSeed); err == nil {
		t.Error("another paper fits the public half")
	}
}

// z, lines 5 to 8, is no part of the public key and does not open a file. A fault
// there that passed the check digits would be seen by nothing, and would cost nothing.
func TestAFaultInZIsNotSeenAndStillOpens(t *testing.T) {
	c := newCard(t)
	p := newPair(t, testSeed(), c)
	seed := testSeed()
	seed[SeedSize-1] ^= 1
	if err := p.CheckPaper(seed); err != nil {
		t.Fatal(err)
	}
	if err := p.Test(seed, c); err != nil {
		t.Fatal(err)
	}
}

func TestPublicHalvesRefusals(t *testing.T) {
	c := newCard(t)
	good := newPair(t, testSeed(), c)
	for want, p := range map[string]Pair{
		"the public halves have version 2":         {2, good.MLKEM1024, good.P384},
		"the ML-KEM-1024 public half is not a key": {1, good.MLKEM1024[1:], good.P384},
		"the P-384 public half is not a key":       {1, good.MLKEM1024, good.P384[1:]},
	} {
		record, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		_, parsed := ParsePair(record)
		for _, err := range []error{parsed, p.Test(testSeed(), c), p.CheckPaper(testSeed())} {
			if err == nil || !strings.HasPrefix(err.Error(), want) {
				t.Errorf("%v, want %q", err, want)
			}
		}
	}
	if _, err := ParsePair([]byte(`{"version":1,"seed":""}`)); err == nil {
		t.Error("an unknown member is read")
	}
	if _, err := NewPair(testSeed()[1:], c.PublicKey()); err == nil {
		t.Error("a short seed")
	}
	if _, err := NewPair(testSeed(), nil); err == nil {
		t.Error("no card key")
	}
}

// The known answer of MLKEM1024-P384 with HKDF-SHA384 and AES-256-GCM, from the
// vectors of draft-ietf-hpke-pq that Go's source holds in
// src/crypto/hpke/testdata/hpke-pq.json. It is opened through join.
func TestKnownAnswerOfTheDraft(t *testing.T) {
	root, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(root)), "src", "crypto", "hpke", "testdata", "hpke-pq.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Mode                  uint16
		KEM                   uint16 `json:"kem_id"`
		KDF                   uint16 `json:"kdf_id"`
		AEAD                  uint16 `json:"aead_id"`
		Info, SkRm, PkRm, Enc string
		Encryptions           []struct{ Aad, Ct, Pt string }
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	un := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	found := 0
	for _, v := range vectors {
		if v.Mode != 0 || v.KEM != hpke.MLKEM1024P384().ID() || v.KDF != hpke.HKDFSHA384().ID() || v.AEAD != hpke.AES256GCM().ID() {
			continue
		}
		found++
		// The draft derives both halves from one seed of 32 bytes.
		expand := sha3.NewSHAKE256()
		_, _ = expand.Write(un(v.SkRm))
		seed, scalar := make([]byte, SeedSize), make([]byte, sharedSize)
		_, _ = expand.Read(seed)
		_, _ = expand.Read(scalar)
		dk, err := mlkem.NewDecapsulationKey1024(seed)
		if err != nil {
			t.Fatal(err)
		}
		k, err := ecdh.P384().NewPrivateKey(scalar)
		if err != nil {
			t.Fatal(err)
		}
		if p := (Pair{Version, dk.EncapsulationKey().Bytes(), k.PublicKey().Bytes()}); !bytes.Equal(append(p.MLKEM1024, p.P384...), un(v.PkRm)) {
			t.Fatal("the public key differs from the vector")
		}
		priv, err := join(dk, k)
		if err != nil {
			t.Fatal(err)
		}
		r, err := hpke.NewRecipient(un(v.Enc), priv, hpke.HKDFSHA384(), hpke.AES256GCM(), un(v.Info))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range v.Encryptions {
			got, err := r.Open(un(e.Aad), un(e.Ct))
			if err != nil || !bytes.Equal(got, un(e.Pt)) {
				t.Fatalf("%v", err)
			}
		}
		if len(v.Encryptions) == 0 {
			t.Fatal("the vector has no encryption")
		}
	}
	if found != 1 {
		t.Fatalf("%d vectors of this suite", found)
	}
}
