package recoverypair

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"

	"ritueel.id/ritueel/internal/strictjson"
)

// testInfo keeps the test file apart from every backup.
const testInfo = "ritueel recovery pair, version 1, test file only, never a backup"

// sharedSize is the length of a P-384 shared secret.
const sharedSize = 48

// Pair is the two public halves as a record keeps them.
//
// The recipient of the pair is MLKEM1024 followed by P384, 1665 bytes. That is the public key of MLKEM1024-P384 as
// crypto/hpke reads it.
type Pair struct {
	Version   int    `json:"version"`
	MLKEM1024 []byte `json:"mlkem1024"` // the encapsulation key, 1568 bytes
	P384      []byte `json:"p384"`      // the uncompressed point, 97 bytes
}

// NewPair gives the public halves of a seed and of the card's public key.
func NewPair(seed []byte, card *ecdh.PublicKey) (Pair, error) {
	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		return Pair{}, fmt.Errorf("the seed: %w", err)
	}
	if card == nil || card.Curve() != ecdh.P384() {
		return Pair{}, errors.New("the card's key is not a P-384 key")
	}
	return Pair{Version, dk.EncapsulationKey().Bytes(), card.Bytes()}, nil
}

// ParsePair reads the JSON form of a Pair and checks both halves.
func ParsePair(data []byte) (Pair, error) {
	var p Pair
	if err := strictjson.Unmarshal(data, &p, strictjson.Options{}); err != nil {
		return Pair{}, err
	}
	if _, err := p.publicKey(); err != nil {
		return Pair{}, err
	}
	return p, nil
}

func (p Pair) publicKey() (hpke.PublicKey, error) {
	if p.Version != Version {
		return nil, fmt.Errorf("the public halves have version %d, and this program reads version %d", p.Version, Version)
	}
	ek, err := mlkem.NewEncapsulationKey1024(p.MLKEM1024)
	if err != nil {
		return nil, fmt.Errorf("the ML-KEM-1024 public half is not a key: %w", err)
	}
	point, err := ecdh.P384().NewPublicKey(p.P384)
	if err != nil {
		return nil, fmt.Errorf("the P-384 public half is not a key: %w", err)
	}
	return hpke.NewHybridPublicKey(ek, point)
}

// Head is what stands above the lines on the paper. Nothing in it is secret. The
// eight characters are the start of the SHA-256 of the ML-KEM public half.
func (p Pair) Head(label string) string {
	sum := sha256.Sum256(p.MLKEM1024)
	return fmt.Sprintf("ritueel recovery paper, version %d\nkey: %s\npublic half: %x\n", p.Version, label, sum[:4])
}

// HeadOf is [Pair.Head] for a seed whose card half is not born yet.
func HeadOf(label string, seed []byte) (string, error) {
	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		return "", fmt.Errorf("the seed: %w", err)
	}
	return Pair{Version: Version, MLKEM1024: dk.EncapsulationKey().Bytes()}.Head(label), nil
}

// CheckPaper checks the typed seed alone against the recorded ML-KEM public half.
// The second half of the seed, z, is no part of the public key, so this check
// cannot see a fault in lines 5 to 8. Such a fault does not stop a backup from
// being opened.
func (p Pair) CheckPaper(seed []byte) error {
	_, err := p.paperKey(seed)
	return err
}

func (p Pair) paperKey(seed []byte) (*mlkem.DecapsulationKey1024, error) {
	if _, err := p.publicKey(); err != nil {
		return nil, err
	}
	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		return nil, fmt.Errorf("the typed paper: %w", err)
	}
	if !bytes.Equal(dk.EncapsulationKey().Bytes(), p.MLKEM1024) {
		return nil, errors.New("the typed paper is not the ML-KEM half of this pair")
	}
	return dk, nil
}

// cardAnswer passes the one key agreement to the card and keeps what it refused.
type cardAnswer struct {
	ecdh.KeyExchanger
	secret []byte
	err    error
}

func (c *cardAnswer) ECDH(peer *ecdh.PublicKey) ([]byte, error) {
	secret, err := c.KeyExchanger.ECDH(peer)
	c.secret = secret
	switch {
	case err != nil:
		c.err = fmt.Errorf("the card did not answer the key agreement: %w", err)
	case len(secret) != sharedSize:
		c.err = fmt.Errorf("the card answered %d bytes, not %d", len(secret), sharedSize)
	}
	return secret, c.err
}

// Test closes 32 random bytes to the public pair and opens them with the typed
// seed and the card. It asks the card for one key agreement, and only after the
// seed and the card's public key fit the pair.
func (p Pair) Test(seed []byte, card ecdh.KeyExchanger) error {
	pub, err := p.publicKey()
	if err != nil {
		return err
	}
	if card == nil || card.Curve() != ecdh.P384() || card.PublicKey() == nil {
		return errors.New("the card's key is not a P-384 key")
	}
	if !bytes.Equal(card.PublicKey().Bytes(), p.P384) {
		return errors.New("the card's key is not the P-384 half of this pair")
	}
	dk, err := p.paperKey(seed)
	if err != nil {
		return err
	}
	msg := make([]byte, 32)
	_, _ = rand.Read(msg) // never fails
	closed, err := hpke.Seal(pub, hpke.HKDFSHA384(), hpke.AES256GCM(), []byte(testInfo), msg)
	if err != nil {
		return fmt.Errorf("closing the test file: %w", err)
	}
	answer := &cardAnswer{KeyExchanger: card}
	defer func() { clear(answer.secret) }()
	priv, err := join(dk, answer)
	if err != nil {
		return err
	}
	opened, err := hpke.Open(priv, hpke.HKDFSHA384(), hpke.AES256GCM(), []byte(testInfo), closed)
	switch {
	case answer.err != nil:
		return answer.err
	case err != nil:
		return fmt.Errorf("the two halves do not open the test file: the card's answer is not from its key: %w", err)
	case !bytes.Equal(opened, msg):
		return errors.New("the test file opened to other bytes")
	}
	return nil
}

// join makes the private key of MLKEM1024-P384 from its two halves.
func join(dk *mlkem.DecapsulationKey1024, card ecdh.KeyExchanger) (hpke.PrivateKey, error) {
	return hpke.NewHybridPrivateKey(dk, card)
}
