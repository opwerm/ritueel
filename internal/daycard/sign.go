package daycard

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"math/big"

	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// The lengths of a digest of SHA-384 and of one half of a signature of ECDSA P-384.
const (
	digestLen = 48
	halfLen   = 48
)

// Signer signs with one key that its [Card] has made: the back signature with which a subkey accepts its primary
// key. Make it with [Card.Signer].
type Signer struct {
	c    *Card
	slot openpgpapp.Slot
	key  *ecdsa.PublicKey
}

// Signer returns the signer of a key that [Card.Bear] of this Card returned, for the signature or the authentication
// slot. Any other key is [ErrNotBornHere]: the keys that the card held before the ceremony are never used. It sends
// nothing, and its errors do not end the card.
func (c *Card) Signer(k Key) (*Signer, error) {
	switch c.phase {
	case ended:
		return nil, ErrEnded
	case unlocked:
	default:
		return nil, ErrOrder
	}
	if !c.made(k.Slot, k.Public) {
		return nil, ErrNotBornHere
	}
	return &Signer{c: c, slot: k.Slot, key: c.born[k.Slot-openpgpapp.SlotSignature]}, nil
}

// made reports whether the key is the one that this Card made last in the slot.
func (c *Card) made(slot openpgpapp.Slot, key *ecdsa.PublicKey) bool {
	if !bears(slot) || key == nil {
		return false
	}
	born := c.born[slot-openpgpapp.SlotSignature]
	return born != nil && born.Equal(key)
}

// Sign signs a digest of 48 bytes (SHA-384) on the card and returns r and s, 48 bytes each. The user PIN is verified
// before each signature, for the use that the slot asks for, and the card waits for a touch when the slot is set to
// want one. The signature is verified with the public key before it is returned. It may be called once for each
// primary key.
//
// Every error ends the card and wipes the user PIN, so a PIN that the card refuses is never sent again. [ErrEnded]
// and [ErrNotBornHere] sent nothing.
func (s *Signer) Sign(digest []byte) ([]byte, error) {
	if s.c.phase != unlocked {
		return nil, ErrEnded
	}
	signature, err := s.sign(digest)
	if err != nil {
		s.c.end()
		return nil, fmt.Errorf("daycard: the signature with the %s key: %w", s.slot, err)
	}
	return signature, nil
}

func (s *Signer) sign(digest []byte) ([]byte, error) {
	if !s.c.made(s.slot, s.key) {
		return nil, ErrNotBornHere
	}
	if len(digest) != digestLen {
		return nil, fmt.Errorf("%w: a digest is %d bytes", openpgpapp.ErrBadArgument, digestLen)
	}
	// The card keeps two verifications of the one user PIN: one for signatures and one for every other use.
	ref, use := openpgpapp.PINSignature, s.c.s.Sign
	if s.slot == openpgpapp.SlotAuthentication {
		ref, use = openpgpapp.PINUser, s.c.s.Authenticate
	}
	if err := s.c.s.VerifyPIN(ref, s.c.user, openpgpapp.PINOptions{}); err != nil {
		return nil, err
	}
	signature, err := use(digest)
	if err != nil {
		// Only the signing command itself counts: a read before it can be refused for another reason.
		var refused *openpgpapp.StatusError
		if errors.As(err, &refused) && (refused.SW == 0x6600 || refused.SW == 0x6982) &&
			(refused.Op == "compute-signature" || refused.Op == "authenticate") {
			return nil, fmt.Errorf("%w: %w", ErrRefusedAfterPIN, err)
		}
		return nil, err
	}
	if len(signature) != 2*halfLen ||
		!ecdsa.Verify(s.key, digest, new(big.Int).SetBytes(signature[:halfLen]), new(big.Int).SetBytes(signature[halfLen:])) {
		return nil, ErrBadSignature
	}
	return signature, nil
}
