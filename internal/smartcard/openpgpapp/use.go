package openpgpapp

import (
	"crypto/ecdh"
	"crypto/subtle"
	"fmt"
	"slices"

	"ritueel.id/ritueel/internal/smartcard/apdu"
)

// The methods that use a key. Each needs a verified PIN and, when the key asks for it, a touch, and each is
// refused in a read-only session.

// Sign computes a signature of a digest with the signature key (section 7.2.10). [PINSignature] has to be
// verified, and a card may want it again for each signature. For ECDSA on P-384 the digest is the 48 bytes
// of SHA-384 and the answer is r and s, 48 bytes each. For Ed25519 the card signs the given bytes as the
// message, here a digest of 32, 48 or 64 bytes, and the answer is the 64 bytes of the signature.
func (s *Session) Sign(digest []byte) ([]byte, error) {
	cmd := apdu.Command{INS: 0x2A, P1: 0x9E, P2: 0x9A}
	out, err := s.sign(SlotSignature, cmd, digest)
	return out, after(err, "the signature counter may have gone up")
}

// Authenticate is [Session.Sign] with the authentication key (INTERNAL AUTHENTICATE, section 7.2.13).
// [PINUser] has to be verified.
func (s *Session) Authenticate(digest []byte) ([]byte, error) {
	return s.sign(SlotAuthentication, apdu.Command{INS: 0x88}, digest)
}

func (s *Session) sign(slot Slot, cmd apdu.Command, digest []byte) ([]byte, error) {
	if err := s.writable("use a key"); err != nil {
		return nil, err
	}
	s.op.Lock()
	defer s.op.Unlock()
	algorithm, err := s.slotAlgorithm(slot)
	if err != nil {
		return nil, err
	}
	lengths, size := []int{48}, 96
	if algorithm == Ed25519 {
		lengths, size = []int{32, 48, 64}, 64
	}
	if !slices.Contains(lengths, len(digest)) {
		return nil, fmt.Errorf("%w: a digest of %d bytes for %s", ErrBadArgument, len(digest), algorithm)
	}
	cmd.Data, cmd.Le = append([]byte(nil), digest...), apdu.MaxShortLe
	out, err := s.send(cmd)
	if err != nil {
		return nil, err
	}
	if len(out) != size {
		return nil, unexpected("the signature", fmt.Sprintf("it is %d bytes, not %d", len(out), size))
	}
	return out, nil
}

// Decipher computes the ECDH shared secret of the decryption key and another public key (section 7.2.11).
// [PINUser] has to be verified. The other key is 32 bytes for X25519 and the 97 bytes 04 || x || y for
// P-384; the secret is 32 bytes and 48 bytes (the x coordinate). The secret is the caller's, who overwrites
// it after use. A P-384 point that is not on the curve is not sent, and a secret of all zeros is an error: it
// comes from a key of low order and is known to everybody (RFC 7748, section 6.1).
func (s *Session) Decipher(peer []byte) ([]byte, error) {
	if err := s.writable("use a key"); err != nil {
		return nil, err
	}
	s.op.Lock()
	defer s.op.Unlock()
	algorithm, err := s.slotAlgorithm(SlotDecryption)
	if err != nil {
		return nil, err
	}
	begins, point, size := cipherX25519, x25519Len, x25519Len
	whole := len(peer) == point
	if algorithm == ECDHP384 {
		// The 04 is the first byte of the point and the last of the fixed beginning.
		begins, size = cipherP384[:len(cipherP384)-1], 48
		_, err := ecdh.P384().NewPublicKey(peer) // the length, the 04 and the curve
		whole = err == nil
	}
	if !whole {
		return nil, fmt.Errorf("%w: it is no public key of %s", ErrBadArgument, algorithm)
	}
	out, err := s.send(apdu.Command{INS: 0x2A, P1: 0x80, P2: 0x86, Data: append(append([]byte(nil), begins...), peer...), Le: apdu.MaxShortLe})
	if err != nil {
		return nil, err
	}
	if len(out) != size {
		clear(out)
		return nil, unexpected("the shared secret", fmt.Sprintf("it is not %d bytes", size))
	}
	if subtle.ConstantTimeCompare(out, make([]byte, size)) == 1 {
		return nil, unexpected("the shared secret", "it is all zeros, so the other key is not a good one")
	}
	return out, nil
}

// Attestation is the evidence that a key was made on a card, as the two certificates of a proof in their
// order (check 7 of the hand-off contract): the certificate of the key, which the card just made, and the
// card's own certificate, which signed it. Both are DER. The layer does not read them.
type Attestation struct {
	Key, Card []byte
}

// Attest makes the attestation certificate of the key in a slot (the vendor's command 80 FB, attestation
// page) and returns it with the card's own certificate (FC). [PINSignature] has to be verified, for every
// slot. It overwrites the cardholder certificate of the slot. A key that was loaded onto the card is not
// attested: the card refuses.
//
// Where the certificate of a slot is chosen (SELECT DATA), the occurrence is 2 for signature, 1 for
// decryption and 0 for authentication (attestation page). The data of that command is the one of the card
// specification; yubikit puts a byte 06 before it for firmware up to 5.4.3, which this layer does not, so
// such a card is not served.
func (s *Session) Attest(slot Slot) (Attestation, error) {
	if _, ok := slot.template(); !ok {
		return Attestation{}, badSlot()
	}
	if err := s.writable("attest a key"); err != nil {
		return Attestation{}, err
	}
	if s.identity.Serial != 0 && s.identity.Manufacturer != ManufacturerYubico {
		return Attestation{}, fmt.Errorf("%w: the card's maker has no attestation command", ErrBadArgument)
	}
	s.op.Lock()
	defer s.op.Unlock()
	if _, err := s.send(apdu.Command{CLA: 0x80, INS: 0xFB, P1: byte(slot), Le: apdu.MaxShortLe}); err != nil {
		return Attestation{}, after(err, "the certificate of the "+slot.String()+" key may have been overwritten")
	}
	made := "the certificate of the " + slot.String() + " key was overwritten and not read"
	occurrence := byte(SlotAuthentication - slot)
	if _, err := s.send(apdu.Command{INS: 0xA5, P1: occurrence, P2: 0x04, Data: []byte{0x60, 0x04, 0x5C, 0x02, 0x7F, 0x21}, Le: apdu.MaxShortLe}); err != nil {
		return Attestation{}, fmt.Errorf("openpgpapp: %s: %w", made, err)
	}
	var a Attestation
	var err error
	if a.Key, err = s.object(tagCertificate); err != nil {
		return Attestation{}, fmt.Errorf("openpgpapp: %s: %w", made, err)
	}
	if a.Card, err = s.object(tagAttestation); err != nil {
		return Attestation{}, fmt.Errorf("openpgpapp: the card's own certificate: %w", err)
	}
	if len(a.Key) == 0 || len(a.Card) == 0 {
		return Attestation{}, unexpected("the attestation", "a certificate is empty")
	}
	return a, nil
}
