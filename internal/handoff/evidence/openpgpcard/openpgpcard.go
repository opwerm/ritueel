// Package openpgpcard is check 7 of the hand-off contract for the key store openpgp-card: the evidence of
// a key in the OpenPGP applet of a card, which is the certificate the card returns for the key and the
// card's own certificate ("Evidence for an OpenPGP-card key (check 7)" and the section openpgp-card of
// docs/reference/hand-off-contract.md). [Verifier] verifies that the chain leads to a pinned maker root
// through the maker's OpenPGP intermediates, reads what the card says of the key, holds it to the subkey of
// the request, and returns the attested key with it.
//
// The order is parse, chain, then values, as in package piv: nothing of a certificate whose chain failed is
// read, and no evidence is returned beside an error. The package reads bytes only.
//
// A chain that verifies shows a card of the maker, and not whose card it is. The serial number in the evidence
// says which card it is; the checker holds it to the card that the delegation names
// ([handoff.Delegation.CardSerial]), and this package only returns it.
package openpgpcard

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/handoff/evidence/attest"
	"ritueel.id/ritueel/internal/openpgp"
)

// Verifier is check 7 for the store openpgp-card. It is made by [New], is immutable and is safe for
// concurrent use. The zero Verifier refuses every call (with an error that is not a verdict on the
// evidence).
type Verifier struct {
	b *attest.Bundle
}

var _ handoff.EvidenceVerifier = (*Verifier)(nil)

// New returns the verifier of openpgp-card evidence that trusts the pinned set b. A nil bundle is an error.
func New(b *attest.Bundle) (*Verifier, error) {
	if b == nil {
		return nil, errors.New("openpgpcard: no attestation bundle")
	}
	return &Verifier{b: b}, nil
}

// minFirmware is the oldest firmware whose attestation is accepted, whatever the policy of the certifier says.
// It is the floor that record 0003 (rule 13) gives a root card, and the oldest firmware whose certificates the
// maker issues under the root that the program carries (package yubico). A policy may ask for a newer one
// (check 9).
func minFirmware() [3]byte { return [3]byte{5, 7, 4} }

// Verify implements [handoff.EvidenceVerifier] for the store openpgp-card and a request of type
// openpgp-subkey. The chain runs through the OpenPGP intermediates of the bundle and never through the piv
// ones. Once it verified at now, these are refused with proof-invalid:
//
//   - a subject of the key's certificate that is not that of the signature key or of the authentication key,
//     or that is the other one than the capability of the proof asks for;
//   - extensions that [parseFields] refuses;
//   - a key that the card did not make itself, and a firmware older than 5.7.4;
//   - a fingerprint or a creation time that is not that of the subkey in the request. All zero is what a card
//     holds before the two are written to it, and is refused too: the contract does not allow it.
//
// The fingerprint covers the key, so the two last values are held to the subkey only when the attested key is
// the subkey's key. For another key the evidence is returned as it is, and check 8 refuses it with
// key-mismatch.
//
// The evidence has the key, the firmware, the serial number and the touch setting ("off", "on" or "cached",
// with ", fixed" after it when it cannot be changed), and Details with the slot, the serial number, the
// fingerprint, the creation time, the form factor when the certificate has it, the extensions that were not
// read when there are any, "policy_read" = "false" (the attestation holds no PIN policy, and PINPolicy is
// empty) and the version and the digest of the bundle.
//
// A refusal is a *[handoff.CodeError] with proof-invalid or malformed, in fixed words. A done or nil context,
// a nil proof, a proof of another store or type, a request with no subkey that package openpgp reads, a zero
// now and a zero Verifier are errors that are not a refusal.
func (v *Verifier) Verify(ctx context.Context, r *handoff.Request, p *handoff.Proof, now time.Time) (*handoff.Evidence, error) {
	if v == nil || v.b == nil {
		return nil, errors.New("openpgpcard: the verifier was not made by New")
	}
	if p != nil && p.Type != handoff.TypeOpenPGP {
		return nil, errors.New("openpgpcard: the evidence of this store is read for a request of type openpgp-subkey only")
	}
	att, err := v.b.Attest(ctx, attest.AppletOpenPGP, p, now)
	if err != nil {
		return nil, err
	}
	subkey, err := subkeyOf(r)
	if err != nil {
		return nil, err
	}
	key, err := attest.KeyOf(att.Leaf)
	if err != nil {
		return nil, err
	}
	slot, err := slotOf(att.Leaf.RawSubject, p.Capabilities)
	if err != nil {
		return nil, refuse(err)
	}
	f, err := parseFields(att.Leaf.Extensions)
	if err != nil {
		return nil, refuse(err)
	}
	if err := f.judge(); err != nil {
		return nil, refuse(err)
	}
	if key.Equal(subkey.PublicKey()) {
		if err := f.judgeSubkey(subkey); err != nil {
			return nil, refuse(err)
		}
	}
	details := map[string]string{
		attest.DetailSlot:          slot,
		attest.DetailSerial:        f.serial,
		attest.DetailFingerprint:   f.fingerprintText(),
		attest.DetailCreated:       f.createdTime().Format(time.RFC3339),
		attest.DetailPolicyRead:    "false",
		attest.DetailBundleVersion: v.b.Version(),
		attest.DetailBundleSHA256:  v.b.SHA256(),
	}
	if f.formFactor != "" {
		details[attest.DetailFormFactor] = f.formFactor
	}
	if len(f.unread) > 0 {
		details[attest.DetailUnread] = strings.Join(f.unread, " ")
	}
	return &handoff.Evidence{
		Key:         key,
		Serial:      f.serial,
		Firmware:    fmt.Sprintf("%d.%d.%d", f.firmware[0], f.firmware[1], f.firmware[2]),
		TouchPolicy: f.touch,
		Details:     details,
	}, nil
}

// refuse makes the refusal of the evidence with the fixed words of err.
func refuse(err error) error {
	return &handoff.CodeError{Code: handoff.CodeProofInvalid, Detail: err.Error()}
}

// subkeyOf reads the subkey of the request with the reader that check 2 used. The checker calls a verifier only
// after that check, so a request with no such subkey is a fault of the caller and not a refusal.
func subkeyOf(r *handoff.Request) (*openpgp.Subkey, error) {
	if r == nil {
		return nil, errors.New("openpgpcard: no request to hold the evidence to")
	}
	first, _, err := openpgp.SplitSubkeyFile(r.Files[handoff.FileSubkey], handoff.MaxPrimaries)
	if err != nil {
		return nil, fmt.Errorf("openpgpcard: the subkey of the request cannot be read: %w", err)
	}
	s, err := openpgp.ReadSubkey(first)
	if err != nil {
		return nil, fmt.Errorf("openpgpcard: the subkey of the request cannot be read: %w", err)
	}
	return s, nil
}

// slotOf reads the slot of the key from the subject of its certificate, which is one common name, and holds it
// to the capabilities of the proof: the signature key signs and the authentication key authenticates. The
// subject is the card's own word for the slot, under the signature that the chain verified. It returns
// "signature" or "authentication", or fixed words that say what was wrong.
func slotOf(rawSubject []byte, capabilities []string) (string, error) {
	cn, ok := attest.SoleCommonName(rawSubject)
	if !ok {
		return "", errors.New("the subject of the key's certificate is not one common name")
	}
	var slot, capability string
	switch cn {
	case "YubiKey OPGP Attestation SIG":
		slot, capability = "signature", "sign"
	case "YubiKey OPGP Attestation AUT":
		slot, capability = "authentication", "authenticate"
	case "YubiKey OPGP Attestation DEC":
		return "", errors.New("the attestation is of the decryption key of the card")
	default:
		return "", errors.New("the subject of the key's certificate names no key of the OpenPGP applet")
	}
	if !slices.Contains(capabilities, capability) {
		return "", errors.New("the attestation is of the " + slot + " key of the card, and the request is for another use")
	}
	return slot, nil
}

// judge holds the source and the firmware to what is accepted for every request.
func (f *fields) judge() error {
	if f.source != sourceGenerated {
		return errors.New("the attestation does not say that the card made the key itself")
	}
	if least := minFirmware(); slices.Compare(f.firmware[:], least[:]) < 0 {
		return errors.New("the firmware of the card is older than 5.7.4")
	}
	return nil
}

// judgeSubkey holds the fingerprint and the creation time that the card holds to those of the subkey.
func (f *fields) judgeSubkey(s *openpgp.Subkey) error {
	switch {
	case f.fingerprint == [20]byte{} || f.created == 0:
		return errors.New("the card held no fingerprint or no creation time for the key when it attested it")
	case f.fingerprintText() != s.Fingerprint():
		return errors.New("the fingerprint in the attestation is not that of the subkey")
	case !f.createdTime().Equal(s.Created()):
		return errors.New("the creation time in the attestation is not that of the subkey")
	}
	return nil
}
