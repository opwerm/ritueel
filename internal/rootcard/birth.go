package rootcard

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"time"

	"connectrpc.com/connect"

	keyv1alpha1 "atoom.id/key/gen/atoom/key/v1alpha1"
	"atoom.id/key/yubikey"

	"ritueel.id/ritueel/internal/handoff"
	evidencepiv "ritueel.id/ritueel/internal/handoff/evidence/piv"
)

// Born is a key that a card made.
type Born struct {
	Slot string
	// SPKI is the public key as a DER SubjectPublicKeyInfo.
	SPKI []byte
	// Attestation is the slot certificate, and Signer the card's own certificate that signed it, both DER.
	Attestation, Signer []byte
	// Evidence is what ritueel's own check read from the chain. Nil when the key is not accepted.
	Evidence *handoff.Evidence
}

// MakeKey makes a P-384 key in the empty slot of the row and purpose, with PIN always and touch always, then holds
// its attestation to ritueel's own check. It needs the management key and one touch.
//
// A key that the check does not accept is [ErrNotAccepted] with the outcome [Changed]: the slot holds a half-born
// key, and Born holds what is known of it, so that the caller can name it to [Card.DeleteHalfBorn]. When the driver
// itself refuses the new key, [Card.Look] gives its public key.
func (c *Card) MakeKey(ctx context.Context, managementKey []byte) (Born, Outcome, error) {
	const op = "make the key"
	if c.wasSent(kindKey, managementKey) {
		return Born{}, Unchanged, refused(op, ErrSentBefore)
	}
	made, err := c.setup.MakeKey(ctx, c.decl.Name, managementKey)
	c.noteKey(managementKey, err)
	if err != nil {
		e := fromCard(op, err)
		// The slot may hold another key than before: the one of an earlier call is not named for it.
		if e.Outcome != Unchanged {
			c.born = nil
		}
		return Born{}, e.Outcome, e
	}
	c.born = nil
	born := Born{Slot: made.Slot, SPKI: made.SPKI, Attestation: made.Attestation, Signer: made.AttestationSigner}
	if err := c.accept(ctx, &born); err != nil {
		e := refused(op, fmt.Errorf("%w: %w", ErrNotAccepted, err))
		e.Outcome = Changed
		return born, Changed, e
	}
	// A new key has no proof yet ([Card.ProveAgreement]).
	c.born, c.proven = slices.Clone(born.SPKI), false
	return born, Changed, nil
}

// CheckAttestation holds the key that the slot of the open holds, whose public key is spki, to what a new key is
// held to: the card attests that it made it, on this card and in this slot, with PIN always and touch always
// ([ErrNotAccepted] otherwise). It is for [JobBirth]. It sends no secret.
func (c *Card) CheckAttestation(ctx context.Context, spki []byte) error {
	const op = "check the attestation of a key"
	if c.o.Job != JobBirth {
		return refused(op, ErrJob)
	}
	if c.closed {
		return refused(op, ErrEnded)
	}
	born := Born{Slot: c.decl.Slot, SPKI: spki}
	res, err := c.svc.Attest(ctx, connect.NewRequest(&keyv1alpha1.AttestRequest{Purpose: c.decl.Name}))
	if err == nil {
		born.Attestation, born.Signer = res.Msg.GetAttestation(), res.Msg.GetAttestationSigner()
	} else {
		// a key that the driver does not serve has its attestation here
		unaccepted, err := c.setup.ReadUnacceptedAttestation(ctx, c.decl.Slot)
		if err != nil {
			return fromCard(op, err)
		}
		born.Attestation, born.Signer = unaccepted.Attestation, unaccepted.Signer
	}
	if err := c.accept(ctx, &born); err != nil {
		return refused(op, fmt.Errorf("%w: %w", ErrNotAccepted, err))
	}
	return nil
}

// accept holds the attestation of the key to ritueel's own check and to what was asked for. The check of the driver
// is not relied on, but for one thing: that the attested key is the one that was just made, for SPKI and the
// attestation both come from it.
//
// The algorithm is P-384: ritueel's check refuses another. An attestation does not say whether a P-384 key signs or
// agrees, so it cannot tell the two apart. A card attests only a key that it made, so the attestation is the proof
// of the origin.
func (c *Card) accept(ctx context.Context, born *Born) error {
	leaf, signer, bundle, err := c.o.attest(born.Attestation, born.Signer)
	if err != nil {
		return err
	}
	evidence, err := json.Marshal(map[string][]string{"attestation": {
		base64.StdEncoding.EncodeToString(leaf), base64.StdEncoding.EncodeToString(signer),
	}})
	if err != nil {
		return err
	}
	verifier, err := evidencepiv.New(bundle)
	if err != nil {
		return err
	}
	got, err := verifier.Verify(ctx, nil, &handoff.Proof{Store: handoff.StorePIV, Evidence: evidence}, c.o.now())
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKIXPublicKey(got.Key)
	var major, minor, patch int
	switch {
	case err != nil || string(der) != string(born.SPKI):
		return fmt.Errorf("the attested key is not the key that was made")
	case got.Serial != strconv.FormatUint(uint64(c.o.Serial), 10):
		return fmt.Errorf("the attestation is of another card")
	case got.Details["slot"] != c.decl.Slot:
		return fmt.Errorf("the attestation is of another slot")
	case got.PINPolicy != handoff.PINAlways || got.TouchPolicy != "always":
		return fmt.Errorf("the key does not have PIN always and touch always")
	}
	if _, err := fmt.Sscanf(got.Firmware, "%d.%d.%d", &major, &minor, &patch); err != nil ||
		major*1_000_000+minor*1_000+patch < 5_007_004 {
		return ErrFirmware
	}
	born.Evidence = got
	return nil
}

// placeholderSubject is the name by which the placeholder of a slot is known.
func placeholderSubject(slot string) pkix.Name {
	return pkix.Name{CommonName: "ritueel placeholder, slot " + slot}
}

// placeholder makes the certificate that marks a root slot as used. It is signed by a key that is made for it and
// thrown away: it certifies nothing.
func placeholder(slot string, now time.Time) ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	name := placeholderSubject(slot)
	tmpl := &x509.Certificate{
		Subject:   name,
		NotBefore: now.UTC().Truncate(time.Second),
		NotAfter:  time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
	}
	return x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
}

// WritePlaceholder writes the placeholder certificate of the slot of the open (record 0003, rule 17). A placeholder
// that is there already is left, with the outcome [Unchanged] and nothing sent. Another certificate is left too
// ([ErrOccupied]). It needs the management key and one touch.
func (c *Card) WritePlaceholder(ctx context.Context, managementKey []byte) (Outcome, error) {
	const op = "write the placeholder"
	have, err := c.certificate(ctx, c.decl.Slot)
	if err != nil {
		return Unchanged, refused(op, err)
	}
	switch have {
	case Placeholder:
		return Unchanged, nil
	case OtherCertificate:
		return Unchanged, refused(op, ErrOccupied)
	}
	if c.wasSent(kindKey, managementKey) {
		return Unchanged, refused(op, ErrSentBefore)
	}
	der, err := placeholder(c.decl.Slot, c.o.now())
	if err != nil {
		return Unchanged, refused(op, err)
	}
	// Neither Replace nor Remove is set, so the driver writes only where nothing is. The rule refuses both.
	err = c.setup.WriteCertificate(ctx, yubikey.CardCertificateWrite{Slot: c.decl.Slot, Certificate: der}, managementKey)
	c.noteKey(managementKey, err)
	if err != nil {
		e := fromCard(op, err)
		return e.Outcome, e
	}
	return Changed, nil
}

// DeleteHalfBorn deletes the key of one slot, and only when the caller names the slot of the open and the public key
// that it holds. The certificate of the slot stays. It needs the management key and one touch.
//
// The card cannot say whether a key is half-born or a finished root: a placeholder certificate proves nothing here,
// because it is written before the key. So bundle holds the public keys that the bundle has for this card, as DER
// SubjectPublicKeyInfo, and one of them is never deleted ([ErrBundleKey]). It is required: nil is refused
// ([ErrOptions]), and so are spki and an entry that cannot be read as a public key. A bundle with no key for the
// card is an empty list. The keys are compared, not their bytes. The caller takes the list from the checked history of
// every bundle that uses the card, and spki from the card ([Card.Look] or [Born]).
func (c *Card) DeleteHalfBorn(ctx context.Context, slot string, spki []byte, bundle [][]byte, managementKey []byte) (Outcome, error) {
	const op = "delete a half-born key"
	if bundle == nil {
		return Unchanged, refused(op, ErrOptions)
	}
	doomed, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return Unchanged, refused(op, fmt.Errorf("%w: the key to delete: %w", ErrOptions, err))
	}
	for _, der := range bundle {
		held, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			return Unchanged, refused(op, fmt.Errorf("%w: a key of the bundle: %w", ErrOptions, err))
		}
		if k, ok := held.(interface{ Equal(crypto.PublicKey) bool }); !ok || k.Equal(doomed) {
			return Unchanged, refused(op, ErrBundleKey)
		}
	}
	if c.wasSent(kindKey, managementKey) {
		return Unchanged, refused(op, ErrSentBefore)
	}
	err = c.setup.DeleteKey(ctx, slot, spki, managementKey)
	c.noteKey(managementKey, err)
	if err != nil {
		e := fromCard(op, err)
		return e.Outcome, e
	}
	// No key of this run is left to prove.
	c.born = nil
	return Changed, nil
}
