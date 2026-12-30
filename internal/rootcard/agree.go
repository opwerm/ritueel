package rootcard

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"

	"connectrpc.com/connect"

	keyv1alpha1 "atoom.id/key/gen/atoom/key/v1alpha1"
	"atoom.id/key/purpose"
	"atoom.id/key/yubikey"
)

var (
	// ErrNotProven marks every failure of [Card.ProveAgreement] before the key that this run made is proven: the key is
	// in the slot, or was, and nothing shows that it agrees. It is half-born.
	ErrNotProven = errors.New("rootcard: a key is in the slot and is not proven to agree")
	// ErrAgreeRefused marks an agreement that the card refused in less than ten seconds.
	ErrAgreeRefused = errors.New("rootcard: the card refused to agree")
	// ErrAgreement marks a card whose agreement is not the one that the software computes with the attested key.
	ErrAgreement = errors.New("rootcard: the card and the software do not agree on the same secret")
	// ErrPublicKey marks bytes that are not the public file of a backup recovery key.
	ErrPublicKey = errors.New("rootcard: not the public file of a backup recovery key: one PEM block of a P-384 public key")
)

// publicKeyType is the type of the PEM block of a SubjectPublicKeyInfo.
const publicKeyType = "PUBLIC KEY"

// Agreement is what the proof of a backup recovery key gives. It holds no secret.
type Agreement struct {
	// Slot and SPKI name the key that this run made, proven or not: a key that is not proven is given to
	// [Card.DeleteHalfBorn] under these. SPKI is a DER SubjectPublicKeyInfo.
	Slot string
	SPKI []byte
	// PublicKey is the public file of the key, for the program that encrypts to it. Nil when the key is not proven.
	PublicKey []byte
}

// ProveAgreement proves at birth that the backup recovery key which [Card.MakeKey] made in this run agrees. The card
// makes one key agreement with a peer key that is made for it and thrown away, and the result must be the one that the
// software computes with the attested key. It is for [JobBirth] of a key that agrees ([ErrJob]), after a MakeKey that
// gave no error and whose key was not deleted since ([ErrAbsent]).
//
// The PIN is given to the driver once, to serve this one operation, under the rules of [Card.Unlock]. touch is called
// once, when the person has to touch the card. It must not be nil and must not call the card. Neither the PIN nor the
// agreement is tried again: after the PIN was sent, a second call is [ErrEnded]. A new try needs a new [Open], also
// when a new key was made in between.
//
// Every failure before the key is proven is [ErrNotProven], for a key that this run made, and the Agreement still names
// the key.
func (c *Card) ProveAgreement(ctx context.Context, pin []byte, touch func()) (Agreement, error) {
	return c.ProveAgreementBy(ctx, pin, touch, c.softwareAgrees)
}

// ProveAgreementBy is [Card.ProveAgreement] with the check of the caller in the place of the comparison with the
// software. use gets the card's side of the key that was made: its public key is the attested one, and its ECDH is the
// one agreement, with the touch, and works once. The key is proven when use returns nil and the card answered. use keeps
// nothing of the card's side and wipes the shared secret. An error of use that is not of the card is [ErrAgreement].
func (c *Card) ProveAgreementBy(ctx context.Context, pin []byte, touch func(), use func(ecdh.KeyExchanger) error) (Agreement, error) {
	const op = "prove that the key agrees"
	switch {
	case c.o.Job != JobBirth || !c.decl.Allows(purpose.Agree):
		return Agreement{}, refused(op, ErrJob)
	case c.born == nil:
		return Agreement{}, refused(op, ErrAbsent)
	case c.proven:
		return Agreement{}, refused(op, ErrEnded)
	}
	out := Agreement{Slot: c.decl.Slot, SPKI: slices.Clone(c.born)}
	public, e := c.prove(ctx, op, pin, touch, use)
	if e != nil {
		e.err = fmt.Errorf("%w: %w", ErrNotProven, e.err)
		return out, e
	}
	c.proven = true
	out.PublicKey = public
	return out, nil
}

// softwareAgrees is the check of [Card.ProveAgreement]: one agreement with a peer key that is made for it and thrown
// away must give what the software computes. Both shared secrets are wiped. The private key of the peer cannot be wiped.
func (c *Card) softwareAgrees(card ecdh.KeyExchanger) error {
	peer, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	want, err := peer.ECDH(card.PublicKey())
	if err != nil {
		return err
	}
	defer clear(want)
	got, err := card.ECDH(peer.PublicKey())
	if err != nil {
		return err
	}
	defer clear(got)
	if c.o.agreed != nil {
		c.o.agreed(got, want)
	}
	if !sameSecret(got, want) {
		return ErrAgreement
	}
	return nil
}

// agreeingKey is the card's side of the key, as an [ecdh.KeyExchanger] that agrees once.
type agreeingKey struct {
	public *ecdh.PublicKey
	agree  func(peer *ecdh.PublicKey) ([]byte, *Error)
	asked  bool
	failed *Error // what the card refused
}

func (k *agreeingKey) PublicKey() *ecdh.PublicKey { return k.public }
func (k *agreeingKey) Curve() ecdh.Curve          { return k.public.Curve() }

func (k *agreeingKey) ECDH(peer *ecdh.PublicKey) ([]byte, error) {
	if k.asked || peer == nil {
		return nil, ErrEnded
	}
	k.asked = true
	secret, e := k.agree(peer)
	if e != nil {
		k.failed = e
		return nil, e
	}
	return secret, nil
}

// prove is the one agreement on the card. It gives the public file of the key when use took the card's answer.
func (c *Card) prove(ctx context.Context, op string, pin []byte, touch func(), use func(ecdh.KeyExchanger) error) ([]byte, *Error) {
	switch {
	case c.closed || c.tried:
		return nil, refused(op, ErrEnded)
	case touch == nil || use == nil:
		return nil, refused(op, ErrOptions)
	// The driver may still send the PIN for a context that has ended, so it is looked at first.
	case ctx.Err() != nil:
		return nil, refused(op, fmt.Errorf("rootcard: the card was not asked for this agreement: %w", ctx.Err()))
	}
	public, key, err := recoveryKey(c.born)
	if err != nil {
		return nil, refused(op, err)
	}
	// Before the PIN: the slot still holds the key that was made.
	d, err := c.describe(ctx)
	if err != nil {
		return nil, refused(op, err)
	}
	if !slices.ContainsFunc(d.Slots, func(s yubikey.CardSlot) bool {
		return s.Slot == c.decl.Slot && bytes.Equal(s.SPKI, c.born)
	}) {
		return nil, refused(op, ErrOtherKey)
	}
	e := c.givePIN(ctx, op, pin, yubikey.PINHoldOperation, minTries, ErrTriesLow)
	c.tried = c.wasSent(kindPIN, pin)
	if e != nil {
		return nil, e
	}
	// The driver wipes the PIN after the operation. This wipes it also when no operation follows.
	defer func() { _ = c.svc.Unlocker().Lock(context.WithoutCancel(ctx)) }()
	if err := c.stillReady(ctx); err != nil {
		return nil, refused(op, err)
	}

	card := &agreeingKey{public: key, agree: func(peer *ecdh.PublicKey) ([]byte, *Error) {
		touch()
		start := c.o.now()
		res, err := c.svc.Ecdh(ctx, connect.NewRequest(&keyv1alpha1.EcdhRequest{
			Purpose: c.decl.Name, PeerPublic: peer.Bytes(),
		}))
		if err != nil {
			return nil, refused(op, useError(err, c.o.now().Sub(start), ErrAgreeRefused, "the agreement failed"))
		}
		return res.Msg.GetSharedSecret(), nil
	}}
	err = use(card)
	switch {
	case card.failed != nil:
		return nil, card.failed
	case errors.Is(err, ErrAgreement):
		return nil, refused(op, err)
	case err != nil:
		return nil, refused(op, fmt.Errorf("%w: %w", ErrAgreement, err))
	case !card.asked:
		return nil, refused(op, ErrAgreement)
	}
	return public, nil
}

// sameSecret says whether the card's secret is the software's, whole. An empty one is never the same.
func sameSecret(card, software []byte) bool {
	return len(software) > 0 && subtle.ConstantTimeCompare(card, software) == 1
}

// stillReady says whether the card is asked next, as far as that can be known without asking it to. It sends no PIN.
func (c *Card) stillReady(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("rootcard: the card was not asked for this agreement: %w", err)
	}
	st, err := c.svc.Unlocker().Status(ctx)
	switch {
	case err != nil:
		return fmt.Errorf("rootcard: the card was not asked for this agreement: %w", err)
	case st.Locked:
		return ErrLocked
	// The driver does not send a PIN on its last try, so the card would not be asked.
	case st.TriesKnown && st.TriesLeft < 2:
		return ErrTriesLow
	}
	return nil
}

// recoveryKey gives the public file of the key of a SubjectPublicKeyInfo, and the key to agree with. Another algorithm
// or curve is [ErrPublicKey].
func recoveryKey(spki []byte) ([]byte, *ecdh.PublicKey, error) {
	parsed, err := x509.ParsePKIXPublicKey(spki)
	pub, ok := parsed.(*ecdsa.PublicKey)
	if err != nil || !ok || pub.Curve != elliptic.P384() {
		return nil, nil, ErrPublicKey
	}
	key, err := pub.ECDH()
	if err != nil {
		return nil, nil, ErrPublicKey
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, nil, ErrPublicKey
	}
	return pem.EncodeToMemory(&pem.Block{Type: publicKeyType, Bytes: der}), key, nil
}

// ReadRecoveryPublicKey reads the public file of a backup recovery key and gives its key as a DER
// SubjectPublicKeyInfo. The file is one PEM block "PUBLIC KEY" of a P-384 key, byte for byte as it is written. Anything
// else is [ErrPublicKey]: another curve or algorithm, a header, another form of the same key, text or a second block.
//
// The file says nothing of where the private key is: that is for the attestation of the key.
func ReadRecoveryPublicKey(data []byte) ([]byte, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, ErrPublicKey
	}
	public, _, err := recoveryKey(block.Bytes)
	if err != nil || !bytes.Equal(public, data) {
		return nil, ErrPublicKey
	}
	return block.Bytes, nil
}
