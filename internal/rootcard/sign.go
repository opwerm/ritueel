package rootcard

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha512"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"time"

	"atoom.id/common/call"
	"atoom.id/common/refusal"
	"atoom.id/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"atoom.id/key/yubikey"
	"atoom.id/socket"

	"ritueel.id/ritueel/internal/keystore/port"
)

// factoryPIN is the PIN of a new card. Only [JobSetPIN] and [JobChangePIN] with an empty answer send it, and only as
// the PIN that is replaced, to a card that says that it has it.
const factoryPIN = "123456"

// Unlock gives the PIN to the card once, and the driver holds it for the session. It is for [JobSign] only. It needs
// three tries left ([ErrTriesLow]), does not send the factory PIN ([ErrFactoryPIN]) and does not send a value twice.
func (c *Card) Unlock(ctx context.Context, pin []byte) error {
	const op = "unlock"
	if c.o.Job != JobSign {
		return refused(op, ErrJob)
	}
	if e := c.givePIN(ctx, op, pin, yubikey.PINHoldSession, minTries, ErrTriesLow); e != nil {
		return e
	}
	c.unlocked = true
	return nil
}

// givePIN gives the PIN to the driver once, to hold as hold says, under the rules of [Card.Unlock]. Its callers say
// which job may, how many tries the card must have left, and what the refusal of a card with fewer is.
func (c *Card) givePIN(ctx context.Context, op string, pin []byte, hold yubikey.PINHold, least int, low error) *Error {
	if string(pin) == factoryPIN {
		return refused(op, ErrFactoryPIN)
	}
	d, err := c.describe(ctx)
	if err != nil {
		return refused(op, err)
	}
	if d.PIN.TriesLeft < least {
		e := refused(op, low)
		e.TriesLeft = d.PIN.TriesLeft
		return e
	}
	if c.wasSent(kindPIN, pin) {
		return refused(op, ErrSentBefore)
	}
	err = c.svc.Unlocker().Unlock(ctx, pin, hold)
	c.noteSent(kindPIN, pin, err)
	if err != nil {
		e := fromCard(op, err)
		// A PIN that was checked changes nothing that the card holds.
		e.Outcome = Unchanged
		return e
	}
	return nil
}

// Signer gives the signer of the key that the card was opened for. It is for [JobSign] only, after [Card.Unlock].
// attested is the public key of the attestation that the bundle holds, as a DER SubjectPublicKeyInfo: a slot with
// another key is [ErrOtherKey]. touch is called before each signature, when the person has to touch the card. It
// must not be nil and must not call the card.
//
// Before touch, the signer looks at ctx and asks the driver whether it still holds the PIN and can send it. A ctx
// that has ended is returned and does not end the signer. A lost PIN, a pulled card or a PIN on its last try ends it,
// and touch is not called.
//
// The signer signs a SHA-384 digest once: it never retries. A signature that fails ends the signer. Each signature
// is verified with the attested key.
func (c *Card) Signer(ctx context.Context, attested []byte, touch func()) (crypto.Signer, error) {
	const op = "open the signer"
	switch {
	case c.o.Job != JobSign:
		return nil, refused(op, ErrJob)
	case c.closed:
		return nil, refused(op, ErrEnded)
	case !c.unlocked:
		return nil, refused(op, ErrLocked)
	case touch == nil:
		return nil, refused(op, ErrOptions)
	}
	parsed, err := x509.ParsePKIXPublicKey(attested)
	pub, ok := parsed.(*ecdsa.PublicKey)
	if err != nil || !ok {
		return nil, refused(op, ErrOtherKey)
	}
	// The link is in process: no socket and no port (record 0012, rule 1).
	path, h := c.svc.Handler()
	hc, stop := socket.InProcess(path, h)
	c.stops = append(c.stops, stop)
	key, err := port.NewKey(ctx, keyv1alpha1connect.NewKeyStoreServiceClient(hc, "http://key", call.ClientOptions()...), c.decl.Name)
	if err != nil {
		return nil, refused(op, err)
	}
	if !pub.Equal(key.Public()) {
		return nil, refused(op, ErrOtherKey)
	}
	return &signer{ctx: ctx, card: c, inner: key, pub: pub, touch: touch}, nil
}

type signer struct {
	ctx   context.Context // crypto.Signer has none: the one of Card.Signer, which the calls of the key use too
	card  *Card
	inner crypto.Signer
	pub   *ecdsa.PublicKey
	touch func()
	ended bool
}

// Format prints a fixed text for every verb.
func (s *signer) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("rootcard.signer{}")) }

// Public is the attested key.
func (s *signer) Public() crypto.PublicKey { return s.pub }

// Sign signs one SHA-384 digest on the card.
func (s *signer) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	switch {
	case s.ended || s.card.closed:
		return nil, ErrEnded
	case opts == nil || opts.HashFunc() != crypto.SHA384 || len(digest) != sha512.Size384:
		return nil, ErrDigest
	}
	if err := s.ready(); err != nil {
		return nil, err
	}
	s.touch()
	start := s.card.o.now()
	sig, err := s.inner.Sign(random, digest, opts)
	if err != nil {
		s.ended = true
		return nil, signError(err, s.card.o.now().Sub(start))
	}
	if !ecdsa.VerifyASN1(s.pub, digest, sig) {
		s.ended = true
		return nil, ErrSignature
	}
	return sig, nil
}

// ready says whether the card is asked to sign next, as far as that can be known without asking it to. It sends no
// PIN.
func (s *signer) ready() error {
	if err := s.ctx.Err(); err != nil {
		return fmt.Errorf("rootcard: the card was not asked for this signature: %w", err)
	}
	st, err := s.card.svc.Unlocker().Status(s.ctx)
	switch {
	case err != nil:
		return fmt.Errorf("rootcard: the card was not asked for this signature: %w", err)
	case st.Locked:
		s.ended = true
		return ErrLocked
	// The driver does not send a PIN on its last try, so the card would not be asked.
	case st.TriesKnown && st.TriesLeft < 2:
		s.ended = true
		return ErrTriesLow
	}
	return nil
}

// signError is record 0003, rule 20: a refusal of the card after ten seconds or more is a missing touch or a lost
// PIN, a sooner one is a refusal. Another error is returned as it is.
func signError(err error, waited time.Duration) error {
	return useError(err, waited, ErrSignRefused, "the signature failed")
}

// useError is that rule for any use of a key: sooner is the refusal of the use, and failed says what another error
// ended.
func useError(err error, waited time.Duration, sooner error, failed string) error {
	// The driver says "touch" when the card refused for the touch, and "locked" when it refused for the PIN.
	reason, ok := refusal.Reason(err)
	switch {
	case !ok || (reason != "touch" && reason != "locked"):
		return fmt.Errorf("rootcard: %s: %w", failed, err)
	case waited >= noTouchWait:
		return errors.Join(ErrTouchOrPIN, err)
	}
	return errors.Join(sooner, err)
}
