package rootcard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
	"time"

	"atoom.id/key/yubikey"
)

// minTries is the least number of tries of the PIN or the PUK at the start of a step that sends one.
const minTries = 3

// noTouchWait is the wait from which a refusal may be a missing touch (record 0003, rule 20).
const noTouchWait = 10 * time.Second

// The kinds of a value that is remembered.
const (
	kindPIN = 'i'
	kindPUK = 'u'
	kindKey = 'm'
)

// block lays out what is digested: the salt, the kind, the length and the value, filled with zeros to whole blocks
// of the hash.
func block(salt []byte, kind byte, value []byte) []byte {
	head := len(salt) + 1 + 8
	buf := make([]byte, (head+len(value)+sha256.BlockSize-1)/sha256.BlockSize*sha256.BlockSize)
	n := copy(buf, salt)
	buf[n] = kind
	binary.BigEndian.PutUint64(buf[n+1:], uint64(len(value)))
	copy(buf[head:], value)
	return buf
}

// sumAndWipe digests whole blocks and wipes them. The hash reads whole blocks where they lie, so it keeps no copy of
// them in a buffer of its own.
func sumAndWipe(buf []byte) [sha256.Size]byte {
	defer clear(buf)
	return sha256.Sum256(buf)
}

func (c *Card) digest(kind byte, value []byte) [sha256.Size]byte {
	return sumAndWipe(block(c.salt[:], kind, value))
}

func (c *Card) wasSent(kind byte, value []byte) bool { return c.sent[c.digest(kind, value)] }

// noteSent remembers a PIN or a PUK whose command was given to the card, whatever came of it.
func (c *Card) noteSent(kind byte, value []byte, err error) {
	var ce *yubikey.CardError
	if err == nil || (errors.As(err, &ce) && ce.Sent()) {
		c.sent[c.digest(kind, value)] = true
	}
}

// noteKey remembers a management key that the card refused. One that the card took is used again: it has no counter
// of tries, and each step of a birth needs it.
func (c *Card) noteKey(key []byte, err error) {
	if errors.Is(err, yubikey.ErrCardWrongSecret) || errors.Is(err, yubikey.ErrCardNoTouch) {
		c.sent[c.digest(kindKey, key)] = true
	}
}

// pukTries holds the PUK to three tries, before anything is sent. It returns what the card says of itself. It also
// keeps the calls of an adoption to [JobAdopt]: the rule of a job by hand would let their command through without the
// words and the memory that the act asks for.
func (c *Card) pukTries(ctx context.Context, op string) (yubikey.CardDescription, error) {
	if c.o.Job != JobAdopt {
		return yubikey.CardDescription{}, refused(op, ErrJob)
	}
	d, err := c.describe(ctx)
	if err != nil {
		return d, refused(op, err)
	}
	if d.PUK.TriesLeft < minTries {
		e := refused(op, ErrTriesLow)
		e.TriesLeft = d.PUK.TriesLeft
		return d, e
	}
	return d, nil
}

// ChangePUK changes the PUK from current to next, once. It needs three tries left ([ErrTriesLow]) and does not send
// a current value that this run has sent ([ErrSentBefore]).
func (c *Card) ChangePUK(ctx context.Context, current, next []byte) (Outcome, error) {
	if _, err := c.pukTries(ctx, "change the PUK"); err != nil {
		return Unchanged, err
	}
	return c.changePUK(ctx, current, next)
}

func (c *Card) changePUK(ctx context.Context, current, next []byte) (Outcome, error) {
	const op = "change the PUK"
	if c.wasSent(kindPUK, current) {
		return Unchanged, refused(op, ErrSentBefore)
	}
	err := c.setup.ChangePuk(ctx, current, next, false)
	c.noteSent(kindPUK, current, err)
	if err != nil {
		e := fromCard(op, err)
		return e.Outcome, e
	}
	return Changed, nil
}

// PUKState is what a proof says about one PUK value.
type PUKState int

// What is known.
const (
	// PUKUnknown: nothing says whether the card has the value.
	PUKUnknown PUKState = iota
	// PUKProven: the card took the value.
	PUKProven
	// PUKRefused: the card refused the value.
	PUKRefused
)

// String says the state in words.
func (s PUKState) String() string {
	switch s {
	case PUKProven:
		return "the card has this PUK"
	case PUKRefused:
		return "the card does not have this PUK"
	}
	return "unknown: whether the card has this PUK"
}

// ProvePUK proves that the card has a PUK, and leaves its value as it is. It needs three tries and sends the value
// once. A right value gives the PUK all its tries again, a wrong one spends one.
func (c *Card) ProvePUK(ctx context.Context, puk []byte) (PUKState, error) {
	if _, err := c.pukTries(ctx, "prove the PUK"); err != nil {
		return PUKUnknown, err
	}
	return c.checkPUK(ctx, puk)
}

func (c *Card) checkPUK(ctx context.Context, puk []byte) (PUKState, error) {
	const op = "prove the PUK"
	if c.wasSent(kindPUK, puk) {
		return PUKUnknown, refused(op, ErrSentBefore)
	}
	err := c.setup.CheckPuk(ctx, puk, false)
	c.noteSent(kindPUK, puk, err)
	switch {
	case err == nil:
		return PUKProven, nil
	case errors.Is(err, yubikey.ErrCardWrongSecret):
		return PUKRefused, fromCard(op, err)
	}
	return PUKUnknown, fromCard(op, err)
}

// Found says which of two values a card had.
type Found int

// The answers.
const (
	// FoundUnknown: it is not known.
	FoundUnknown Found = iota
	// FoundNew: the card had the new value, and nothing was changed.
	FoundNew
	// FoundCurrent: the card had the value of before. For a PUK it was then changed to the new one.
	FoundCurrent
	// FoundFactory: the card says that it has the factory management key. Nothing was sent.
	FoundFactory
	// FoundNeither: the card refused both.
	FoundNeither
)

// factoryPUK is the PUK that every card is made with.
var factoryPUK = []byte("12345678")

// pukFits says whether the driver takes a change of the PUK from current to next.
func pukFits(next, current []byte) bool {
	const shortest, longest = 6, 8
	if len(next) < shortest || len(next) > longest || len(current) < shortest || len(current) > longest ||
		bytes.Equal(next, current) || bytes.Equal(next, factoryPUK) || current[len(current)-1] == 0xFF {
		return false
	}
	return !slices.ContainsFunc(next, func(b byte) bool { return b < 0x20 || b > 0x7E })
}

// ResumePUK finds out what a stopped change of the PUK from current to next left, and finishes it. It needs three
// tries at its start and sends each value once: next first, as a proof, then current as a change to next.
//
// The proof can cost a try, and with fewer than three tries this package sends no PUK. So everything that would stop
// the change after the proof is refused before it: values that no change can use ([ErrPUKForm]), and a current value
// that this run has sent ([ErrSentBefore]). Close the card and open it again to finish a change of the same run.
//
// A card that has next takes the proof, and current is not sent. A card that has current counts the proof as one
// wrong try and gets all tries back with the change. The Outcome is of this call alone.
//
// When current is the factory PUK and the card says that it still has it, there is no proof: the change is sent at
// once, and no try is spent.
func (c *Card) ResumePUK(ctx context.Context, next, current []byte) (Found, Outcome, error) {
	const op = "finish the change of the PUK"
	d, err := c.pukTries(ctx, op)
	if err != nil {
		return FoundUnknown, Unchanged, err
	}
	if !pukFits(next, current) {
		return FoundUnknown, Unchanged, refused(op, ErrPUKForm)
	}
	if c.wasSent(kindPUK, current) {
		return FoundUnknown, Unchanged, refused(op, ErrSentBefore)
	}
	// The card says when it still has the factory PUK. A proof of next could then only spend a try, and an end of the
	// program between that proof and the change would leave two, with which no PUK is sent again.
	if d.PUK.Factory == yubikey.CardYes && bytes.Equal(current, factoryPUK) {
		out, err := c.changePUK(ctx, current, next)
		if err != nil {
			return FoundUnknown, out, err
		}
		return FoundCurrent, out, nil
	}
	state, proof := c.checkPUK(ctx, next)
	switch state {
	case PUKProven:
		return FoundNew, Unchanged, nil
	case PUKUnknown:
		return FoundUnknown, Unchanged, proof
	}
	out, err := c.changePUK(ctx, current, next)
	if err == nil {
		return FoundCurrent, out, nil
	}
	found := FoundUnknown
	var e, first *Error
	if errors.As(err, &e) && errors.As(proof, &first) {
		// The proof that was refused spent a try too.
		e.TryMayBeSpent = true
		if e.TriesLeft < 0 {
			e.TriesLeft = first.TriesLeft
		}
		if errors.Is(err, yubikey.ErrCardWrongSecret) {
			found, e.err = FoundNeither, errors.Join(ErrNeither, e.err)
		}
	}
	return found, out, err
}

// ChangeManagementKey sets the management key next, with a touch for each later use, from current. A factory key
// needs no touch here.
func (c *Card) ChangeManagementKey(ctx context.Context, current, next []byte) (Outcome, error) {
	const op = "change the management key"
	if c.wasSent(kindKey, current) {
		return Unchanged, refused(op, ErrSentBefore)
	}
	err := c.setup.SetManagementKey(ctx, current, next)
	c.noteKey(current, err)
	if err != nil {
		e := fromCard(op, err)
		return e.Outcome, e
	}
	return Changed, nil
}

// ProveManagementKey proves that the card has the management key. It changes nothing. A key that needs a touch is
// touched once. A refusal after ten seconds or more is [ErrNoTouch], a sooner one is [ErrWrongKey].
func (c *Card) ProveManagementKey(ctx context.Context, key []byte) error {
	const op = "prove the management key"
	if c.wasSent(kindKey, key) {
		return refused(op, ErrSentBefore)
	}
	got, err := c.setup.CheckManagementKey(ctx, key)
	if err != nil {
		c.noteKey(key, err)
		return fromCard(op, err)
	}
	if got.Result == yubikey.CardKeyRight {
		return nil
	}
	c.sent[c.digest(kindKey, key)] = true
	if got.Result == yubikey.CardKeyWrongOrNotTouched {
		return refused(op, keyRefusal(got.Waited))
	}
	return refused(op, ErrWrongKey)
}

// keyRefusal is the reason of a refused management key: after ten seconds or more a touch may be missing.
func keyRefusal(waited time.Duration) error {
	if waited >= noTouchWait {
		return ErrNoTouch
	}
	return ErrWrongKey
}

// FindManagementKey finds out which management key the card has after a stop: next first, then current, each once.
// It changes nothing. A card that says it has the factory key is sent nothing. After a missed touch it does not go
// on ([ErrNoTouch]).
func (c *Card) FindManagementKey(ctx context.Context, next, current []byte) (Found, error) {
	const op = "find the management key"
	d, err := c.describe(ctx)
	if err != nil {
		return FoundUnknown, refused(op, err)
	}
	if d.ManagementKey.Factory == yubikey.CardYes {
		return FoundFactory, nil
	}
	switch err := c.ProveManagementKey(ctx, next); {
	case err == nil:
		return FoundNew, nil
	case !errors.Is(err, ErrWrongKey):
		return FoundUnknown, err
	}
	switch err := c.ProveManagementKey(ctx, current); {
	case err == nil:
		return FoundCurrent, nil
	case !errors.Is(err, ErrWrongKey):
		return FoundUnknown, err
	}
	return FoundNeither, refused(op, ErrNeither)
}
