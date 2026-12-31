package ceremony

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/wanted"
)

// This file gives a run the signer of the published main key, which lives in the PIV application of one root card
// (record 0008). The PIN is proven before anything is written and the card is closed again, so that a day card can be
// used in between. Later the card is opened once more and signs. One card is open at a time, no signature is made
// without a touch line, and nothing is repeated after an error. The key asks for the PIN always, so the held PIN goes
// to the card once at an open and once more before each signature.

// RootSignCard is what the signer does at a root card, as a *[rootcard.Card] opened for [rootcard.JobSign] does it.
type RootSignCard interface {
	Look(ctx context.Context) (rootcard.State, error)
	MainKeySignCard
}

// RootSignerPrompts is what the signer asks a person. The PIN is asked for once; the signer wipes it.
type RootSignerPrompts interface {
	PIN(ctx context.Context, card, serial string) ([]byte, error)
}

// RootSignerIn is what [NewRootSigner] needs.
type RootSignerIn struct {
	// Card is the name of the card file of the root card, and Serial and Row say where the published key is, as the
	// record of its birth gives them.
	Card, Serial string
	Row          int
	// Certificate is the certificate of the published key in the present trust set, held to the record by the caller.
	Certificate []byte
	// DayCardSerial is the serial number of the day card of the plan, empty when the plan uses none.
	DayCardSerial string
	// MinFirmware is the oldest firmware that the policy of the bundle allows.
	MinFirmware string
	// Touches is the number of signatures of the plan.
	Touches int
	// Key names the key on the card in a sentence; empty is the published key.
	Key string
	// Prompts and Say are required. Say shows one line to the person.
	Prompts RootSignerPrompts
	Say     func(format string, args ...any)
	// Open opens the card for its signatures; nil is package rootcard on the USB devices of the machine.
	Open func(ctx context.Context, serial uint32, row int) (RootSignCard, error)
	// Touched, when set, is called before each touch in the place of the line that Say would show.
	Touched func()
	// tell tells the events of a run that Say speaks for. nil tells none.
	tell *lineTeller
}

// RootStopError is a stop of the work with the root card. The run ends: the signer refuses everything after it.
type RootStopError struct {
	Point RootStopPoint
	Msg   string
	err   error
}

// Error returns the line for a person.
func (e *RootStopError) Error() string { return e.Msg }

// Unwrap returns the cause.
func (e *RootStopError) Unwrap() error { return e.err }

// RootSigner is the root card of one key for one run. [RootSigner.Prove] comes first, then [RootSigner.Open],
// [RootSigner.Next] before each signature and [RootSigner.Close]. The caller defers [RootSigner.Release]. It is not
// for use by two goroutines.
type RootSigner struct {
	in     RootSignerIn
	serial uint32
	spki   []byte

	pin     []byte
	card    RootSignCard // nil when the root card is closed
	opened  int          // counts the opens: a signer of an earlier one signs nothing
	armed   string       // what the next signature signs, "" when none is announced
	touches int
	touched bool // the card was asked for the signature that is being made
	made    int  // the signatures that came back
	stopped error
}

// maxRootSignWhat is the most bytes of the words that say what a signature signs.
const maxRootSignWhat = 200

// Format prints no member: the signer holds the PIN.
func (RootSigner) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("ceremony.RootSigner{}")) }

// NewRootSigner refuses what can be seen without a card. It opens none and asks nothing.
func NewRootSigner(in RootSignerIn) (*RootSigner, error) {
	name := jsonset.EscapeExact(in.Card)
	n, err := strconv.ParseUint(in.Serial, 10, 32)
	switch {
	case in.Row < 2 || in.Row > 6 || in.Touches < 1 || isNilValue(in.Prompts) || in.Say == nil:
		return nil, ownf("the input of the root card signer is not whole; %s", rootNothing)
	case wanted.ValidName(in.Card) != nil:
		return nil, ownf("the name of the root card is not one that a card file can have; %s", rootNothing)
	case err != nil || n == 0:
		return nil, ownErr(err, "the serial number of the root card %s is not one of a card; %s", name, rootNothing)
	}
	if in.DayCardSerial != "" {
		day, err := strconv.ParseUint(in.DayCardSerial, 10, 32)
		if err != nil {
			return nil, ownErr(err, "the serial number of the day card is not one of a card; %s", rootNothing)
		}
		if day == n {
			return nil, rootNoKeyWords(refused(ReasonCardUnknown, "the root card %s and the day card of the plan are one card: a root card is never a day card", name))
		}
	}
	key, err := readCertificate(in.Certificate)
	if err != nil {
		return nil, ownErr(err, "the certificate of the key %s does not read; %s", name, rootNothing)
	}
	primary, err := openpgp.AdoptedPrimaryKey(key)
	if err != nil || primary.PublicKey() == nil {
		return nil, ownErr(err, "the key %s cannot sign: it is revoked or not on P-384; %s", name, rootNothing)
	}
	spki, err := x509.MarshalPKIXPublicKey(primary.PublicKey())
	if err != nil {
		return nil, ownErr(err, "the public key of the key %s does not read; %s", name, rootNothing)
	}
	if in.Open == nil {
		in.Open = func(ctx context.Context, serial uint32, row int) (RootSignCard, error) {
			c, err := rootcard.Open(ctx, rootcard.Options{Serial: serial, Row: row, Job: rootcard.JobSign})
			if err != nil {
				return nil, err // not c: a nil *Card in an interface is not nil
			}
			return c, nil
		}
	}
	return &RootSigner{in: in, serial: uint32(n), spki: spki}, nil
}

// IsOpen tells whether the root card is open now.
func (r *RootSigner) IsOpen() bool { return r.card != nil }

// Stopped is the error that ended the work with the card, or nil. A builder of signatures may wrap or replace the
// error of the signer, so a caller looks here after a failure.
func (r *RootSigner) Stopped() error { return r.stopped }

// Prove reads the card, asks for the PIN once, gives it to the card once, asks for the signer of the published key
// without signing, and closes the card. Any failure ends the work: a wrong PIN is never asked for again. With fewer
// than three tries left the PIN is not asked for.
func (r *RootSigner) Prove(ctx context.Context) error {
	switch {
	case r.stopped != nil:
		return r.stopped
	case r.pin != nil || r.card != nil:
		return ownf("the PIN of the root card was proven already")
	}
	err := r.prove(ctx)
	_ = r.Close()
	if err != nil {
		r.wipe()
		r.stopped = err
	}
	return err
}

func (r *RootSigner) prove(ctx context.Context) error {
	name := jsonset.EscapeExact(r.in.Card)
	// a card that would refuse does so before the person is asked
	if err := r.openCard(ctx); err != nil {
		return err
	}
	if err := r.checkBeforeWrite(ctx); err != nil {
		return err
	}
	if err := r.Close(); err != nil {
		return rootNoKeyWords(cardError(fmt.Errorf("the root card %s did not close: %w", name, err)))
	}
	pin, err := (&run{ctx: ctx}).askRootPIN(ctx, name, func() ([]byte, error) { return r.in.Prompts.PIN(ctx, r.in.Card, r.in.Serial) },
		r.in.Say, rootNothing)
	if err != nil {
		return rootNoKeyWords(err)
	}
	r.pin = pin
	// the person took time, and the card may have been used since
	if err := r.openCard(ctx); err != nil {
		return err
	}
	if err := r.checkBeforeWrite(ctx); err != nil {
		return err
	}
	if err := guardCard(func() error { return r.card.Unlock(ctx, r.pin) }); err != nil {
		return rootPINRefusal(name, err, rootNothing)
	}
	// a key whose attestation or policy is refused stops the run here; the signer is dropped, so nothing is signed
	if _, err := r.signer(ctx, func() {}); err != nil {
		return ownErr(err, "the root card %s gave no signer for %s: %s; %s", name, r.keyWords(), causeText(err), rootNothing)
	}
	return nil
}

// keyWords names the key of the card in a sentence.
func (r *RootSigner) keyWords() string {
	if r.in.Key != "" {
		return r.in.Key
	}
	return "the published key"
}

// signer asks the open and unlocked card for the signer of the published key.
func (r *RootSigner) signer(ctx context.Context, touch func()) (s crypto.Signer, err error) {
	err = guardCard(func() (e error) { s, e = r.card.Signer(ctx, r.spki, touch); return e })
	if err == nil && isNilValue(s) {
		err = ownf("it gave no signer")
	}
	return s, err
}

// checkBeforeWrite is [RootSigner.check] with the words of a run that has written nothing.
func (r *RootSigner) checkBeforeWrite(ctx context.Context) error {
	err := r.check(ctx)
	var found *rootFinding
	switch {
	case err == nil:
		return nil
	case !errors.As(err, &found):
		return rootNoKeyWords(rootCardRefusal(jsonset.EscapeExact(r.in.Card), r.in.Serial, err, rootNothing))
	case found.backend:
		return &BackendError{Reasons: []string{found.reason}, Msg: found.msg + "; " + rootNothing}
	}
	return rootNoKeyWords(refused(found.reason, "%s", found.msg))
}

// rootFinding is what the check of the open card refuses. Its words have no ending: what is true of the bundle then
// depends on when the card was checked.
type rootFinding struct {
	reason, msg string
	backend     bool
}

func (f *rootFinding) Error() string { return f.msg }

// openCard opens the card. Its errors are those of a refusal before anything is written.
func (r *RootSigner) openCard(ctx context.Context) error {
	name := jsonset.EscapeExact(r.in.Card)
	var c RootSignCard
	err := guardCard(func() (e error) { c, e = r.in.Open(ctx, r.serial, r.in.Row); return e })
	switch {
	case err != nil:
		return rootNoKeyWords(rootCardRefusal(name, r.in.Serial, err, rootNothing))
	case isNilValue(c):
		return ownf("the root card %s was not opened; %s", name, rootNothing)
	}
	r.card = c
	return nil
}

// check holds the open card to the serial number, the firmware of the policy, the tries of the PIN and the key of the
// published certificate. It sends nothing secret. A refusal is a [*rootFinding], and a card that cannot be read gives
// its own error.
func (r *RootSigner) check(ctx context.Context) error {
	name := jsonset.EscapeExact(r.in.Card)
	var st rootcard.State
	if err := guardCard(func() (e error) { st, e = r.card.Look(ctx); return e }); err != nil {
		return err
	}
	find := func(reason, format string, args ...any) error {
		return &rootFinding{reason: reason, msg: fmt.Sprintf(format, args...)}
	}
	var v openpgpapp.Firmware
	_, ferr := fmt.Sscanf(st.Firmware, "%d.%d.%d", &v.Major, &v.Minor, &v.Patch)
	at := slices.IndexFunc(st.Slots, func(s rootcard.SlotState) bool { return s.Row == r.in.Row && s.Column == mainKeyPurpose })
	switch {
	case st.Serial != r.serial:
		return find(ReasonCardUnknown, "the card that was opened for the root card %s is not the card of the plan", name)
	case ferr != nil || olderThan(v, r.in.MinFirmware):
		return find(ReasonFirmwareOld, "the firmware of the root card %s is older than the policy of the bundle asks for", name)
	case at < 0 || st.Slots[at].Key != rootcard.Yes || !bytes.Equal(st.Slots[at].SPKI, r.spki):
		return find(ReasonCardUnknown, "the slot of the root card %s does not hold %s of the present trust set", name, r.keyWords())
	case st.PIN.TriesLeft == 0:
		return &rootFinding{reason: ReasonPINLocked, backend: true, msg: pinLockedWords(name)}
	case st.PIN.TriesLeft < files.MainKeyPINTries:
		return &rootFinding{reason: ReasonPINTriesLow, backend: true, msg: fmt.Sprintf("the root card %s does not have %d tries of its PIN left, and ritueel asks for a PIN only then: "+
			"look at the card with ykman piv info, and use the PIN once with the maker's tool (ykman), which gives the tries back",
			name, files.MainKeyPINTries)}
	}
	return nil
}

// Open opens the card again, checks it again, gives it the held PIN and returns the signer of the published key. The
// signer signs SHA-384 digests, each announced by [RootSigner.Next], until the card is closed; the PIN goes to the
// card again before each. Any failure ends the work.
func (r *RootSigner) Open(ctx context.Context) (crypto.Signer, error) {
	switch {
	case r.stopped != nil:
		return nil, r.stopped
	case r.card != nil:
		return nil, ownf("the root card is open already")
	case r.pin == nil:
		return nil, ownf("the PIN of the root card was not proven")
	}
	inner, at, err := r.open(ctx)
	if err != nil {
		return nil, r.stop(at, fmt.Sprintf("the root card %s, serial %s, did not open for its signatures: %s",
			jsonset.EscapeExact(r.in.Card), jsonset.EscapeExact(r.in.Serial), causeText(err)), err)
	}
	r.opened++
	return &rootSigner{r: r, open: r.opened, inner: inner}, nil
}

func (r *RootSigner) open(ctx context.Context) (crypto.Signer, RootStopPoint, error) {
	var c RootSignCard
	err := guardCard(func() (e error) { c, e = r.in.Open(ctx, r.serial, r.in.Row); return e })
	if err == nil && isNilValue(c) {
		err = ownf("it was not opened")
	}
	if err != nil {
		return nil, RootStopOpen, err
	}
	r.card = c
	if err := r.check(ctx); err != nil {
		return nil, RootStopOpen, err
	}
	if err := guardCard(func() error { return r.card.Unlock(ctx, r.pin) }); err != nil {
		// not the words of the first proof: the run has written by now
		return nil, RootStopPIN, ownErr(err, "it did not take the PIN that it took before, or may not have: %s", causeText(err))
	}
	s, err := r.signer(ctx, r.touch)
	return s, RootStopOpen, err
}

// Next announces the one signature that comes next: what says what it signs. Without it the signer signs nothing.
func (r *RootSigner) Next(what string) error {
	switch {
	case r.stopped != nil:
		return r.stopped
	case r.card == nil:
		return ownf("the root card is not open")
	case what == "" || r.armed != "":
		return ownf("one signature is announced at a time, and each says what it signs")
	case len(what) > maxRootSignWhat || strings.Contains(what, "  ") || strings.ContainsFunc(what, unicode.IsControl):
		return ownf("the words of a signature are at most %d bytes, with no control character and no two spaces in a row", maxRootSignWhat)
	case r.touches >= r.in.Touches:
		return ownf("the plan has %s of the root card, and no more is made", plural(int64(r.in.Touches), "signature", "signatures"))
	}
	r.armed = what
	r.in.tell.sign()
	return nil
}

// touch counts the signature and says which card waits, for what, and the number of the touch.
func (r *RootSigner) touch() {
	r.touches++
	r.touched = true
	if r.in.Touched != nil {
		r.in.Touched()
		return
	}
	r.in.Say("touch %d of %d: touch the root card %s, serial %s, when it blinks, to sign %s", r.touches, r.in.Touches,
		jsonset.EscapeExact(r.in.Card), jsonset.EscapeExact(r.in.Serial), jsonset.Escape(r.armed))
	r.in.tell.waits()
}

// Close closes the card. The PIN stays for the next [RootSigner.Open]. A second Close does nothing.
func (r *RootSigner) Close() error {
	c := r.card
	r.card, r.armed = nil, ""
	if c == nil {
		return nil
	}
	return guardCard(c.Close)
}

// Release closes the card and wipes the PIN. Nothing works after it.
func (r *RootSigner) Release() {
	_ = r.Close()
	r.wipe()
	if r.stopped == nil {
		r.stopped = ownf("the work with the root card has ended")
	}
}

func (r *RootSigner) wipe() {
	clear(r.pin)
	r.pin = nil
}

// stop ends the work: the card is closed and the PIN wiped.
func (r *RootSigner) stop(at RootStopPoint, what string, cause error) error {
	_ = r.Close()
	r.wipe()
	msg := what + "; " + rootStopWords(at)
	if r.made > 0 {
		msg += "; " + plural(int64(r.made), "signature of the root card was made before it", "signatures of the root card were made before it")
	}
	r.stopped = &RootStopError{Point: at, Msg: msg + "; " + rootNoKey, err: cause}
	return r.stopped
}

// rootSigner signs on the card while the open that made it lasts.
type rootSigner struct {
	r     *RootSigner
	open  int
	inner crypto.Signer
}

// Format prints a fixed text for every verb.
func (*rootSigner) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("ceremony.rootSigner{}")) }

// Public is the published key.
func (s *rootSigner) Public() crypto.PublicKey { return s.inner.Public() }

// Sign signs the one SHA-384 digest that was announced.
func (s *rootSigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	r := s.r
	switch {
	case r.stopped != nil:
		return nil, r.stopped
	case r.card == nil || s.open != r.opened:
		return nil, ownErr(rootcard.ErrEnded, "the root card was closed, so this signer signs nothing")
	case r.armed == "":
		return nil, ownf("a signature of the root card was asked for that was not announced")
	}
	what := r.armed
	r.touched = false
	var sig []byte
	err := guardCard(func() (e error) { sig, e = s.inner.Sign(random, digest, opts); return e })
	r.armed = ""
	if err == nil {
		r.made++
		r.in.tell.touched()
		return sig, nil
	}
	at := RootStopUnknown
	switch {
	case errors.Is(err, rootcard.ErrTouchOrPIN):
		at = RootStopTouch
	case errors.Is(err, rootcard.ErrSignRefused):
		at = RootStopRefused
	case !r.touched:
		at = RootStopNotAsked
	}
	return nil, r.stop(at, fmt.Sprintf("the signature by the root card %s for %s failed: %s",
		jsonset.EscapeExact(r.in.Card), jsonset.Escape(what), causeText(err)), err)
}

// rootNoKeyWords adds to a refusal that no key was changed on the root card, when it does not say so.
func rootNoKeyWords(err error) error {
	add := func(msg string) string {
		if strings.Contains(msg, rootNoKey) {
			return msg
		}
		return msg + "; " + rootNoKey
	}
	var refusal *RefusedError
	var backend *BackendError
	switch {
	case errors.As(err, &refusal):
		return &RefusedError{Reasons: slices.Clone(refusal.Reasons), Msg: add(refusal.Msg)}
	case errors.As(err, &backend):
		return &BackendError{Reasons: slices.Clone(backend.Reasons), Msg: add(backend.Msg)}
	}
	return err
}
