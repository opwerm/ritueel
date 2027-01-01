package ceremony

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strconv"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the part of the run of a change in which a card makes keys (record 0008, rules 9 and 13). Before the attempt: the card is opened, checked,
// each slot is held to the plan and the PINs are verified, the Admin PIN from the sealed file of the card. After the attempt: every key is born and written into the journal of births; then each is held
// to its attestation, signs its back signature and is written as a request; then the card is closed. The adopted key binds the requests as it binds any.

// The steps of a card's part of a run, which a [*StoppedError] names.
const (
	// StepCardBirth is the birth of a key on the card and the line of the journal of births.
	StepCardBirth = "card-birth"
	// StepCardProof is the check of the attestation of a new key.
	StepCardProof = "card-proof"
	// StepCardSign is the back signature of a new key.
	StepCardSign = "card-sign"
	// StepCardRequest is the check of the finished request of a new key and its write into requests/.
	StepCardRequest = "card-request"
)

// The reasons of a run that refuses a card (docs/reference/cards.md, "What is checked on a card").
const (
	ReasonCardUnknown  = "card-unknown"
	ReasonFirmwareOld  = "firmware-old"
	ReasonPINTriesLow  = "pin-tries-low"
	ReasonPINDefault   = "pin-default"
	ReasonWrongPIN     = "wrong-pin"
	ReasonSlotOccupied = "slot-occupied"
	ReasonTouchFixed   = "touch-fixed"
)

// anotherCard ends the refusal of a card that is too old: where a person reads which cards work and asks for another.
const anotherCard = "; for another card, see ritueel.id/tested#another-card"

// checkedCardKeys is the check of the new keys, as the transcript names it.
const checkedCardKeys = "the attestation and the finished request of each key that the card made"

// cardRun is what the run holds of the one card of a plan with births, and what it knows it did with it.
type cardRun struct {
	card *daycard.Card
	// replaces says for each birth of the plan which key in its slot may be destroyed, nil for an empty slot, and notes what is said before the
	// confirmation beside the words of the plan.
	replaces []*daycard.Replaced
	notes    []string
}

// MadeBirth is a key that a card made in this run.
type MadeBirth struct {
	// Request is the name of the request, which is the name of the delegation.
	Request                      string
	Label, Purpose, Store        string
	Place                        string
	Fingerprint, PublicKeySHA256 string
}

// bornSubkey is what the binding of a key that a card made is signed from: the parameters and the digest that planning its finished request gave.
type bornSubkey struct {
	params      openpgp.AdoptedBindParams
	fingerprint string
	tbs         string
	recorded    files.RecordRequest
}

// keyOnCard is a key that the card made, with the place that its lines name.
type keyOnCard struct {
	key    daycard.Key
	digest string
}

// guardCard calls fn and turns a panic of the card or of the caller's function into a fault in plain words.
func guardCard(fn func() error) (err error) {
	defer func() {
		if recover() != nil {
			err = &adoptFault{msg: "the work with the card failed in an unexpected way (it panicked)"}
		}
	}()
	return fn()
}

// cardError is the error of a card that could not be used before the attempt. Its words name no serial number.
func cardError(err error) error {
	back := func(reason, msg string) error {
		return &BackendError{Reasons: []string{reason}, Msg: msg + "; nothing was written"}
	}
	var refusal *RefusedError
	var backend *BackendError
	var own *adoptFault
	switch {
	case errors.As(err, &refusal), errors.As(err, &backend), errors.As(err, &own), errors.Is(err, context.Canceled):
		return err
	case errors.Is(err, openpgpapp.ErrWrongSerial):
		return refused(ReasonCardUnknown, "the card that was opened is not the card of the plan")
	case errors.Is(err, daycard.ErrFirmwareOld):
		return refused(ReasonFirmwareOld, "the firmware of the card is too old: the oldest allowed is 5.7.4"+anotherCard)
	case errors.Is(err, daycard.ErrTriesLow), errors.Is(err, openpgpapp.ErrLastTry), errors.Is(err, openpgpapp.ErrPINBlocked):
		return back(ReasonPINTriesLow, "the card has too few tries of a PIN left, and each PIN needs "+strconv.Itoa(daycard.MinTries))
	case errors.Is(err, daycard.ErrFactoryPIN):
		return back(ReasonPINDefault, "a factory PIN is refused: set another one first")
	case errors.Is(err, openpgpapp.ErrWrongPIN):
		return back(ReasonWrongPIN, "the card refused the user PIN, and one try of it is spent; it was not sent again")
	}
	return fmt.Errorf("the card could not be used, and nothing was written: %w", err)
}

// openCard holds the card to the plan: it opens the card of the plan, checks it, and holds each slot of a birth to what Check read. It sends reads only.
func (r *run) openCard(p *changePrep) error {
	serial, err := openpgpapp.ParseSerial(r.plan.Bindings.CardSerial)
	if err != nil {
		return ownErr(err, "the serial number of the card of the plan is not one of a card; nothing was written")
	}
	if isNilValue(r.in.Change.Evidence[handoff.StoreOpenPGPCard]) {
		return fmt.Errorf("%w: this version checks no evidence of a key on a card, so no key is made; nothing was written", ErrNotBuilt)
	}
	// that the policy allows the store openpgp-card was judged with the wanted files
	policy := p.op.found.Settings.Policy
	var sess daycard.Session
	if err := guardCard(func() (e error) { sess, e = r.in.OpenCard(r.ctx, serial); return e }); err != nil {
		return cardError(err)
	}
	if isNilValue(sess) {
		return ownf("the card was not opened; nothing was written")
	}
	c := &cardRun{card: daycard.New(sess)}
	p.card = c
	var state daycard.State
	if err := guardCard(func() (e error) { state, e = c.card.Check(serial); return e }); err != nil {
		return cardError(err)
	}
	if olderThan(state.Firmware, policy.MinFirmware) {
		return refused(ReasonFirmwareOld, "the firmware of the card is older than the policy of the bundle asks for")
	}
	// every subkey that any main key has bound, also in a closed set
	bound, err := boundOf(r.in.Writer.FS, r.state)
	if err != nil {
		return ownErr(err, "the subkeys that the main keys bound cannot be read; nothing was written")
	}
	for _, birth := range r.plan.CardBirths {
		replaces, note, err := holdSlot(birth, state, bound)
		if err != nil {
			return err
		}
		c.replaces = append(c.replaces, replaces)
		if note != "" {
			c.notes = append(c.notes, note)
		}
	}
	return nil
}

// olderThan says whether the firmware of the card is older than the three numbers of the policy. A policy that is not three numbers is judged by the
// checker of the request.
func olderThan(v openpgpapp.Firmware, floor string) bool {
	parts := strings.Split(floor, ".")
	if len(parts) != 3 {
		return false
	}
	have := []int{int(v.Major), int(v.Minor), int(v.Patch)}
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil {
			return false
		}
		if have[i] != n {
			return have[i] < n
		}
	}
	return false
}

// slotIndex is the place of the slot of a birth in the state of a card, and the slot of the card: the words of a place are signature and authentication.
func slotIndex(place string) (int, openpgpapp.Slot, string) {
	if strings.HasSuffix(place, "/"+birthSlots["authenticate"]) {
		return 2, openpgpapp.SlotAuthentication, birthSlots["authenticate"]
	}
	return 0, openpgpapp.SlotSignature, birthSlots["sign"]
}

// holdSlot holds the slot of one birth to what Check read: an empty slot is taken, a key is destroyed only when the plan names it, by the digest of its
// public key, or when closed attempts may have left a key that is in no journal and the slot shows no fingerprint of its own. Only a key that the card
// made is destroyed: ritueel imports no key, so an imported one is not its own. A subkey of the certificate is never destroyed.
func holdSlot(birth CardBirth, state daycard.State, bound map[string]bool) (*daycard.Replaced, string, error) {
	i, _, slot := slotIndex(birth.Place)
	held := state.Slots[i]
	occupied := func(what string) (*daycard.Replaced, string, error) {
		return nil, "", refused(ReasonSlotOccupied, "the %s slot of the card %s, and the plan does not name a key that may be destroyed there", slot, what)
	}
	if held.Origin == openpgpapp.KeyImported {
		return nil, "", refused(ReasonSlotOccupied, "the %s slot of the card holds an imported key; ritueel imports no key, so it never destroys one", slot)
	}
	switch held.Touch {
	case openpgpapp.TouchOff, openpgpapp.TouchOn, openpgpapp.TouchCached:
	default:
		return nil, "", refused(ReasonTouchFixed, "the touch setting of the %s slot of the card cannot be changed, or the card does not report it", slot)
	}
	switch {
	case held.Origin == openpgpapp.KeyAbsent:
		if len(birth.Destroys)+len(birth.Unjournaled) > 0 {
			return nil, fmt.Sprintf("the %s slot of the card is empty, so no key is destroyed there", slot), nil
		}
		return nil, "", nil
	case held.Origin != openpgpapp.KeyGenerated:
		return occupied("does not say whether it holds a key")
	case held.Public.Algorithm == 0 || len(held.Public.Bytes) == 0:
		return occupied("holds a key that cannot be read")
	}
	public := openpgpapp.PublicKey{Algorithm: held.Public.Algorithm, Bytes: slices.Clone(held.Public.Bytes)}
	digest := ""
	if public.Algorithm == openpgpapp.ECDSAP384 {
		key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), public.Bytes)
		if err != nil {
			return occupied("holds a key that cannot be read")
		}
		if digest, err = spkiDigest(key); err != nil {
			return occupied("holds a key that cannot be read")
		}
	}
	replaced := &daycard.Replaced{Fingerprint: held.Fingerprint}
	switch {
	case digest != "" && bound[digest]:
		return occupied("holds a key that a main key has bound")
	case digest != "" && slices.ContainsFunc(birth.Destroys, func(k OldKey) bool { return k.PublicKeySHA256 == digest }):
		replaced.Public = public
	case digest != "" && len(birth.Unjournaled) > 0 && (!held.HasFingerprint() || held.FingerprintMismatch):
		replaced.DestroyKeyInNoJournal = &public
	default:
		return occupied("holds a key")
	}
	return replaced, "", nil
}

// spkiDigest is the digest of a public key as a line of the journal of births gives it: of its DER SubjectPublicKeyInfo.
func spkiDigest(key *ecdsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return "", err
	}
	return files.Digest(der), nil
}

// cardSealed is the current sealed file of the card of a plan with births, as the records name it.
type cardSealed struct {
	card, path, digest string
	generation         int64
}

// findCardSealed takes the current sealed file of the card from the records, by the name of the card file and the serial, and holds the file to
// the digest that they name. It runs before the confirmation and opens nothing. A card that is not set up is planned as a set-up only, so a record
// is there for every card that makes a key; a bundle with none is refused.
func (r *run) findCardSealed(p *changePrep) error {
	i := slices.IndexFunc(r.plan.Bindings.Subkeys, func(s PlanSubkey) bool { return s.Fingerprint == "" })
	if i < 0 || r.changeFacts == nil {
		return ownf("the births of the plan do not fit its subkeys; nothing was written")
	}
	card := r.plan.Bindings.Subkeys[i].Card
	sealed := r.changeFacts.SealedOf(card, r.plan.Bindings.CardSerial)
	if len(sealed.Candidates) > 0 {
		return fmt.Errorf("a wanted file is refused, and nothing was written: %w", &wanted.Error{Path: "want/cards/" + card + ".yaml",
			Msg: "a stopped set-up of this card left a sealed file, and the card may hold either PIN: raise admin_pin_generation to set the card up again"})
	}
	current := sealed.Current
	if current == nil {
		return refused(ReasonSealedMissing, "no record of the bundle names a sealed file of the card %s, so there is no Admin PIN to read", jsonset.EscapeExact(card))
	}
	if _, err := r.readSealed(current.Path, current.SHA256); err != nil {
		return err
	}
	p.sealed = &cardSealed{card: card, path: current.Path, digest: current.SHA256, generation: current.Generation}
	return nil
}

// unlockCard reads the Admin PIN from the sealed file, asks the person for the user PIN, and verifies both, each once. The file is read and held
// to its digest again. Its passphrase is first that of the key file, which was just given.
func (r *run) unlockCard(p *changePrep) error {
	data, err := r.readSealed(p.sealed.path, p.sealed.digest)
	if err != nil {
		return err
	}
	from := sealedPassphraseSource{ask: r.in.SealedPassphrase}
	if p.session != nil { // a run with a root card opens no key file
		from.known = func(try func([]byte)) { p.session.Try(software.KeyFile, try) }
	}
	admin, err := r.openSealedPIN(p.sealed.path, data, software.SecretsOfCard(p.sealed.card, r.plan.Bindings.CardSerial, int(p.sealed.generation)), from)
	if err != nil {
		return err
	}
	defer admin.Wipe()
	var user apdu.Secret
	if err := guardCard(func() (e error) {
		user, e = r.in.CardUserPIN(r.ctx, p.sealed.card, r.plan.Bindings.CardSerial, r.plan.Bindings.RootCard != nil)
		return e
	}); err != nil {
		user.Wipe()
		var refusal *RefusedError
		var backend *BackendError
		if errors.As(err, &refusal) || errors.As(err, &backend) || errors.Is(err, context.Canceled) {
			return err
		}
		return fmt.Errorf("the user PIN of the card was not read, and nothing was written: %w", err)
	}
	// the run may have been cancelled while the person typed: then no PIN is sent
	if err := r.ctx.Err(); err != nil {
		user.Wipe()
		return err
	}
	if err := guardCard(func() error { return p.card.card.Unlock(user, admin) }); err != nil {
		var wrong *daycard.WrongPINError
		if errors.Is(err, daycard.ErrAdminPINRefused) && errors.As(err, &wrong) {
			return sealedPINRefused(p.sealed, wrong.Left)
		}
		return cardError(err)
	}
	return nil
}

// sealedPINRefused is the refusal of a run whose card does not take the Admin PIN of its sealed file. left is the number of tries of that PIN that
// are left, or -1 when the card could not be asked.
func sealedPINRefused(s *cardSealed, left int) error {
	return &BackendError{Reasons: []string{ReasonWrongPIN}, Msg: sealedPINWords(s.card, s.path, left) + "; nothing was written"}
}

// sealedPINWords is what is said of a card that does not take the Admin PIN of its sealed file at path, and what to do.
func sealedPINWords(card, path string, left int) string {
	again := fmt.Sprintf("raise admin_pin_generation in the card file of %s and run apply, which asks which PIN the card has", jsonset.EscapeExact(card))
	var next string
	switch {
	case left < 0:
		next = fmt.Sprintf("the card did not say how many tries are left, and a set-up needs %d; %s", daycard.MinTries, again)
	case left < daycard.MinTries:
		next = fmt.Sprintf("tries of its Admin PIN left: %d, and a set-up needs %d: %s; then %s", left, daycard.MinTries, wayToTries, again)
	default:
		next = fmt.Sprintf("tries of its Admin PIN left: %d, and a set-up needs %d; %s", left, daycard.MinTries, again)
	}
	return "the card does not have the Admin PIN of the sealed file " + jsonset.EscapeExact(path) +
		": one try of it is spent, and it was not sent again; the PIN was changed with another tool or set by another bundle, or the card was reset; " +
		"do not run this apply again: it sends the same PIN and spends another try; " + next
}

// cardTouch is the touch setting of the card for the word of a delegation.
func cardTouch(word string) openpgpapp.TouchSetting {
	switch word {
	case wanted.TouchOn:
		return openpgpapp.TouchOn
	case wanted.TouchCached:
		return openpgpapp.TouchCached
	}
	return openpgpapp.TouchOff
}

// makeCardKeys is the card's part of a run after the attempt. Every key is born first, in the order of the plan, each with its line in the journal of
// births. Then, key by key, the attestation is checked, the key signs its back signature, which is counted in the journal of signatures, and the finished
// request is held to the checks of a standing request and written, with the parameters of its binding kept, before the next key signs. So a stop leaves
// the requests of the keys before it. Then the card is closed. It returns the keys and the lines of the journal of births, or the step that failed and
// its cause.
func (r *run) makeCardKeys(prep *changePrep, trace Trace, m *changeMaker) ([]MadeBirth, [][]byte, string, error) {
	fail := func(step string, err error) ([]MadeBirth, [][]byte, string, error) { return nil, nil, step, err }
	w := r.wrote
	births := r.plan.CardBirths
	var subkeys []int // the places of the born subkeys in the plan
	for i, s := range r.plan.Bindings.Subkeys {
		if s.Fingerprint == "" {
			subkeys = append(subkeys, i)
		}
	}
	found, fk := prep.op.found, prep.op.key
	if len(subkeys) != len(births) || len(prep.card.replaces) != len(births) || len(found.binds) != len(r.plan.Bindings.Subkeys) {
		return fail(StepCardBirth, ownf("the births of the plan do not fit its subkeys"))
	}
	w.slots = make([]string, len(births))
	var made []MadeBirth
	var journal [][]byte
	keys := make([]keyOnCard, 0, len(births))
	for i, birth := range births {
		_, slot, slotName := slotIndex(birth.Place)
		r.tell.begin(LineMakeSubkey, r.plan.Bindings.Subkeys[subkeys[i]].Card)
		if err := r.ctx.Err(); err != nil {
			return fail(StepCardBirth, err)
		}
		var line []byte
		var digest string
		var key daycard.Key
		w.slots[i] = daycard.LeftUnsure.String()
		err := guardCard(func() (e error) {
			key, e = prep.card.card.Bear(daycard.Birth{
				Slot: slot, Created: r.plan.Time, Touch: cardTouch(birth.Touch), Replaces: prep.card.replaces[i],
				Born: func(public *ecdsa.PublicKey, _ [20]byte) error {
					d, raw, err := r.writeBirth(trace, birth, public)
					digest, line = d, raw
					if err == nil {
						w.slots[i] = "a new key, which the journal of births lists"
					}
					return err
				},
			})
			return e
		})
		if err != nil {
			var stop *daycard.StopError
			if errors.As(err, &stop) {
				w.slots[i] = stop.Left.String()
				switch {
				case line == nil:
				case stop.Left == daycard.LeftAnotherKey:
					w.slots[i] += anotherKeyWords
				default:
					w.slots[i] += "; the journal of births lists it"
				}
			}
			return fail(StepCardBirth, ownErr(err, "the birth of the key in the %s slot did not end well", slotName))
		}
		w.slots[i] = "a new key, which the journal of births lists"
		journal = append(journal, line)
		keys = append(keys, keyOnCard{key: key, digest: digest})
		r.tell.done()
	}
	for i := len(births); i < len(w.slots); i++ {
		w.slots[i] = daycard.LeftUnchanged.String()
	}

	primary, err := openpgp.AdoptedPrimaryKey(fk)
	if err != nil {
		return fail(StepCardSign, ownErr(err, "the adopted key cannot be read as a primary"))
	}
	for i, birth := range births {
		n := subkeys[i]
		sub := r.plan.Bindings.Subkeys[n]
		_, _, slotName := slotIndex(birth.Place)
		req, fingerprint, step, err := r.proveAndSign(prep, m, found.binds[n], sub, keys[i].key, primary, birth.Touch, slotName)
		if err != nil {
			return fail(step, ownErr(err, "the new key in the %s slot did not become a request", slotName))
		}
		b := found.binds[n]
		b.birth, b.request = nil, req
		planned, sig, params, recorded, err := planOneBinding(r.ctx, found, b, r.in.Change, fk, r.plan.Time)
		if err != nil {
			return fail(StepCardRequest, err)
		}
		if planned.Fingerprint != fingerprint || planned.Capability != sub.Capability || planned.Ends != sub.Ends {
			return fail(StepCardRequest, ownf("the request %s is not the request of the key that the card made", jsonset.EscapeExact(sub.Request)))
		}
		if err := r.writeRequest(req); err != nil {
			return fail(StepCardRequest, err)
		}
		prep.op.bound.born[n] = bornSubkey{params: params, fingerprint: planned.Fingerprint, tbs: sig.TBSSHA256, recorded: recorded}
		made = append(made, MadeBirth{
			Request: sub.Request, Label: birth.Label, Purpose: birth.Purpose, Store: birth.Store, Place: birth.Place,
			Fingerprint: planned.Fingerprint, PublicKeySHA256: keys[i].digest,
		})
		r.tell.done()
	}
	// the card is not needed any more, and the adopted key has not signed yet
	_ = prep.card.card.Done()
	for _, x := range made {
		r.console.Err("new subkey for the delegation %s: fingerprint %s", jsonset.EscapeExact(x.Request), x.Fingerprint)
	}
	return made, journal, "", nil
}

// anotherKeyWords is what a stop adds when a key was born and listed, and the slot shows another one. The next plan names the listed key only, so what a
// run does with the key that is shown is said here.
const anotherKeyWords = "; the journal of births lists the key that was made, so the next plan names that one and not the key that the slot shows: a run takes an " +
	"empty slot, destroys the listed key if the slot holds it again, and refuses any other key there"

// writeBirth writes the line of a key that was just born into the journal of births, and returns the digest of the key and the line.
func (r *run) writeBirth(trace Trace, birth CardBirth, public *ecdsa.PublicKey) (string, []byte, error) {
	digest, err := spkiDigest(public)
	if err != nil {
		return "", nil, err
	}
	at, err := r.in.Env.now()
	if err != nil {
		return "", nil, err
	}
	line := files.BirthLine{At: timeText(at), Label: birth.Label, Purpose: birth.Purpose, Store: birth.Store, Place: birth.Place, PublicKeySHA256: digest}
	raw, err := line.Canonical()
	if err != nil {
		return "", nil, ownErr(err, "the line of the journal of births cannot be written")
	}
	if err := trace.Births().Append(raw); err != nil {
		return "", nil, ownErr(err, "the line of the journal of births was not written")
	}
	return digest, raw, nil
}

// proveAndSign holds one new key to its attestation and then has it sign its back signature, which is counted in the journal. It returns the finished
// request and the fingerprint of the key, or the step that failed. A key whose proof fails signs nothing. From the moment the key is asked to sign until
// its line stands, the words of a stop say that a signature may be in no line.
func (r *run) proveAndSign(prep *changePrep, m *changeMaker, b bindWanted, sub PlanSubkey, key daycard.Key, primary *openpgp.PrimaryKey, touch, slotName string) (*handoff.Request, string, string, error) {
	fail := func(step string, err error) (*handoff.Request, string, string, error) { return nil, "", step, err }
	r.tell.sign()
	if err := r.ctx.Err(); err != nil {
		return fail(StepCardProof, err)
	}
	subkey, err := openpgp.NewSubkey(key.Public, r.plan.Time)
	if err != nil {
		return fail(StepCardProof, ownErr(err, "the new key is not a subkey of the profile"))
	}
	attestation := handoff.CardAttestation{Key: key.Attestation.Key, Card: key.Attestation.Card}
	checker, err := bindChecker(prep.op.found.Settings, b, r.in.Change, prep.op.key, r.plan.Time)
	if err != nil {
		return fail(StepCardProof, ownErr(err, "the checks of the proof could not be made"))
	}
	verdict, err := checker.CheckCardKey(r.ctx, subkey, sub.Capability, attestation)
	switch {
	case err != nil:
		return fail(StepCardProof, ownErr(err, "the proof of the new key could not be checked"))
	case verdict.Refused():
		return fail(StepCardProof, &RefusedError{Reasons: []string{ReasonRequestRefused, string(verdict.Code)},
			Msg: fmt.Sprintf("the proof of the new key for the delegation %s is refused (%s): %s", jsonset.EscapeExact(sub.Delegation), verdict.Code, verdict.Detail)})
	}
	signer, err := prep.card.card.Signer(key)
	if err != nil {
		return fail(StepCardSign, ownErr(err, "the card does not sign with the new key"))
	}
	planned, err := m.next(r.ctx, files.KindSubkeyBackSignature, sub.Request)
	if err != nil {
		return fail(StepCardSign, err)
	}
	if touch != wanted.TouchOff {
		card := "card"
		if r.underRoot() {
			card = "day card " + jsonset.EscapeExact(sub.Card)
		}
		r.console.Err("touch the %s now: the new key for the delegation %s signs", card, jsonset.EscapeExact(sub.Delegation))
		r.tell.waits()
	}
	var req *handoff.Request
	r.wrote.unlisted = slotName
	err = guardCard(func() (e error) {
		req, e = handoff.MakeSubkeyRequest(signer, handoff.SubkeyRequest{
			Stem: sub.Request, Subkey: subkey, Capability: sub.Capability, Primaries: []*openpgp.PrimaryKey{primary},
			SignedAt: r.plan.Time, Store: handoff.StoreOpenPGPCard, Attestation: &attestation,
		})
		return e
	})
	if err != nil {
		words := "the back signature was not made"
		var refused *openpgpapp.StatusError
		if touch != wanted.TouchOff && errors.Is(err, daycard.ErrRefusedAfterPIN) && errors.As(err, &refused) {
			if refused.SW == 0x6600 {
				words += ": no touch was given in time (status 6600)"
			} else {
				words += ": no touch was given in time, or the card no longer held the PIN as verified (status 6982)"
			}
		}
		return fail(StepCardSign, ownErr(err, "%s", words))
	}
	r.tell.touched()
	_, backs, err := openpgp.SplitSubkeyFile(req.Files[handoff.FileSubkey], 1)
	if err != nil || len(backs) != 1 {
		return fail(StepCardSign, ownErr(err, "the back signature cannot be read again"))
	}
	if err := m.countBy(planned, subkey.Fingerprint(), backs[0]); err != nil {
		return fail(StepCardSign, err)
	}
	r.wrote.unlisted = ""
	return req, subkey.Fingerprint(), "", nil
}

// writeRequest writes requests/<name>/ whole. The folder must not exist.
func (r *run) writeRequest(req *handoff.Request) error {
	if err := r.ctx.Err(); err != nil {
		return err
	}
	if _, err := fsx.ReadDir(r.in.Writer.FS, "requests"); errors.Is(err, fs.ErrNotExist) {
		if err := r.in.Writer.Mkdir("requests", dirMode); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	var data []fsx.NewFile
	for _, suffix := range []string{handoff.FileProof, handoff.FileSubkey} {
		data = append(data, fsx.NewFile{Name: req.Stem + "." + suffix, Data: slices.Clone(req.Files[suffix]), Perm: 0o644})
	}
	r.wrote.requests = append(r.wrote.requests, req.Stem)
	if err := r.in.Writer.WriteSet("requests/"+req.Stem, data); err != nil {
		return err
	}
	for _, f := range data {
		got, err := fsx.ReadFile(r.in.Writer.FS, "requests/"+req.Stem+"/"+f.Name)
		if err != nil {
			return err
		}
		if files.Digest(got) != files.Digest(f.Data) {
			return ownf("the file of the request %s on disk is not what was written", jsonset.EscapeExact(req.Stem))
		}
	}
	return nil
}
