package ceremony

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strconv"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// This file is the start of the run of a company's birth, before the first key: both answers with card secrets are opened, both cards are proven
// and the secrets of both are sealed again for the company. It makes no key, writes no attempt and no journal.

// companyPrepNothing ends the words of a refusal of a company birth before the first key.
const companyPrepNothing = "no key was made or deleted on a root card"

// CardUnreadPortsError is a search of a card by its serial number that did not find it and could not read every port.
type CardUnreadPortsError struct {
	// Ports says which ports could not be read, and why, ready to be shown.
	Ports string
	// Err is what a caller says that does not go on.
	Err error
}

// Error returns the text of Err.
func (e *CardUnreadPortsError) Error() string { return e.Err.Error() }

// Unwrap gives Err.
func (e *CardUnreadPortsError) Unwrap() error { return e.Err }

// CompanyPrepPrompts is what the start of a company's birth asks a person at a terminal. Each call asks once. The run wipes every secret that it
// gets, and after an error a call returns none.
type CompanyPrepPrompts interface {
	// HandOverPassphrase asks for the passphrase of the file at the path that holds the secrets of a card: the answer to a
	// request for them, or the sealed file of the adoption of the card by this bundle. again is true after one that did
	// not open it.
	HandOverPassphrase(ctx context.Context, path string, again bool) ([]byte, error)
	// NewPassphrase asks for the passphrase of the new sealed file of the card, typed twice.
	NewPassphrase(ctx context.Context, card string) ([]byte, error)
	// SoftwarePassphrase asks for the passphrase of the file of the backup recovery pair in software, typed twice. It
	// is asked in a birth with backup recovery keys only.
	SoftwarePassphrase(ctx context.Context) ([]byte, error)
	// TakenPassphrase asks, once, for the passphrase of the file of a pair in software that the birth takes over, which
	// exists already. It is asked in such a birth only, in place of SoftwarePassphrase.
	TakenPassphrase(ctx context.Context) ([]byte, error)
	// PIN asks for the PIN of the root card.
	PIN(ctx context.Context, card, serial string) ([]byte, error)
	// SwapCard asks to take out one card and to put in another, and returns when the person says that it is done.
	SwapCard(ctx context.Context, ask CompanySwap) error
}

// CompanySwap is what a swap of cards names: the card that is wanted and, when the run found one of this birth, the card that is there.
type CompanySwap struct {
	Card, Serial         string
	HeldCard, HeldSerial string
}

// CompanyPrepIn is what the start of a company's birth takes from outside the bundle.
type CompanyPrepIn struct {
	// Prompts and Management are required.
	Prompts CompanyPrepPrompts
	// Management opens the management application of the card of a serial number. A card that is not there is [openpgpapp.ErrWrongSerial], or a
	// [CardUnreadPortsError] when not every port could be read.
	Management func(ctx context.Context, serial openpgpapp.Serial) (ManagementSession, error)
	// Open opens a card to prove its management key and PUK, and Sign to prove its PIN; nil is package rootcard on the USB devices of the machine.
	Open func(ctx context.Context, serial uint32, row int) (RootCard, error)
	Sign func(ctx context.Context, serial uint32, row int) (MainKeySignCard, error)
	// Birth opens a card for the key of one purpose of the row; nil is package rootcard on the USB devices of the machine.
	Birth func(ctx context.Context, serial uint32, row int, purpose string) (CompanyBirthCard, error)
	// Taken is the pair in software that the birth takes over, or nil for a birth that makes its pair or has none.
	Taken *TakenPair
}

// TakenPair is a pair in software that was made before the birth: the bytes of its closed file, which the run only
// reads, and the label that ritueel.yaml names.
type TakenPair struct {
	File        []byte
	Name, Label string
}

// companyProof is what the run holds of one card that it proved.
type companyProof struct {
	// state is the card as it was before anything was sent: every root slot of it.
	// It does not hold what row 1 holds, or which certificate another certificate is.
	state rootcard.State
	// managementKey and pin are the secrets that the birth uses. release wipes them.
	managementKey, pin []byte
}

// companySealed is one sealed file of the run that stands, or may stand.
type companySealed struct {
	ref      files.FileRef
	file     int  // notWritten, writeTried or written
	misnamed bool // the disk holds other bytes than what was sealed
}

// companyPrep is the start of one run of a company's birth. The caller defers [companyPrep.release].
type companyPrep struct {
	*run
	input CompanyPrepIn
	birth *files.CompanyBirthPlan
	// others are the root cards of the ceremony that get no key: those of the root keys that a company has, when it adds
	// one. Only the label, the card, the serial number and the row are set.
	others []files.CompanyKeyPlan

	// answers hold the secrets of each card from its answer until [companyPrep.sealCards] sealed both, and handOver the
	// passphrases of the answers.
	answers     [2]*software.CardSecrets
	generations [2]int64
	handOver    [2][]byte
	// passphrases open the new sealed files.
	passphrases [2][]byte
	// softPass closes the file of the pair in software, or opens the file of the pair that is taken over.
	softPass []byte
	// taken are the public halves of the pair that is taken over, or nil.
	taken  *softwarePair
	proofs [2]*companyProof
	// sealed are the files of the sealing that stand or may stand, in the order of the writes.
	sealed []companySealed
	// begun is true from the first call that makes the keys.
	begun bool
	// touches is the number of the last touch that was asked for, and touchesInAll the number of the whole birth.
	touches, touchesInAll int64
}

// say announces a touch of the card, with its number in the whole birth.
func (s *companyPrep) say(card, serial, what string) {
	s.touches++
	s.console.Err("touch %d of %d: touch the card %s, serial %s, when it blinks, %s", s.touches, s.touchesInAll,
		jsonset.EscapeExact(card), jsonset.EscapeExact(serial), what)
}

// stands is the look at the context and at the console before a change, a PIN or a touch.
func (s *companyPrep) stands() error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	if _, err := s.console.Transcript(); err != nil {
		return ownErr(err, "a line could not be shown")
	}
	return nil
}

// newCompanyPrep holds the plan of a company's birth, which r carries, to what the start of a run needs.
func newCompanyPrep(r *run, in CompanyPrepIn) (*companyPrep, error) {
	if r == nil || r.ctx == nil || r.console == nil || r.plan == nil || r.plan.CompanyBorn() == nil ||
		r.in.Writer == nil || r.in.Writer.FS == nil || isNilValue(in.Prompts) || in.Management == nil {
		return nil, ownf("the input of the start of a company's birth is not whole; %s and nothing was written", companyPrepNothing)
	}
	s := &companyPrep{run: r, input: in, birth: r.plan.CompanyBorn(), touchesInAll: r.plan.Touches}
	if a := r.plan.companyAdd(); a != nil {
		for _, k := range a.Signers {
			s.others = append(s.others, files.CompanyKeyPlan{Label: k.Label, Card: k.Card, Serial: k.CardSerial, Row: k.Row})
		}
	}
	for _, k := range s.birth.Keys {
		if err := checkCompanyNeeds(k); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// adds reports whether the run adds a root key to a root that is there. Such a run makes no pair in software: a company
// has one from its birth.
func (s *companyPrep) adds() bool { return s.plan.companyAdd() != nil }

var versionForm = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

// checkCompanyNeeds refuses a need of a card that the run does not hold the card to.
func checkCompanyNeeds(k files.CompanyKeyPlan) error {
	n, known := k.Needs, k.WantedNeeds()
	if n.PINTries < known.PINTries || n.PIN != known.PIN || !versionForm.MatchString(n.Firmware) || n.Row != known.Row ||
		n.ManagementKey != known.ManagementKey || n.OTP != known.OTP || n.PUK != known.PUK {
		return ownf("the plan asks something of a card that this program does not check; %s and nothing was written", companyPrepNothing)
	}
	return nil
}

// release wipes every secret of the start of the run. It is safe on a run that holds only some of them.
func (s *companyPrep) release() {
	clear(s.softPass)
	for i := range s.answers {
		s.answers[i].Wipe()
		clear(s.handOver[i])
		clear(s.passphrases[i])
		if p := s.proofs[i]; p != nil {
			clear(p.managementKey)
			clear(p.pin)
		}
	}
}

// openAnswers opens both answers in memory, each with its hand-over passphrase, and asks for the passphrase of the new sealed file of each card
// and, in a birth with backup recovery keys, for that of the pair in software.
func (s *companyPrep) openAnswers() error {
	for i := range s.birth.Keys {
		if err := s.openAnswer(i); err != nil {
			return err
		}
	}
	// the pair that is taken over is opened here: before any new passphrase, any card and any write
	if s.input.Taken != nil {
		if err := s.takePair(); err != nil {
			return err
		}
	}
	for i, k := range s.birth.Keys {
		pass, err := s.newSealedPassphrase(func(ctx context.Context) ([]byte, error) {
			pass, err := s.input.Prompts.NewPassphrase(ctx, k.Card)
			if err == nil && slices.ContainsFunc(s.handOver[:], func(h []byte) bool { return subtle.ConstantTimeCompare(pass, h) == 1 }) {
				clear(pass)
				return nil, software.RuleRefusal("it is the hand-over passphrase of an answer")
			}
			if err == nil && s.taken != nil && subtle.ConstantTimeCompare(pass, s.softPass) == 1 {
				clear(pass)
				return nil, software.RuleRefusal("it is the passphrase of your file of the pair in software")
			}
			return pass, err
		}, "so no sealed file was written and nothing was sent to a card")
		if err != nil {
			clear(pass)
			return err
		}
		s.passphrases[i] = pass
	}
	if companyRecovery(s.birth) && s.input.Taken == nil && !s.adds() {
		if err := s.softwarePassphrase(); err != nil {
			return err
		}
	}
	for _, h := range s.handOver {
		clear(h)
	}
	return nil
}

// readPlanned reads a file that the plan names, of at most max bytes, with the digest that the plan has.
func (s *companyPrep) readPlanned(ref files.FileRef, max int64) ([]byte, error) {
	name := jsonset.EscapeExact(ref.Path)
	data, err := fsx.ReadFileMax(s.in.Writer.FS, ref.Path, max)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, refused(ReasonPlanStale, "%s is not in the bundle, and the plan was made with it", name)
	case err != nil && !errors.Is(err, fsx.ErrTooLarge):
		return nil, fmt.Errorf("%s cannot be read, and nothing was written: %w", name, err)
	case err != nil || files.Digest(data) != ref.SHA256:
		return nil, refused(ReasonPlanStale, "%s is not the file that the plan was made with", name)
	}
	return data, nil
}

// openSealed holds the sealed file of the adoption of one card by this bundle to the plan, and opens it: its secrets stand
// in the place of those of an answer. The run seals them again as it does those of an answer. The passphrase of the file is
// no hand-over passphrase, so the new one may be the same.
func (s *companyPrep) openSealed(i int) error {
	k := s.birth.Keys[i]
	data, err := s.readPlanned(*k.Sealed, maxSealedAnswer)
	if err != nil {
		return err
	}
	name := jsonset.EscapeExact(k.Sealed.Path)
	from := sealedPassphraseSource{ask: s.input.Prompts.HandOverPassphrase}
	return s.askSealed(k.Sealed.Path, from, func(pass []byte) (bool, error) {
		var generation int64
		content, err := software.OpenPIVCardSecrets(pass, data, func(c *software.CardSecrets) error {
			if c.Card != k.Card || c.Serial != k.Serial {
				return errors.New("another card")
			}
			generation = int64(c.Generation)
			return nil
		})
		switch {
		case errors.Is(err, software.ErrWrongPassphrase), errors.Is(err, software.ErrPassphrase):
			return true, nil
		case err != nil:
			return false, refused(ReasonSealedWrong, "the file %s does not open as the sealed file of the root card %s", name, jsonset.EscapeExact(k.Card))
		}
		s.answers[i], s.generations[i] = content, generation
		return false, nil
	})
}

// openAnswer holds the request and the answer of one card to the plan, and opens the answer. For a card that this bundle
// adopted it opens the sealed file of that adoption.
func (s *companyPrep) openAnswer(i int) error {
	k := s.birth.Keys[i]
	if k.Sealed != nil {
		return s.openSealed(i)
	}
	if k.Request == nil || k.Answer == nil {
		return ownf("the plan names no secrets for the card %s; %s", jsonset.EscapeExact(k.Card), companyPrepNothing)
	}
	request, err := s.readPlanned(*k.Request, files.MaxCardSecretsRequestSize)
	if err != nil {
		return err
	}
	req, err := files.ReadCardSecretsRequest(companyRequestName+k.Card, request)
	if err != nil || req.Card != k.Card || req.Serial != k.Serial {
		return refused(ReasonRequestRefused, "%s is not the request for the secrets of the card %s of the plan", jsonset.EscapeExact(k.Request.Path),
			jsonset.EscapeExact(k.Card))
	}
	data, err := s.readPlanned(*k.Answer, maxSealedAnswer)
	if err != nil {
		return err
	}
	name := jsonset.EscapeExact(k.Answer.Path)
	from := sealedPassphraseSource{ask: s.input.Prompts.HandOverPassphrase}
	return s.askSealed(k.Answer.Path, from, func(pass []byte) (bool, error) {
		content, err := software.OpenCardSecretsAnswer(pass, data, k.Card, k.Serial, int(req.Generation))
		switch {
		case errors.Is(err, software.ErrWrongPassphrase), errors.Is(err, software.ErrPassphrase):
			return true, nil
		case errors.Is(err, software.ErrAnswerOtherCard):
			return false, refused(ReasonSealedWrong, "the answer %s holds the secrets of another card than %s", name, jsonset.EscapeExact(k.Card))
		case errors.Is(err, software.ErrAnswerOtherRequest):
			return false, refused(ReasonSealedWrong, "the answer %s was not made for this card file and generation", name)
		case err != nil:
			return false, refused(ReasonSealedWrong, "the file %s does not open as an answer with the secrets of a root card", name)
		}
		s.answers[i], s.generations[i], s.handOver[i] = content, req.Generation, slices.Clone(pass)
		return false, nil
	})
}

// serialOfCompanyCard is the serial number of the card of a key, as the two openers take it.
// nothing is as in [companyPrep.bringCard].
func serialOfCompanyCard(k files.CompanyKeyPlan, nothing string) (openpgpapp.Serial, uint32, error) {
	serial, err := openpgpapp.ParseSerial(k.Serial)
	n, numErr := strconv.ParseUint(k.Serial, 10, 32)
	if err != nil || numErr != nil {
		if nothing != "" {
			nothing = "; " + nothing
		}
		return serial, 0, ownErr(errors.Join(err, numErr), "the serial number of the card %s is not one of a card%s", jsonset.EscapeExact(k.Card), nothing)
	}
	return serial, uint32(n), nil
}

// bringCard returns when the card of the key i is there, with what its management application says. It asks for a swap only when the card was not
// found, maxPassphraseTries times at most, and opens no other card. nothing ends the words of a refusal before the attempt. It is empty after the
// attempt, when the words of such a refusal are not true any more.
func (s *companyPrep) bringCard(ctx context.Context, i int, nothing string) (mgmtapp.Info, error) {
	return s.bring(ctx, s.birth.Keys[i], nothing)
}

// bring is [companyPrep.bringCard] for the card of any key of the ceremony.
func (s *companyPrep) bring(ctx context.Context, k files.CompanyKeyPlan, nothing string) (mgmtapp.Info, error) {
	serial, _, err := serialOfCompanyCard(k, nothing)
	if err != nil {
		return mgmtapp.Info{}, err
	}
	name := jsonset.EscapeExact(k.Card)
	var info mgmtapp.Info
	err = s.waitForCards(ctx, "the swap of the root cards", nothing, func() (*cardsAway, error) {
		var err error
		if info, err = managementInfoOf(ctx, s.input.Management, serial); err == nil {
			return nil, nil
		}
		away, unread := cardIsAway(err)
		switch {
		case !away && nothing == "":
			return nil, ownErr(err, "the root card %s, serial %s, could not be read: %s", name, jsonset.EscapeExact(k.Serial), causeText(err))
		case !away:
			return nil, rootCardRefusal(name, k.Serial, err, nothing)
		}
		ask := CompanySwap{Card: k.Card, Serial: k.Serial}
		there := "no root card of this birth was found"
		if s.adds() {
			there = "no root card of this ceremony was found"
		}
		for _, other := range slices.Concat(s.birth.Keys, s.others) {
			if other.Serial != k.Serial && cardThere(ctx, s.input.Management, other.Serial) {
				ask.HeldCard, ask.HeldSerial = other.Card, other.Serial
				there = "the root card " + jsonset.EscapeExact(other.Card) + ", serial " + jsonset.EscapeExact(other.Serial) + ", is there"
				break
			}
		}
		if unread != nil {
			there += "; not every port could be read. " + unread.Ports
		}
		card := fmt.Sprintf("the root card %s, serial %s, ", name, jsonset.EscapeExact(k.Serial))
		return &cardsAway{wanted: card + "is wanted: " + there, gone: card + "was not found: " + there,
			ask: func() error { return s.input.Prompts.SwapCard(ctx, ask) }}, nil
	})
	return info, err
}

// prepareCard proves the card of the key i: everything that can refuse without a secret, then the management key, the PUK and the PIN, each sent
// once. It changes nothing on the card and leaves it closed.
func (s *companyPrep) prepareCard(i int) error {
	k := s.birth.Keys[i]
	name := jsonset.EscapeExact(k.Card)
	_, serial, err := serialOfCompanyCard(k, companyPrepNothing)
	if err != nil {
		return err
	}
	if s.answers[i] == nil {
		return ownf("the secrets of the card %s were not opened; %s", name, companyPrepNothing)
	}
	// a second proof would lose the secrets of the first one unwiped
	if s.proofs[i] != nil {
		return ownf("the root card %s is proven already; %s", name, companyPrepNothing)
	}
	info, err := s.bringCard(s.ctx, i, companyPrepNothing)
	if err != nil {
		return err
	}
	if otpOn(info) {
		return &BackendError{Msg: "the one-time password application (OTP) of the root card " + name +
			" is on, and the adoption of a root card switches it off; " + companyPrepNothing}
	}
	proof, err := s.proveSecrets(i, k, serial)
	if err != nil {
		return err
	}
	s.proofs[i] = proof
	if err := s.provePINOf(k, serial, proof); err != nil {
		s.proofs[i] = nil
		clear(proof.managementKey)
		clear(proof.pin)
		return err
	}
	s.console.Err("done: the root card %s is proven, and nothing was changed on it", name)
	return nil
}

// proveSecrets opens the card, holds it to what the plan needs and proves its management key, with a touch, and its PUK.
func (s *companyPrep) proveSecrets(i int, k files.CompanyKeyPlan, serial uint32) (*companyProof, error) {
	name := jsonset.EscapeExact(k.Card)
	open := s.input.Open
	if open == nil {
		open = defaultRootCard
	}
	var card RootCard
	if err := guardCard(func() (e error) { card, e = open(s.ctx, serial, int(k.Row)); return e }); err != nil {
		return nil, rootCardRefusal(name, k.Serial, err, companyPrepNothing)
	}
	if isNilValue(card) {
		return nil, ownf("the root card %s was not opened; %s", name, companyPrepNothing)
	}
	defer func() { _ = guardCard(card.Close) }()
	var st rootcard.State
	if err := guardCard(func() (e error) { st, e = card.Look(s.ctx); return e }); err != nil {
		if cancelled := s.ctx.Err(); cancelled != nil {
			return nil, cancelled
		}
		return nil, rootCardRefusal(name, k.Serial, err, companyPrepNothing)
	}
	if err := checkCompanyCard(k, serial, st); err != nil {
		return nil, err
	}

	puk, ok := s.answers[i].Secret(software.ApplicationPIV, software.SecretPUK)
	key, err := s.answers[i].ManagementKey()
	if !ok || err != nil {
		clear(key)
		from, _ := companySecretsSource(k)
		return nil, refused(ReasonSealedWrong, "%s of the card %s holds no PUK and management key", from, name)
	}
	proof := &companyProof{state: st, managementKey: key}
	kept := false
	defer func() {
		if !kept {
			clear(key)
		}
	}()

	// what the run skips is known only after both cards are read, so after a closed birth the total is a bound, as in the plan
	most := ""
	if slices.ContainsFunc(s.birth.Keys, func(k files.CompanyKeyPlan) bool { return k.HalfBorn != nil }) {
		most = "at most "
	}
	s.touches++
	s.tell.begin(LineCheckManagementKey, k.Card)
	s.console.Err("touch %d of %s%d: touch the root card %s, serial %s, when it blinks, to check its management key",
		s.touches, most, s.touchesInAll, name, jsonset.EscapeExact(k.Serial))
	if err := s.checkConsole(); err != nil {
		return nil, err
	}
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	s.tell.waits()
	if err := guardCard(func() error { return card.ProveManagementKey(s.ctx, key) }); err != nil {
		from, way := companySecretsSource(k)
		return nil, managementKeyRefusal(name, from, way, companyPrepNothing, err)
	}
	s.tell.touched()
	s.tell.done()
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	var state rootcard.PUKState
	err = guardCard(func() (e error) { state, e = card.ProvePUK(s.ctx, puk); return e })
	if err != nil || state != rootcard.PUKProven {
		from, way := companySecretsSource(k)
		return nil, companyPUKRefusal(name, k.Serial, from, way, state, err)
	}
	kept = true
	return proof, nil
}

// companySecretsSource names where the secrets of the card of a key came from, and what to do when the card does not have them.
func companySecretsSource(k files.CompanyKeyPlan) (source, wayOut string) {
	if k.Sealed != nil {
		return "the sealed file of its adoption", "look for the right file in a copy of the bundle"
	}
	return "the answer", "ask for a new answer from the bundle that adopted the card"
}

// checkCompanyCard holds what the card says of itself to what the plan needs: firmware, the tries of PIN and PUK, that none of PIN, PUK and
// management key is the factory value, and the four slots of the row.
func checkCompanyCard(k files.CompanyKeyPlan, serial uint32, st rootcard.State) error {
	name := jsonset.EscapeExact(k.Card)
	backend := func(reason, format string, args ...any) error {
		return &BackendError{Reasons: []string{reason}, Msg: fmt.Sprintf(format, args...) + "; " + companyPrepNothing}
	}
	var v openpgpapp.Firmware
	if st.Serial != serial {
		return refused(ReasonCardUnknown, "the card that was opened for %s is not the card of the plan", name)
	}
	if _, err := fmt.Sscanf(st.Firmware, "%d.%d.%d", &v.Major, &v.Minor, &v.Patch); err != nil || olderThan(v, k.Needs.Firmware) {
		return refused(ReasonFirmwareOld, "the firmware of the root card %s is older than %s", name, jsonset.EscapeExact(k.Needs.Firmware))
	}
	switch tries := int(k.Needs.PINTries); {
	case st.PIN.TriesLeft == 0:
		return pinLocked(name, companyPrepNothing)
	case st.PIN.TriesLeft < tries:
		return backend(ReasonPINTriesLow, "the root card %s does not have %d tries of its PIN left, and ritueel sends a PIN only then: "+
			"%s", name, tries, wayToPINTries(name, st.PIN.TriesLeft))
	case st.PUK.TriesLeft < tries:
		return backend(ReasonPINTriesLow, "the root card %s does not have %d tries of its PUK left, and ritueel sends a PUK only then: "+
			"use the PUK once with the maker's tool (ykman --device %d piv access change-puk, the PUK to itself), which gives the tries back", name, tries, serial)
	case st.PIN.Factory != rootcard.No:
		return backend(ReasonPINDefault, "the root card %s has the factory PIN, or does not say: set your own PIN with ykman first", name)
	case st.PUK.Factory != rootcard.No || st.ManagementKeyFactory != rootcard.No:
		return backend(ReasonPINDefault, "the root card %s has the factory PUK or management key, or does not say: a card of a bundle has none, so adopt the card first", name)
	}
	return checkCompanySlots(k, st)
}

// checkCompanySlots refuses a slot of the row that is not empty. The slot of a key that the plan lists as half-born may hold that key. Every slot
// of the row but the SSH one may hold the placeholder that a stopped birth left, also the recovery slot when the plan has no recovery key.
func checkCompanySlots(k files.CompanyKeyPlan, st rootcard.State) error {
	slots := files.RootCardSlots(k.Row)
	half := map[string]*files.HalfBornKey{}
	if h := k.HalfBorn; h != nil {
		half[slots[0]], half[slots[1]], half[slots[3]] = h.X509Root, h.OpenPGPPrimary, h.BackupRecovery
	}
	for n, slot := range slots {
		at := slices.IndexFunc(st.Slots, func(x rootcard.SlotState) bool { return x.Slot == slot })
		occupied := func(why string) error {
			return refused(ReasonSlotOccupied, "slot %s of the root card %s %s; %s", jsonset.EscapeExact(slot), jsonset.EscapeExact(k.Card), why, companyPrepNothing)
		}
		if at < 0 {
			return occupied("is not read, so it is not known to be empty")
		}
		x, h := st.Slots[at], half[slot]
		// slot 88, of the SSH key, is never written
		if x.Certificate == rootcard.OtherCertificate || x.Certificate == rootcard.Placeholder && n == 2 {
			return occupied("holds a certificate, so it is not empty")
		}
		switch {
		case x.Key == rootcard.No:
		case x.Key != rootcard.Yes || h == nil:
			return occupied("is not empty, or the card does not say that it is")
		case h.PublicKeySHA256 == "" && len(x.SPKI) == 0:
			return occupied("holds a key, and the card does not give its public key")
		case h.PublicKeySHA256 != "" && h.PublicKeySHA256 != digestHex(x.SPKI):
			return occupied("holds another key than the one that the stopped birth made")
		}
	}
	return nil
}

// companyPUKRefusal is the error of a PUK that the card did not take or was not given.
func companyPUKRefusal(name, serial, source, wayOut string, state rootcard.PUKState, err error) error {
	var refusal *rootcard.Error
	switch {
	case errors.As(err, &refusal) && (refusal.TryMayBeSpent || errors.Is(err, rootcard.ErrTriesLow)):
		left := "the card does not say how many tries are left"
		if refusal.TriesLeft >= 0 {
			left = "tries of its PUK left: " + strconv.Itoa(refusal.TriesLeft)
		}
		back := "a right use of the PUK with the maker's tool (ykman --device " + jsonset.EscapeExact(serial) +
			" piv access change-puk, the PUK to itself) gives the tries back"
		var reasons []string
		var said string
		switch {
		case state == rootcard.PUKRefused:
			reasons = []string{ReasonWrongPIN}
			said = "the root card " + name + " did not take the PUK of " + source + ", and one try of the PUK was used; " + left + "; " + back + "; " + wayOut
		case refusal.TryMayBeSpent:
			said = "the PUK of the root card " + name + " was not proven: a try of the PUK may have been used, and it is not known whether the card " +
				"has the PUK of " + source + "; " + left + "; " + back
		default:
			reasons = []string{ReasonPINTriesLow}
			said = "the PUK of " + source + " was not sent to the root card " + name + "; " + left + "; " + back
		}
		return &BackendError{Reasons: reasons, Msg: said + "; " + companyPrepNothing}
	case err == nil:
		return ownf("the root card %s did not say that it has the PUK; %s", name, companyPrepNothing)
	}
	return cardError(fmt.Errorf("the PUK of the root card %s was not proven: %w", name, err))
}

// provePINOf asks for the PIN of the card and gives it to the card once, for its signatures.
func (s *companyPrep) provePINOf(k files.CompanyKeyPlan, serial uint32, proof *companyProof) error {
	name := jsonset.EscapeExact(k.Card)
	pin, err := s.askRootPIN(s.ctx, name, func() ([]byte, error) { return s.input.Prompts.PIN(s.ctx, k.Card, k.Serial) }, s.console.Err, companyPrepNothing)
	if err != nil {
		return err
	}
	proof.pin = pin
	open := s.input.Sign
	if open == nil {
		open = defaultSignCard
	}
	var card MainKeySignCard
	if err := guardCard(func() (e error) { card, e = open(s.ctx, serial, int(k.Row)); return e }); err != nil {
		return rootCardRefusal(name, k.Serial, err, companyPrepNothing)
	}
	if isNilValue(card) {
		return ownf("the root card %s was not opened; %s", name, companyPrepNothing)
	}
	defer func() { _ = guardCard(card.Close) }()
	if err := s.ctx.Err(); err != nil {
		return err
	}
	if err := guardCard(func() error { return card.Unlock(s.ctx, proof.pin) }); err != nil {
		return rootPINRefusal(name, err, companyPrepNothing)
	}
	return nil
}

// sealCards seals the secrets of both cards again, under the new passphrase of each and the name of this ceremony, as the adoption writes them, and
// returns the references of the files. It seals nothing before both cards are proven. After an error s.sealed says which files stand or may
// stand, and step says where it failed.
func (s *companyPrep) sealCards() (refs []files.FileRef, step string, err error) {
	if slices.Contains(s.proofs[:len(s.birth.Keys)], nil) {
		return nil, StepSeal, ownf("every root card that gets keys is proven before a sealed file is written; %s", companyPrepNothing)
	}
	// the passphrases are wiped after their use, so a second sealing would be under empty bytes
	if len(s.sealed) != 0 {
		return nil, StepSeal, ownf("the sealed files of this run are written already; %s", companyPrepNothing)
	}
	for i, k := range s.birth.Keys {
		content := &software.CardSecrets{Card: k.Card, Serial: k.Serial, Generation: int(s.generations[i]), Ceremony: s.plan.Name}
		for _, x := range s.answers[i].Secrets {
			content.Secrets = append(content.Secrets, software.NewCardSecret(x.Application, x.Name, slices.Clone(x.Value())))
		}
		var w sealedWrite
		step, err = s.sealCardFile(s.passphrases[i], content, &w)
		content.Wipe()
		if w.path != "" && w.file != notWritten {
			s.sealed = append(s.sealed, companySealed{ref: files.FileRef{Path: w.path, SHA256: w.digest}, file: w.file, misnamed: w.misnamed})
		}
		if err != nil {
			return refs, step, err
		}
		clear(s.passphrases[i])
		refs = append(refs, files.FileRef{Path: w.path, SHA256: w.digest})
		s.console.Err("the PUK and management key of the root card %s are sealed in %s; the file was read back and opened",
			jsonset.EscapeExact(k.Card), jsonset.EscapeExact(w.path))
	}
	// the births use the copies in the proofs
	for _, a := range s.answers {
		a.Wipe()
	}
	return refs, "", nil
}
