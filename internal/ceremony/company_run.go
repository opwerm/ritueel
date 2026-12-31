package ceremony

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/handoff/evidence/attest"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/jws"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/recoverypair"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/rootlist"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/trustset"
)

// This file is the run of the birth of a company's root on two root cards. Up to the attempt it reads, asks and proves; from the attempt on it
// seals, makes the keys, signs, and writes the files outside the bundle first, then the bundle and the record. company_stop.go holds the words of a
// stop.

// mlkemNote says, in result.json and to the person, what no attestation covers.
const mlkemNote = "the ML-KEM-1024 half of each recovery pair was made in software, typed back from paper, and is not attested"

// StepCompanySign is the step of the signatures of a company's birth.
const StepCompanySign = "sign"

// CompanyPrompts is what the run of a company's birth asks a person at a terminal.
type CompanyPrompts interface {
	CompanyPrepPrompts
	CompanyKeysPrompts
	CompanyPaperPrompts
	// Deletes is as [MainKeyPrompts.Deletes].
	Deletes(ctx context.Context, keys []MainKeyHalfBorn) ([]byte, error)
}

// CompanyRunIn is what the run of a company's birth takes from outside the bundle.
type CompanyRunIn struct {
	// Prompts and Management are required. Management, Open, Sign and Birth are as in [CompanyPrepIn].
	Prompts    CompanyPrompts
	Management func(ctx context.Context, serial openpgpapp.Serial) (ManagementSession, error)
	Open       func(ctx context.Context, serial uint32, row int) (RootCard, error)
	Sign       func(ctx context.Context, serial uint32, row int) (MainKeySignCard, error)
	Birth      func(ctx context.Context, serial uint32, row int, purpose string) (CompanyBirthCard, error)
	// SignKey opens a card for the signatures of the key of one purpose; nil is package rootcard on the USB devices of the machine.
	SignKey func(ctx context.Context, serial uint32, row int, purpose string) (MainKeySignCard, error)
	// Old opens the card of a root key that the company has, for the key of one purpose, in a run that adds a root key; nil
	// is package rootcard on the USB devices of the machine.
	Old func(ctx context.Context, serial uint32, row int, purpose string) (RootSignCard, error)
	// RevocationDir is the folder for the files that never go into the bundle. It is required, exists, and lies outside the bundle and its work tree.
	RevocationDir string
	// SoftwareFile is the closed file of the pair in software that the birth takes over, and SoftwareName its name: both
	// are set in a plan that takes a pair over and in no other. The run reads the bytes and has no path to the file.
	SoftwareFile []byte
	SoftwareName string
}

// companyOutsideName is the name of a file of a company's birth that stays outside the bundle.
var companyOutsideName = regexp.MustCompile(`(?i)^([0-9a-f]{40}\.(compromised|superseded|retired|no-reason)\.asc|[0-9a-f]{64}\.removal\.jws)$`)

// companyRun is one run of a company's birth: what it holds and what it knows it did.
type companyRun struct {
	*run
	input   CompanyRunIn
	birth   *files.CompanyBirthPlan
	prep    *companyPrep
	outside outsideFolder

	// add is the plan of the root key that the run adds to a root that is there, due what the bundle asks for now, set the
	// newest trust set and old the cards of the keys in it. All are nil at the birth of a root. birth is then the new key
	// alone (company_add_run.go).
	add *files.CompanyAddPlan
	due *dueCompanyAdd
	set *dueCompanyRenewal
	old []*oldRootCard

	// seeds are the typed seeds of the papers by label, until the proof of each recovery key, and shown is true once a
	// paper was shown.
	seeds map[string][]byte
	shown bool

	// soft is the pair in software of a birth with backup recovery keys, and softState what the run knows of its file:
	// notWritten, writeTried or written.
	soft      *softwarePair
	softState int

	doomed *CompanyDoomed
	keys   *CompanyKeysMade
	made   *CompanyMade
	// bundle are the files of the bundle that were written, and roots what the result says of the keys.
	bundle []CompanyFile
	roots  []RootInfo
	// sign is the card that is open for signatures, and signing the index of the card that signed last, or -1.
	sign    MainKeySignCard
	signing int
	// current is the signature that was asked for and has no line yet.
	current *CompanySignature
	// lines are the lines of the journal of signatures, and signed their digests, by label, kind and reason.
	lines  [][]byte
	signed map[[3]string]string

	// attempt and record are notWritten, writeTried or written.
	attempt, record          int
	bundleTried, scriptTried bool
}

// runCompany is apply of the plan of a company's birth. Every fault from the attempt on is a [*StoppedError].
func (r *run) runCompany() (*Done, error) { return r.runCompanyKeys(kindCompany) }

// runCompanyKeys is apply of a plan that bears root keys of a company: its birth, or the adding of one key.
func (r *run) runCompanyKeys(kind planKind) (*Done, error) {
	s := &companyRun{run: r, signing: -1}
	defer s.release()
	if err := s.prepare(kind); err != nil {
		return nil, s.withSheets(err)
	}
	return s.attemptAndBear()
}

// sheetsWords says what to do with the sheets of a paper that was shown.
func (s *companyRun) sheetsWords() string {
	if s.add != nil {
		return sheetsDeadWords
	}
	return sheetsWords
}

// withSheets adds to an error before the attempt what to do with the sheets of a paper that was shown.
func (s *companyRun) withSheets(err error) error {
	if !s.shown {
		return err
	}
	msg := err.Error() + "; " + s.sheetsWords()
	var refusal *RefusedError
	var backend *BackendError
	switch {
	case errors.As(err, &refusal):
		return &RefusedError{Reasons: slices.Clone(refusal.Reasons), Msg: msg}
	case errors.As(err, &backend):
		return &BackendError{Reasons: slices.Clone(backend.Reasons), Msg: msg}
	}
	return ownErr(err, "%s", msg)
}

// release wipes every secret and closes what is open.
func (s *companyRun) release() {
	s.endSigning()
	if s.prep != nil {
		s.prep.release()
	}
	for _, o := range s.old {
		clear(o.secret)
	}
	for _, seed := range s.seeds {
		recoverypair.Wipe(seed)
	}
	s.outside.close()
}

// prepare is the run up to the attempt.
func (s *companyRun) prepare(kind planKind) error {
	if err := s.beginKind(kind); err != nil {
		return err
	}
	s.birth, s.add, s.input = s.plan.CompanyBorn(), s.plan.companyAdd(), s.in.Company
	if isNilValue(s.input.Prompts) || s.input.Management == nil || s.birth == nil {
		return ownf("the input of the run of a company's birth is not whole; nothing was written")
	}
	if err := s.checkPaperScreen(); err != nil {
		return err
	}
	if takes := s.plan.TakesSoftwarePair(); takes != (len(s.input.SoftwareFile) > 0) {
		if takes {
			return &UsageError{Msg: "this birth takes over a recovery pair in software: give its closed file; nothing was written"}
		}
		return &UsageError{Msg: "this birth takes over no recovery pair in software, so it takes no file of one; nothing was written"}
	}
	if err := s.judge(); err != nil {
		return err
	}
	if s.plan.TakesSoftwarePair() {
		// the label that the plan is confirmed with, from the ritueel.yaml that the plan binds by its digest
		label, err := plannedPairLabel(s.in.Writer.FS, s.plan)
		if err != nil {
			return err
		}
		s.plan.pairLabel = label
	}
	if s.in.Saved {
		if err := checkVersion(s.in.Env, s.plan); err != nil {
			return err
		}
	}
	// the creation time of the keys and every end come from the ceremony time, so the plan has an age
	if err := s.checkChangeClock(); err != nil {
		return err
	}
	folder, err := NewFolder(s.in.Writer, s.plan.Name)
	if err != nil {
		return err
	}
	s.folder = folder
	if s.in.Saved {
		if s.copies, err = folder.Adopt(s.plan.JSON); err != nil {
			return fmt.Errorf("the plan folder is not the folder that the plan describes, and nothing was written: %w", err)
		}
	} else {
		s.copies = slices.Clone(s.in.Wanted)
	}
	// each key has two revocation files and one removal authorisation, and a key of a certificate root the last alone
	s.outside = outsideFolder{name: companyOutsideName, files: (len(s.birth.RevocationReasons()) + 1) * len(s.birth.Keys)}
	switch {
	case s.plan.TakesSoftwarePair():
		// The folder holds the files of this birth and is copied to a second place, so the holder's file stays apart.
		s.outside.kept = files.SoftwarePairFile
		s.outside.keptWords = "the revocation folder holds " + files.SoftwarePairFile + ", and this birth writes no such file: " +
			"that folder is for the files of this birth only, and it is copied to a second place; " +
			"keep your file of the pair apart from it and give an empty folder"
	case companyRecovery(s.birth) && s.add == nil:
		s.outside.files++
		s.outside.kept = files.SoftwarePairFile
	}
	if err := s.outside.open(s.input.RevocationDir, s.in.BundleDir); err != nil {
		return err
	}
	if err := s.show(); err != nil {
		return err
	}
	s.limitShown = false // the words of a birth hold no accepted limit
	if err := s.confirm(); err != nil {
		return err
	}
	now, err := s.in.Env.now()
	if err != nil {
		return err
	}
	s.confirmed = timeText(now)
	if err := s.proveCards(); err != nil {
		return err
	}
	if s.doomed, err = s.confirmDeletes(); err != nil {
		return err
	}
	// the last thing before the writes: a wrong paper costs no key
	if err := s.makePapers(); err != nil {
		return err
	}
	if err := s.checkConsole(); err != nil {
		return err
	}
	if err := s.checkChangeClock(); err != nil {
		return err
	}
	if err := s.judge(); err != nil {
		return err
	}
	if err := s.writeFolder(); err != nil {
		return err
	}
	// the state once more, immediately before the attempt
	if err := s.judge(); err != nil {
		return s.planned(err)
	}
	// time has passed since the folder was tried
	return s.planned(s.outside.probe())
}

// judge judges the state of the bundle: the history holds, no attempt is open, the plan is what the bundle asks for now and the folder of a
// saved plan was not used.
func (s *companyRun) judge() error {
	fsys := s.in.Writer.FS
	insp, err := inspect(s.ctx, fsys)
	if err != nil {
		return err
	}
	if err := refuseWhileOpenBundle(fsys, insp.State); err != nil {
		return err
	}
	if s.add == nil {
		err = checkCompanyStale(s.ctx, fsys, s.in.Env, s.plan)
	} else if s.due, err = checkCompanyAddStale(s.ctx, fsys, s.in.Env, s.plan); err == nil {
		err = s.takeOld()
	}
	if err != nil {
		return err
	}
	if s.in.Saved {
		if err := refuseUsedPlan(fsys, s.plan.Name); err != nil {
			return err
		}
	}
	s.recordsBefore = insp.State.Records
	return nil
}

// proveCards opens both answers, proves both cards and asks for the delete of half-born keys. It changes nothing.
func (s *companyRun) proveCards() error {
	in := s.input
	var taken *TakenPair
	if s.plan.TakesSoftwarePair() {
		taken = &TakenPair{File: in.SoftwareFile, Name: in.SoftwareName, Label: s.plan.pairLabel}
	}
	prep, err := newCompanyPrep(s.run, CompanyPrepIn{Prompts: in.Prompts, Management: in.Management, Open: in.Open, Sign: in.Sign, Birth: in.Birth,
		Taken: taken})
	if err != nil {
		return err
	}
	s.prep = prep
	if err := s.proveOld(); err != nil {
		return err
	}
	if err := prep.openAnswers(); err != nil {
		return err
	}
	for i := range s.birth.Keys {
		if err := prep.prepareCard(i); err != nil {
			return err
		}
	}
	return nil
}

// confirmDeletes asks for the delete of the half-born keys of the plan, or returns nil for a plan without one.
func (s *companyRun) confirmDeletes() (*CompanyDoomed, error) {
	if !slices.ContainsFunc(s.birth.Keys, func(k files.CompanyKeyPlan) bool { return k.HalfBorn != nil }) {
		return nil, nil
	}
	fsys := s.in.Writer.FS
	insp, err := inspect(s.ctx, fsys)
	if err != nil {
		return nil, err
	}
	named, digests, err := personalstate.NamedKeys(fsys, insp.State)
	if err != nil {
		return nil, factsError(err)
	}
	return s.prep.confirmCompanyDeletes(named, digests, s.input.Prompts)
}

// attemptAndBear is the run from the attempt on.
func (s *companyRun) attemptAndBear() (*Done, error) {
	now, err := s.in.Env.now()
	if err == nil {
		err = s.ctx.Err()
	}
	if err != nil {
		return nil, s.stopCompany(StepAttempt, err)
	}
	s.started = timeText(now)
	trace, err := s.folder.Start(files.Attempt{Version: files.FormatVersion, Ceremony: s.plan.Name, PlanSHA256: s.plan.SHA256, StartedAt: s.started})
	if err != nil {
		if errors.Is(err, ErrAttemptExists) {
			return nil, s.withSheets(&RefusedError{
				Reasons: []string{ReasonPlanUsed},
				Msg: fmt.Sprintf("history/%s holds an attempt already, so another run of this plan was first; this run wrote no attempt and changed no card; look at the folder and at ritueel check history",
					jsonset.EscapeExact(s.plan.Name)),
			})
		}
		s.attempt = writeTried
		return nil, s.stopCompany(StepAttempt, err)
	}
	s.attempt = written
	if err := s.lookAgainSetup(); err != nil {
		return nil, s.stopCompany(StepLookAgain, err)
	}
	if _, step, err := s.prep.sealCards(); err != nil {
		return nil, s.stopCompany(step, err)
	}
	if step, err := s.makeAndSign(trace); err != nil {
		return nil, s.stopCompany(step, err)
	}
	// The revocations exist in memory only, so their files come before anything else can fail, and before a line is
	// printed: a closed pipe ends the process at a print.
	if err := s.outside.write(s.outsideFiles()); err != nil {
		return nil, s.stopCompany(StepRevocationFiles, err)
	}
	s.console.Err("wrote: %s, into the folder outside the bundle", companyOutsideWords(s.birth))
	if err := s.writeSoftwarePair(); err != nil {
		return nil, s.stopCompany(StepSoftwarePair, err)
	}
	if err := s.closeCompanyJournals(); err != nil {
		return nil, s.stopCompany(StepJournals, err)
	}
	bundle, record, err := s.bundleFiles()
	if err == nil {
		err = s.writeBundle(bundle)
	}
	if err != nil {
		return nil, s.stopCompany(StepArtifacts, err)
	}
	// the digests go into the transcript, so the record holds them too
	s.printOutsideDigests()
	tb, err := s.console.Transcript()
	if err == nil {
		err = s.ctx.Err()
	}
	if err == nil {
		s.scriptTried = true
		err = s.folder.WriteTranscript(tb)
	}
	if err != nil {
		return nil, s.stopCompany(StepTranscript, err)
	}
	// No line is printed from here to the write of the record.
	if err := s.lookBeforeRecord(); err != nil {
		return nil, s.stopCompany(StepLookAgain, err)
	}
	rb, err := s.writeRecord(record)
	if err != nil {
		return nil, s.stopCompany(StepRecord, err)
	}
	done, err := s.checkCompanyBirth(rb)
	if err != nil {
		return nil, s.stopCompany(StepCheck, err)
	}
	return done, nil
}

// makeAndSign makes the keys on both cards and the signatures with them. After an error step says where it was.
func (s *companyRun) makeAndSign(trace Trace) (string, error) {
	keys, err := s.prep.makeCompanyKeys(CompanyKeysIn{AttemptWritten: true, Env: s.in.Env, Trace: trace, Prompts: s.input.Prompts, Doomed: s.doomed, Seeds: s.seeds,
		About: func(a MainKeyAct) error {
			if err := s.prep.stands(); err != nil {
				return ownErr(err, "before the %s of the label %s was made: %s", companyKind(a.Purpose), jsonset.EscapeExact(a.Label), causeText(err))
			}
			return nil
		}})
	s.keys = keys
	if err != nil {
		step := StepCompanyInput
		var stop *CompanyKeysStopError
		if errors.As(err, &stop) {
			step, err = stop.Step, stop.Err
		}
		return step, err
	}
	serials := map[string]*big.Int{}
	for _, k := range s.birth.Keys {
		n, ok := new(big.Int).SetString(k.CertificateSerial, 16)
		if !ok {
			return StepCompanySign, ownf("the serial of the certificate %s of the plan is not a number", jsonset.EscapeExact(k.Label))
		}
		serials[k.Label] = n
	}
	s.signed = map[[3]string]string{}
	// [MakeCompany] says only which key was not opened, so the reason is kept here for the words of the stop
	var unopened error
	in := CompanyMakeIn{
		Name: s.birth.Name, Address: s.birth.ReleaseAddress, Test: s.birth.Test, CertificateOnly: s.birth.CertificateOnly, Time: s.plan.Time,
		Sequence: *s.plan.Plan.TrustSequence, LastRecordSHA256: s.plan.Plan.LastRecordSHA256,
		Serials: serials, Attested: keys.Attested(), Recovery: keys.Recovery(),
		Signer: func(ctx context.Context, key CompanyKey) (crypto.Signer, error) {
			signer, err := s.signer(ctx, key)
			unopened = err
			return signer, err
		},
		Before: func(x CompanySignature) error {
			if err := s.prep.stands(); err != nil {
				return err
			}
			s.current = &x
			return nil
		},
		After: func(x CompanySignature, sha string) error { return s.signatureLine(trace, x, sha) },
	}
	var made *CompanyMade
	if s.add == nil {
		in.Labels = companyLabels(s.birth)
		made, err = MakeCompany(s.ctx, in)
	} else {
		made, err = s.addKey(in)
	}
	s.endSigning()
	if unopened != nil {
		err = unopened
	}
	if err != nil {
		return StepCompanySign, err
	}
	// the card that signed last, when it is one that got keys
	if s.signing >= 0 {
		if err := s.checkSigned(s.ctx, s.signing); err != nil {
			return StepCompanySign, err
		}
	}
	// only from here on are the files written
	s.made = made
	return "", nil
}

// companyOutsideWords names what the signatures of a birth give for the folder outside the bundle.
func companyOutsideWords(b *files.CompanyBirthPlan) string {
	if b.CertificateOnly {
		return "the removal authorisations"
	}
	return "the revocation files and the removal authorisations"
}

// outsideFiles are the files that stay outside the bundle, or none before the signatures are all made.
func (s *companyRun) outsideFiles() []MainKeyFile {
	if s.made == nil {
		return nil
	}
	out := make([]MainKeyFile, len(s.made.Outside))
	for i, f := range s.made.Outside {
		out[i] = MainKeyFile(f)
	}
	return out
}

// key is the key of a purpose of a label that the run made and accepted, or nil.
func (s *companyRun) key(label, purpose string) *CompanyKeyMade {
	if s.keys == nil {
		return nil
	}
	at := slices.IndexFunc(s.keys.Keys, func(k CompanyKeyMade) bool { return k.Label == label && k.Purpose == purpose && k.Checked })
	if at < 0 {
		return nil
	}
	return &s.keys.Keys[at]
}

// endSigning closes the card that is open for signatures.
func (s *companyRun) endSigning() {
	if s.sign != nil {
		_ = guardCard(s.sign.Close)
		s.sign = nil
	}
}

// checkSigned holds the card of the key i, after its signatures, to the snapshot: the born keys are in their slots and every other slot is as it was.
func (s *companyRun) checkSigned(ctx context.Context, i int) error {
	k := s.birth.Keys[i]
	if _, err := s.prep.bringCard(ctx, i, ""); err != nil {
		return err
	}
	st, err := s.prep.lookAt(i, port.PurposeX509Root)
	if err != nil {
		return err
	}
	var except []string
	for _, h := range companyHalfBorn(k) {
		except = append(except, h.target.Slot)
	}
	for _, m := range s.keys.Keys {
		if m.Serial != k.Serial {
			continue
		}
		except = append(except, m.Slot)
		at := slices.IndexFunc(st.Slots, func(x rootcard.SlotState) bool { return x.Slot == m.Slot })
		if at < 0 || !bytes.Equal(st.Slots[at].SPKI, m.SPKI) {
			return ownf("slot %s of the root card %s, serial %s, does not hold the key that was made in it",
				jsonset.EscapeExact(m.Slot), jsonset.EscapeExact(k.Card), jsonset.EscapeExact(k.Serial))
		}
	}
	if slot := changedSlot(s.prep.proofs[i].state.Slots, st.Slots, except); slot != "" {
		return ownf("slot %s of the root card %s, serial %s, changed during the signatures",
			jsonset.EscapeExact(slot), jsonset.EscapeExact(k.Card), jsonset.EscapeExact(k.Serial))
	}
	return nil
}

// signer is [CompanyMakeIn.Signer]: the card of the label is brought, opened for the key and given its PIN once.
func (s *companyRun) signer(ctx context.Context, key CompanyKey) (crypto.Signer, error) {
	if o := s.oldCard(key.Label); o != nil {
		return s.oldSigner(ctx, o, key.Purpose)
	}
	i := slices.IndexFunc(s.birth.Keys, func(k files.CompanyKeyPlan) bool { return k.Label == key.Label })
	made := s.key(key.Label, key.Purpose)
	if i < 0 || made == nil {
		return nil, ownf("there is no made key %s of the label %s", jsonset.EscapeExact(key.Purpose), jsonset.EscapeExact(key.Label))
	}
	s.endSigning()
	if s.signing >= 0 && s.signing != i {
		if err := s.checkSigned(ctx, s.signing); err != nil {
			return nil, err
		}
	}
	if _, err := s.prep.bringCard(ctx, i, ""); err != nil {
		return nil, err
	}
	s.signing = i
	k := s.birth.Keys[i]
	name := jsonset.EscapeExact(k.Card)
	_, serial, err := serialOfCompanyCard(k, "")
	if err != nil {
		return nil, err
	}
	open := s.input.SignKey
	if open == nil {
		open = func(ctx context.Context, serial uint32, row int, purpose string) (MainKeySignCard, error) {
			c, err := rootcard.Open(ctx, rootcard.Options{Serial: serial, Row: row, Purpose: purpose, Job: rootcard.JobSign})
			if err != nil {
				return nil, err // not c: a nil *Card in an interface is not nil
			}
			return c, nil
		}
	}
	if err := s.prep.stands(); err != nil {
		return nil, err
	}
	var card MainKeySignCard
	if err := guardCard(func() (e error) { card, e = open(ctx, serial, int(k.Row), key.Purpose); return e }); err != nil {
		return nil, ownErr(err, "the root card %s, serial %s, did not open for its signatures: %s", name, jsonset.EscapeExact(k.Serial), causeText(err))
	}
	if isNilValue(card) {
		return nil, ownf("the root card %s did not open for its signatures", name)
	}
	s.sign = card
	if err := s.prep.stands(); err != nil {
		return nil, err
	}
	if err := guardCard(func() error { return card.Unlock(ctx, s.prep.proofs[i].pin) }); err != nil {
		var refusal *rootcard.Error
		spent := ""
		if errors.As(err, &refusal) && refusal.TryMayBeSpent {
			spent = ", and a try of the PIN may have been used"
		}
		return nil, ownErr(err, "the root card %s did not take its PIN%s: %s", name, spent, causeText(err))
	}
	var signer crypto.Signer
	err = guardCard(func() (e error) {
		signer, e = card.Signer(ctx, made.SPKI, func() { s.sayTouch(k) })
		return e
	})
	if err != nil {
		return nil, ownErr(err, "the root card %s gave no signer for its %s: %s", name, companyKind(key.Purpose), causeText(err))
	}
	return signer, nil
}

// sayTouch says which card waits for the touch of a signature, what for, and the number of the touch.
func (s *companyRun) sayTouch(k files.CompanyKeyPlan) {
	what := "for a signature"
	if x := s.current; x != nil {
		kind := jsonset.EscapeExact(x.Kind)
		// the two revocations of a key differ only by their reason
		if x.Reason != "" {
			kind += " (" + jsonset.EscapeExact(x.Reason) + ")"
		}
		what = fmt.Sprintf("for signature %d: %s by the key %s", x.N, kind, jsonset.EscapeExact(x.Label))
	}
	s.tell.sign()
	s.prep.say(k.Card, k.Serial, what)
	s.tell.waits()
}

// signatureLine writes the line of a signature that was made.
func (s *companyRun) signatureLine(trace Trace, x CompanySignature, sha string) error {
	s.tell.touched()
	made := s.key(x.Label, x.Purpose)
	at, err := s.in.Env.now()
	if err != nil {
		return err
	}
	var pin, fingerprint string
	switch o := s.oldCard(x.Label); {
	case o != nil:
		pin, fingerprint = o.pin, o.fingerprint
	case made != nil:
		pin, fingerprint = made.Pin, made.Fingerprint
	default:
		return ownf("signature %d is of no made key", x.N)
	}
	key := pin
	if x.Purpose == port.PurposeOpenPGPPrimary {
		key = fingerprint
	}
	raw, err := (&files.SignatureLine{At: timeText(at), N: int64(x.N), Kind: x.Kind, Key: key, SignatureSHA256: sha}).Canonical()
	if err == nil {
		err = trace.Signatures().Append(raw)
	}
	if err != nil {
		return ownErr(err, "the line of signature %d was not written: %v", x.N, err)
	}
	s.lines = append(s.lines, raw)
	s.signed[[3]string{x.Label, x.Kind, x.Reason}] = sha
	s.current = nil
	s.tell.counted()
	s.tell.full()
	return nil
}

// closeCompanyJournals closes the two journals and holds what reads back to the lines that were written.
func (s *companyRun) closeCompanyJournals() error {
	if err := s.prep.stands(); err != nil {
		return err
	}
	if err := s.folder.End(); err != nil {
		return err
	}
	for _, j := range []struct {
		name string
		want [][]byte
	}{{files.BirthsFile, s.keys.Births.Lines}, {files.SignaturesFile, s.lines}} {
		lines, partial, err := fsx.ReadJournal(s.in.Writer.FS, historyDir+"/"+s.plan.Name+"/"+j.name)
		if err != nil {
			return err
		}
		if len(partial) != 0 || !slices.EqualFunc(lines, j.want, bytes.Equal) {
			return ownf("%s is not what was written", j.name)
		}
	}
	return nil
}

// companyArtifacts is what the record says of the files of a birth.
type companyArtifacts struct {
	revocations []files.RevocationEntry
	roots       []RootInfo
}

// companyBundled sees the run that puts its bundle together. A test keeps the run.
var companyBundled = func(*companyRun) {}

// bundleFiles puts together the files of the bundle, in path order, so that roots/ comes before trust/: what the signing made, and the root.json and
// the attestation files of each label. Each root.json is held to the list of files, and the signatures of the primaries, the certificates, the
// removal authorisations and the root list to the journal.
func (s *companyRun) bundleFiles() ([]CompanyFile, companyArtifacts, error) {
	companyBundled(s)
	var out companyArtifacts
	bundle := slices.Clone(s.made.Files)
	var roots []*files.RootJSON
	for _, k := range s.birth.Keys {
		x, p, r := s.key(k.Label, port.PurposeX509Root), s.key(k.Label, port.PurposeOpenPGPPrimary), s.key(k.Label, port.PurposeBackupRecovery)
		// the plan says which keys there are, and a run that made another one is wrong
		if x == nil || (p == nil) != s.birth.CertificateOnly {
			return nil, out, ownf("the keys of the label %s are not whole", jsonset.EscapeExact(k.Label))
		}
		removal := s.outsideData(x.Pin + ".removal.jws")
		if removal == nil {
			return nil, out, ownf("there is no removal authorisation of the key %s", jsonset.EscapeExact(k.Label))
		}
		_, serial, err := serialOfCompanyCard(k, "")
		if err != nil {
			return nil, out, err
		}
		root := &files.RootJSON{Label: k.Label, Store: files.StorePIV, Test: s.birth.Test, CreatedAt: timeText(s.plan.Time),
			X509SPKISHA256: x.Pin, RemovalSHA256: digestHex(removal), CertificateOnly: s.birth.CertificateOnly,
			StoreRef: &files.StoreRef{Serial: strconv.FormatUint(uint64(serial), 10), Row: k.Row}}
		if s.add != nil {
			root.VouchedBy = s.add.VouchedBy
			if root.Vouches, err = s.vouchesMade(); err != nil {
				return nil, out, err
			}
		}
		root.Version = root.LowestVersion()
		keys := []*CompanyKeyMade{x}
		if p != nil {
			root.OpenPGPFingerprint, root.OpenPGPCreated, root.Revocations = p.Fingerprint, timeText(s.plan.Time), map[string]string{}
			for _, reason := range companyReasons {
				sha := s.signed[[3]string{k.Label, kindPrimaryRevocation, reason}]
				root.Revocations[reason] = sha
				out.revocations = append(out.revocations, files.RevocationEntry{Label: k.Label, Reason: reason, SHA256: sha})
			}
			keys = append(keys, p)
		}
		out.revocations = append(out.revocations, files.RevocationEntry{Label: k.Label, Reason: files.ReasonRootRemoval, SHA256: digestHex(removal)})
		data, err := root.Canonical()
		if err != nil {
			return nil, out, ownErr(err, "the root.json of %s was not made", jsonset.EscapeExact(k.Label))
		}
		roots = append(roots, root)
		out.roots = append(out.roots, RootInfo{Label: k.Label, Store: files.StorePIV, Test: s.birth.Test, X509SPKISHA256: x.Pin,
			NotAfter: s.birth.Ends, OpenPGPFingerprint: root.OpenPGPFingerprint})
		bundle = append(bundle, CompanyFile{Path: rootsDir + "/" + k.Label + "/" + files.RootJSONFile, Data: data})
		if r != nil {
			keys = append(keys, r)
			if err := checkPairFile(s.made.Files, k.Label, r); err != nil {
				return nil, out, err
			}
			bundle = append(bundle, CompanyFile{Path: files.RecoveryPairPath(k.Label), Data: slices.Clone(r.Pair)})
		}
		attestation, err := s.attestationFiles(root, keys)
		if err != nil {
			return nil, out, err
		}
		bundle = append(bundle, attestation...)
	}
	if s.soft != nil {
		bundle = append(bundle, CompanyFile{Path: s.birth.SoftwarePairPath(), Data: slices.Clone(s.soft.record)})
	}
	slices.SortFunc(bundle, func(a, b CompanyFile) int { return strings.Compare(a.Path, b.Path) })
	var refs []files.FileRef
	for _, f := range bundle {
		refs = append(refs, files.FileRef{Path: f.Path, SHA256: files.Digest(f.Data)})
	}
	for _, root := range roots {
		if err := files.CheckCompanyArtifacts(root, refs); err != nil {
			return nil, out, ownErr(err, "the files of the birth are not whole")
		}
	}
	if err := s.checkDigests(bundle); err != nil {
		return nil, out, err
	}
	return bundle, out, nil
}

// checkPairFile holds the public halves of a recovery key to the key that was attested and proven, and to its public
// file among those that the signing made.
func checkPairFile(made []CompanyFile, label string, r *CompanyKeyMade) error {
	bad := func(err error) error {
		return ownErr(err, "the two files of the recovery key of %s are not of its attested key", jsonset.EscapeExact(label))
	}
	at := slices.IndexFunc(made, func(f CompanyFile) bool { return f.Path == recoveryPath(label) })
	if at < 0 {
		return ownf("the files of the recovery key of %s are not whole: there is no public file", jsonset.EscapeExact(label))
	}
	pair, err := recoverypair.ParsePair(r.Pair)
	if err != nil {
		return bad(err)
	}
	spki, err := rootcard.ReadRecoveryPublicKey(made[at].Data)
	if err != nil || !bytes.Equal(spki, r.SPKI) {
		return bad(err)
	}
	point, err := recoveryPoint(spki)
	if err != nil || !bytes.Equal(point.Bytes(), pair.P384) {
		return bad(err)
	}
	return nil
}

// recoveryPoint is the P-384 key of a DER SubjectPublicKeyInfo, as the pair takes it.
func recoveryPoint(spki []byte) (*ecdh.PublicKey, error) {
	parsed, err := x509.ParsePKIXPublicKey(spki)
	pub, ok := parsed.(*ecdsa.PublicKey)
	if err != nil || !ok || pub.Curve != elliptic.P384() {
		return nil, errors.New("not a P-384 key")
	}
	return pub.ECDH()
}

// outsideData is the file of the name that stays outside the bundle, or nil.
func (s *companyRun) outsideData(name string) []byte { return s.made.outsideData(name) }

func (m *CompanyMade) outsideData(name string) []byte {
	for _, f := range m.Outside {
		if f.Path == name {
			return f.Data
		}
	}
	return nil
}

// attestationFiles are the certificates of the slots of the keys of one label, that of the card, and result.json.
func (s *companyRun) attestationFiles(root *files.RootJSON, keys []*CompanyKeyMade) ([]CompanyFile, error) {
	recovery := keys[len(keys)-1].Purpose == port.PurposeBackupRecovery
	paths := files.CompanyAttestationPaths(root, recovery)
	if len(paths) != len(keys)+2 {
		return nil, ownf("the attestation files of the key %s have no paths", jsonset.EscapeExact(root.Label))
	}
	first := keys[0].Evidence
	if first == nil {
		return nil, ownf("the attestation of the key %s was not read", jsonset.EscapeExact(root.Label))
	}
	result := bornResult{Version: files.FormatVersion, Store: files.StorePIV, Serial: first.Serial, Firmware: first.Firmware,
		FormFactor: first.Details[attest.DetailFormFactor], CheckedAt: timeText(s.plan.Time)}
	result.AttestationBundle.Version = first.Details[attest.DetailBundleVersion]
	result.AttestationBundle.SHA256 = first.Details[attest.DetailBundleSHA256]
	certificate := func(der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}) }
	if recovery {
		result.RecoveryMLKEM1024 = mlkemNote
	}
	var out []CompanyFile
	for n, k := range keys {
		cert, err := x509.ParseCertificate(k.Attestation)
		if err != nil {
			return nil, ownErr(err, "the attestation of the key %s does not read", jsonset.EscapeExact(root.Label))
		}
		if spki, err := x509.MarshalPKIXPublicKey(cert.PublicKey); err != nil || digestHex(spki) != k.Pin || k.Evidence == nil ||
			!bytes.Equal(k.Signer, keys[0].Signer) {
			return nil, ownf("the attestation of the %s of the label %s is not of its key and its card", companyKind(k.Purpose), jsonset.EscapeExact(root.Label))
		}
		out = append(out, CompanyFile{Path: paths[n], Data: certificate(k.Attestation)})
		result.Keys = append(result.Keys, bornResultKey{Purpose: k.Purpose, Row: root.StoreRef.Row, Slot: k.Slot, PublicKeySHA256: k.Pin,
			PINPolicy: string(k.Evidence.PINPolicy), TouchPolicy: k.Evidence.TouchPolicy})
	}
	data, err := canonjson.Marshal(&result)
	if err != nil {
		return nil, ownErr(err, "result.json of the key %s was not made", jsonset.EscapeExact(root.Label))
	}
	return append(out, CompanyFile{Path: paths[len(keys)], Data: certificate(keys[0].Signer)}, CompanyFile{Path: paths[len(keys)+1], Data: data}), nil
}

// packetDigests are the digests of the packets of a keyring that [shortPackets] takes, each packet whole with its header.
func packetDigests(keyring []byte) (out []string) {
	for len(keyring) > 0 {
		n := 1
		for ; n < len(keyring); n++ {
			if tags, ok := shortPackets(keyring[:n]); ok && len(tags) == 1 {
				break
			}
		}
		out, keyring = append(out, digestHex(keyring[:n])), keyring[n:]
	}
	return out
}

// checkDigests holds the signatures that stand in the files to the digests of the journal: each self-signature of a primary, each root
// certificate, each removal authorisation and the root list.
func (s *companyRun) checkDigests(bundle []CompanyFile) error {
	var born []string // the two keys of a birth, or the one key that is added
	pins := map[string]string{}
	for _, k := range s.birth.Keys {
		born = append(born, k.Label)
		pins[k.Label] = s.key(k.Label, port.PurposeX509Root).Pin
	}
	return checkMadeDigests(s.made, bundle, born, s.listLabels(), s.birth.CertificateOnly, pins, s.signed)
}

// checkMadeDigests is [companyRun.checkDigests] for the keys of the labels that were born, and for the root list, which the
// keys of listers signed. pins are the pins of the X.509 keys of those that were born, and signed the digests of the journal,
// by label, kind and reason.
func checkMadeDigests(made *CompanyMade, bundle []CompanyFile, labels, listers []string, certificateOnly bool, pins map[string]string, signed map[[3]string]string) error {
	file := func(name string) []byte {
		at := slices.IndexFunc(bundle, func(f CompanyFile) bool { return f.Path == made.SetDir+"/"+name })
		if at < 0 {
			return nil
		}
		return bundle[at].Data
	}
	certs := map[string][]byte{}
	for rest := file(trustset.CABundleFile); ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return ownErr(err, "a certificate of the trust set does not read")
		}
		certs[digestHex(cert.RawSubjectPublicKeyInfo)] = cert.Signature
	}
	packets := packetDigests(file(trustset.KeyringFile))
	for _, l := range labels {
		if !certificateOnly && !slices.Contains(packets, signed[[3]string{l, kindPrimarySelf, ""}]) {
			return ownf("the self-signature of the primary of %s is not the one that the journal names", jsonset.EscapeExact(l))
		}
		if sig := certs[pins[l]]; sig == nil || digestHex(sig) != signed[[3]string{l, kindRootCertificate, ""}] {
			return ownf("the certificate of %s is not the one that the journal names", jsonset.EscapeExact(l))
		}
		text := string(made.outsideData(pins[l] + ".removal.jws"))
		sig, err := base64.RawURLEncoding.DecodeString(text[strings.LastIndexByte(text, '.')+1:])
		if err != nil || digestHex(sig) != signed[[3]string{l, kindRootRemoval, ""}] {
			return ownf("the removal authorisation of %s is not the one that the journal names", jsonset.EscapeExact(l))
		}
	}
	list, err := jws.ParseGeneral(file(trustset.RootListJWSFile), rootlist.ListTyp)
	if err != nil || len(list.Signatures) != len(listers) {
		return ownf("the root list is not signed as the journal says")
	}
	for _, l := range listers {
		sha := signed[[3]string{l, kindRootList, ""}]
		if !slices.ContainsFunc(list.Signatures, func(x jws.Signature) bool { return digestHex(x.Sig) == sha }) {
			return ownf("the root list is not signed as the journal says")
		}
	}
	return nil
}

// writeBundle writes the files of the bundle and reads each one back.
func (s *companyRun) writeBundle(bundle []CompanyFile) error {
	if err := s.prep.stands(); err != nil {
		return err
	}
	keys := "both keys"
	if s.add != nil {
		keys = "the new key"
	}
	s.console.Err("writes: the root.json and the attestation files of %s, the recovery files, and the trust set %s", keys, s.made.SetDir)
	for _, f := range bundle {
		if err := s.prep.stands(); err != nil {
			return err
		}
		s.bundleTried = true
		elems := strings.Split(f.Path, "/")
		for i := 1; i < len(elems); i++ {
			if err := s.ensureDir(strings.Join(elems[:i], "/")); err != nil {
				return err
			}
		}
		if err := s.in.Writer.WriteFile(f.Path, f.Data, fileMode); err != nil {
			return err
		}
		if err := s.verify(f.Path, f.Data); err != nil {
			return err
		}
	}
	s.bundle = bundle
	return nil
}

// printOutsideDigests prints the SHA-256 of each file outside the bundle, as sha256sum prints it.
func (s *companyRun) printOutsideDigests() {
	s.console.Err("the SHA-256 of each file in the folder outside the bundle, as sha256sum prints it:")
	for _, f := range s.made.Outside {
		s.console.Err("  %s  %s", digestHex(f.Data), f.Path)
	}
	if s.softState == written {
		s.console.Err("  %s  %s", digestHex(s.soft.sealed), files.SoftwarePairFile)
	}
}

// writeRecord writes the ceremony record, last.
func (s *companyRun) writeRecord(a companyArtifacts) ([]byte, error) {
	s.roots = a.roots
	now, err := s.in.Env.now()
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, f := range s.bundle {
		paths = append(paths, f.Path)
	}
	for _, f := range s.prep.sealed {
		paths = append(paths, f.ref.Path)
	}
	s.record = writeTried
	rb, err := s.folder.Record(RecordIn{
		Command:          files.CommandApply,
		Outcome:          files.OutcomeCompleted,
		PrevRecordSHA256: s.plan.Plan.LastRecordSHA256,
		StartedAt:        s.started,
		FinishedAt:       timeText(now),
		Confirmation:     &files.Confirmation{By: s.in.Confirm.by(), At: s.confirmed},
		RanOn:            RanOnWorkstation,
		LimitShown:       s.limitShown,
		Artifacts:        paths,
		Revocations:      a.revocations,
	})
	if err != nil {
		return nil, err
	}
	s.record = written
	return rb, nil
}

// checkCompanyBirth reads the record again and runs the check of the history, which must be clean, one record longer and end at the new record.
// Then it says what exists.
func (s *companyRun) checkCompanyBirth(rb []byte) (*Done, error) {
	fsys := s.in.Writer.FS
	recPath := historyDir + "/" + s.plan.Name + "/" + files.RecordFile
	disk, err := fsx.ReadFile(fsys, recPath)
	if err != nil || !bytes.Equal(disk, rb) {
		return nil, ownErr(err, "record.json on disk is not what was written")
	}
	rec, err := files.ReadRecord(disk)
	if err != nil {
		return nil, ownErr(err, "the record is refused by its reader")
	}
	rep, err := history.Check(context.WithoutCancel(s.ctx), fsys)
	if err != nil {
		return nil, ownErr(err, "the history check could not run on the bundle that was written")
	}
	if !rep.Clean() || rep.Records != s.recordsBefore+1 || len(rep.Ends) != 1 || rep.Ends[0] != files.Digest(rb) {
		return nil, ownf("the ceremony wrote a bundle that its own check refuses: run ritueel check history")
	}
	done := &Done{
		Ceremony:      s.plan.Name,
		RecordPath:    recPath,
		RecordSHA256:  files.Digest(disk),
		Artifacts:     slices.Clone(rec.Artifacts),
		TrustSequence: rec.TrustSequence,
		TrustSet:      s.made.SetDir,
		End:           rep.Ends[0],
		Records:       rep.Records,
		EndLine:       rep.EndLine(),
		Roots:         s.roots,
		NextSteps: []NextStep{
			{Code: stepNextCommit, Text: keepBundleWords},
			{Code: "copy-revocations", Text: "make a second copy of the revocation files and removal authorisations and compare the SHA-256 of both copies with the lines above (sha256sum)"},
		},
	}
	if s.birth.CertificateOnly {
		done.NextSteps[1].Text = "make a second copy of the removal authorisations and compare the SHA-256 of both copies with the lines above (sha256sum)"
	}
	if s.add != nil {
		done.NextSteps = append(done.NextSteps, NextStep{Code: "publish", Text: s.publishAddedWords()})
	}
	s.summary(done, rep)
	return done, nil
}

// summary says what exists now, what to do with the files outside the bundle and what comes next.
func (s *companyRun) summary(done *Done, rep *history.Report) {
	esc := jsonset.EscapeExact
	for _, f := range rep.Notices() {
		s.console.Err("check history notice: %s", f.Line())
	}
	s.console.Err("ceremony %s is recorded: %s, digest %s", done.Ceremony, done.RecordPath, done.RecordSHA256)
	for _, r := range done.Roots {
		fingerprint := "fingerprint " + r.OpenPGPFingerprint + ", "
		if s.birth.CertificateOnly {
			fingerprint = ""
		}
		s.console.Err("root key %s: %spin %s; its certificate ends %s", esc(r.Label), fingerprint, r.X509SPKISHA256, r.NotAfter)
	}
	s.console.Err("the trust set is %s; its root list expires %s; nothing was published", done.TrustSet, timeText(addMonthsClamped(s.plan.Time, listExpiryMonths)))
	s.printOutsideDigests()
	s.console.Err("make a second copy of the folder outside the bundle now, and keep the two copies apart, and apart from the cards")
	if companyRecovery(s.birth) {
		s.console.Err("take one copy of each paper to each of the two places where the cards are kept")
		switch {
		case s.add != nil: // a company has its pair in software from its birth, and this run neither made nor read one
		case s.birth.TakesSoftwarePair():
			s.console.Err("the backup recovery pair in software with the label %s was taken over: this run wrote no file of it; "+
				"keep your file and its passphrase as before", s.plan.pairLabel)
		default:
			s.console.Err("%s is the backup recovery pair in software: keep it as the guide says, and its passphrase on paper, "+
				"never in the password manager that holds the file", files.SoftwarePairFile)
		}
		s.console.Err("%s: %s", "a backup recovery key is its card and its paper", mlkemNote)
	}
	s.console.Err("check both copies with sha256sum against these lines, which transcript.txt of this ceremony holds too")
	if !s.birth.CertificateOnly {
		s.console.Err("do not read them with gpg --import: that marks a key as revoked in your own keyring")
	}
	s.console.Err("whoever has these files cannot sign with them, but can end a key or remove it from the list")
	keep := "keep the folder of --revocation-dir: it holds the first copy of these files"
	switch {
	case s.birth.Keys[0].Sealed != nil:
	case s.add != nil:
		keep += "; delete the answer file with card secrets by hand"
	default:
		keep += "; delete the two answer files with card secrets by hand"
	}
	s.console.Err("%s", keep)
	if s.add != nil {
		s.console.Err("%s", s.publishAddedWords())
	}
	s.console.Err("next: %s", keepBundleWords)
	s.console.Out("%s", done.EndLine)
}
