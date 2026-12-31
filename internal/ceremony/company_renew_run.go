package ceremony

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cloudkms"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/trustset"
)

// This file is the run of the yearly renewal of a company's root on one root card. Up to the attempt it reads, asks and proves; from the attempt on it
// makes the signatures of its plan, each with one touch, and writes the next trust set and the record. It makes no key and changes nothing on a card. The other root
// card is not used: a card is opened by its serial number, so a second card that is plugged in is left alone. A root in the cloud key service has no
// card, no PIN and no touch: cloud_renew.go has what is its own.

// CompanyRenewalRunIn is what the run of a renewal of a company's root takes from outside the bundle.
type CompanyRenewalRunIn struct {
	// Prompts is required for a root on cards: the PIN of the card is asked for once.
	Prompts RootSignerPrompts
	// Open opens the card for the key of one purpose; nil is package rootcard on the USB devices of the machine.
	Open func(ctx context.Context, serial uint32, row int, purpose string) (RootSignCard, error)
}

// companyRenewNothing is what a refusal before the attempt left untouched.
const companyRenewNothing = "no key is made and nothing on a card changes, and nothing was written"

// left is what a refusal of the card leaves untouched: from the attempt on, files of the ceremony stand.
func (s *companyRenewRun) left() string {
	if s.attempt == notWritten {
		return companyRenewNothing
	}
	return "no key is made and nothing on a card changes"
}

// companyRenewRun is one run of a renewal of a company's root.
type companyRenewRun struct {
	*run
	// kind is the kind of its plan, and what the word for such a ceremony.
	kind   planKind
	what   string
	input  CompanyRenewalRunIn
	due    *dueCompanyRenewal
	serial uint32
	// sign is the intermediate that the key signs too, or nil, and answerTried is true once a file of its answer was tried.
	sign        *plannedIntermediate
	answerTried bool
	// spki are the public keys of the card by purpose, and digests what each signature of the plan hashes, by kind.
	spki    map[string][]byte
	digests map[string][]byte

	// cloud are the reports of the checks of the keys in the cloud key service by purpose, ceremony the session that made them, and openKey the key that
	// is open for a signature, or nil. All are nil for a root on cards.
	cloud    map[string]*cloudkms.Report
	ceremony *cloudkms.Ceremony
	openKey  *cloudkms.Key

	pin  []byte
	card RootSignCard // the open card, or nil
	// current is the signature that was announced and has no line yet.
	current *CompanySignature
	lines   [][]byte
	made    *CompanyMade

	// attempt and record are notWritten, writeTried or written; setTried is true once a file of the set was tried.
	attempt, record int
	setTried        bool
}

// runCompanyRenewal is apply of the plan of a renewal of a company's root. Every fault from the attempt on is a [*StoppedError].
func (r *run) runCompanyRenewal() (*Done, error) {
	return r.runCompanySigner(kindCompanyRenewal, "renewal")
}

// runCompanyIntermediate is apply of a plan that signs an intermediate: the renewal of the key that signs, with two signatures
// and the two files of the answer more.
func (r *run) runCompanyIntermediate() (*Done, error) {
	return r.runCompanySigner(kindCompanyIntermediate, "signature of an intermediate")
}

func (r *run) runCompanySigner(kind planKind, what string) (*Done, error) {
	s := &companyRenewRun{run: r, kind: kind, what: what, spki: map[string][]byte{}}
	defer s.release()
	if err := s.prepare(); err != nil {
		return nil, err
	}
	return s.attemptAndSign()
}

func (s *companyRenewRun) release() {
	s.closeCard()
	clear(s.pin)
	s.pin = nil
}

func (s *companyRenewRun) closeCard() {
	if s.card != nil {
		_ = guardCard(s.card.Close)
		s.card = nil
	}
	if s.openKey != nil {
		_ = s.openKey.Close()
		s.openKey = nil
	}
}

// inCloud reports whether the root is in the cloud key service: no card, no PIN and no touch.
func (s *companyRenewRun) inCloud() bool { return s.plan.Plan.Renewal.Cloud != nil }

func (s *companyRenewRun) prepare() error {
	if err := s.beginKind(s.kind); err != nil {
		return err
	}
	s.input = s.in.CompanyRenewal
	if isNilValue(s.input.Prompts) && !s.inCloud() {
		return ownf("the input of the run of a company's renewal is not whole; nothing was written")
	}
	if s.input.Open == nil {
		s.input.Open = func(ctx context.Context, serial uint32, row int, purpose string) (RootSignCard, error) {
			c, err := rootcard.Open(ctx, rootcard.Options{Serial: serial, Row: row, Purpose: purpose, Job: rootcard.JobSign})
			if err != nil {
				return nil, err // not c: a nil *Card in an interface is not nil
			}
			return c, nil
		}
	}
	if err := s.judge(); err != nil {
		return err
	}
	if s.in.Saved {
		if err := checkVersion(s.in.Env, s.plan); err != nil {
			return err
		}
	}
	// every end comes from the ceremony time, so the plan has an age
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
	if err := s.show(); err != nil {
		return err
	}
	s.limitShown = false // the words of this plan hold no accepted limit
	for _, line := range s.vouchedWords() {
		s.console.Err("%s", line)
	}
	if err := s.confirm(); err != nil {
		return err
	}
	now, err := s.in.Env.now()
	if err != nil {
		return err
	}
	s.confirmed = timeText(now)
	if err := s.prove(); err != nil {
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
	if err := s.trial(); err != nil {
		return s.planned(err)
	}
	// the state once more, immediately before the attempt
	return s.planned(s.judge())
}

// judge judges the state of the bundle: the history holds, no attempt is open, the plan is what the bundle asks for now and the folder of a saved
// plan was not used.
func (s *companyRenewRun) judge() error {
	fsys := s.in.Writer.FS
	insp, err := inspect(s.ctx, fsys)
	if err != nil {
		return err
	}
	if err := refuseWhileOpenBundle(fsys, insp.State); err != nil {
		return err
	}
	planned, err := checkCompanyRenewalStale(s.ctx, fsys, s.in.Env, s.plan, s.in.Change)
	if err != nil {
		return err
	}
	if s.in.Saved {
		if err := refuseUsedPlan(fsys, s.plan.Name); err != nil {
			return err
		}
	}
	s.due, s.digests, s.sign = planned.due, planned.digests, planned.sign
	s.recordsBefore = insp.State.Records
	if s.inCloud() {
		return nil // the keys are read from the service: see proveCloud
	}
	n, err := strconv.ParseUint(s.due.serial, 10, 32)
	if err != nil || n == 0 {
		return ownErr(err, "the serial number of the root card %s is not one of a card; nothing was written", jsonset.EscapeExact(s.due.card))
	}
	s.serial = uint32(n)
	// the public keys that the two slots of the row must hold
	s.spki, _, err = s.due.rootKeysOf()
	return err
}

// openChecked opens the card for the key of a purpose and holds it to the serial number, the firmware of the policy, the tries of the PIN and the key
// of the newest trust set. It sends nothing secret.
func (s *companyRenewRun) openChecked(ctx context.Context, purpose string) error {
	name, serial := jsonset.EscapeExact(s.due.card), s.due.serial
	s.closeCard()
	var card RootSignCard
	if err := guardCard(func() (e error) { card, e = s.input.Open(ctx, s.serial, int(s.due.row), purpose); return e }); err != nil {
		return rootCardRefusal(name, serial, err, s.left())
	}
	if isNilValue(card) {
		return ownf("the root card %s was not opened; %s", name, s.left())
	}
	s.card = card
	var st rootcard.State
	if err := guardCard(func() (e error) { st, e = card.Look(ctx); return e }); err != nil {
		return rootCardRefusal(name, serial, err, s.left())
	}
	var v openpgpapp.Firmware
	_, ferr := fmt.Sscanf(st.Firmware, "%d.%d.%d", &v.Major, &v.Minor, &v.Patch)
	at := slices.IndexFunc(st.Slots, func(x rootcard.SlotState) bool { return x.Row == int(s.due.row) && x.Column == purpose })
	switch {
	case st.Serial != s.serial:
		return refused(ReasonCardUnknown, "the card that was opened for the root card %s, serial %s, is not that card; %s", name, jsonset.EscapeExact(serial), s.left())
	case ferr != nil || olderThan(v, s.due.minFirmware):
		return refused(ReasonFirmwareOld, "the firmware of the root card %s is older than the policy of the bundle asks for; %s", name, s.left())
	case at < 0 || st.Slots[at].Key != rootcard.Yes || !bytes.Equal(st.Slots[at].SPKI, s.spki[purpose]):
		return refused(ReasonCardUnknown, "the slot of the %s in row %d of the root card %s does not hold the key of the newest trust set; %s",
			companyKind(purpose), s.due.row, name, s.left())
	case st.PIN.TriesLeft == 0:
		return pinLocked(name, s.left())
	case st.PIN.TriesLeft < files.MainKeyPINTries:
		return rootCardRefusal(name, serial, rootcard.ErrTriesLow, s.left())
	}
	return nil
}

// prove reads the card for each key that signs, asks for the PIN once, gives it to the card and asks for the signer of each key without signing. Nothing is
// written. A wrong PIN is never asked for again.
func (s *companyRenewRun) prove() error {
	if s.inCloud() {
		return s.proveCloud()
	}
	name := jsonset.EscapeExact(s.due.card)
	purposes := []string{port.PurposeOpenPGPPrimary, port.PurposeX509Root}
	if s.due.certificateOnly {
		purposes = []string{port.PurposeX509Root}
	}
	// a card that would refuse does so before the person is asked
	for _, p := range purposes {
		if err := s.openChecked(s.ctx, p); err != nil {
			return err
		}
	}
	s.closeCard()
	pin, err := s.askRootPIN(s.ctx, name, func() ([]byte, error) { return s.input.Prompts.PIN(s.ctx, s.due.card, s.due.serial) },
		func(format string, args ...any) { s.console.Err(format, args...) }, companyRenewNothing)
	if err != nil {
		return err
	}
	s.pin = pin
	// the person took time, and the card may have been used since
	for _, p := range purposes {
		if err := s.openChecked(s.ctx, p); err != nil {
			return err
		}
		if err := guardCard(func() error { return s.card.Unlock(s.ctx, s.pin) }); err != nil {
			return rootPINRefusal(name, err, companyRenewNothing)
		}
		if err := guardCard(func() error { _, e := s.card.Signer(s.ctx, s.spki[p], func() {}); return e }); err != nil {
			return ownErr(err, "the root card %s gave no signer for its %s: %s; %s", name, companyKind(p), causeText(err), companyRenewNothing)
		}
	}
	s.closeCard()
	return nil
}

// plannedSigner signs no digest but the one that the plan names for the announced signature.
type plannedSigner struct {
	crypto.Signer
	run *companyRenewRun
}

func (p plannedSigner) Sign(rnd io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	x := p.run.current
	if x == nil || !bytes.Equal(digest, p.run.digests[x.Kind]) {
		if p.run.inCloud() {
			return nil, ownf("the bytes to sign are not the bytes that the plan names, so the service was not asked")
		}
		return nil, ownf("the bytes to sign are not the bytes that the plan names, so the card was not asked")
	}
	return p.Signer.Sign(rnd, digest, opts)
}

// signer is [CompanyRenewIn.Signer]: the card is opened for the key and given the PIN once.
func (s *companyRenewRun) signer(ctx context.Context, key CompanyKey) (crypto.Signer, error) {
	if s.inCloud() {
		signer, err := s.cloudSigner(ctx, key.Purpose)
		if err != nil {
			return nil, err
		}
		return plannedSigner{Signer: signer, run: s}, nil
	}
	name := jsonset.EscapeExact(s.due.card)
	if err := s.openChecked(ctx, key.Purpose); err != nil {
		return nil, err
	}
	if err := guardCard(func() error { return s.card.Unlock(ctx, s.pin) }); err != nil {
		return nil, rootPINRefusal(name, err, s.left())
	}
	var signer crypto.Signer
	if err := guardCard(func() (e error) { signer, e = s.card.Signer(ctx, s.spki[key.Purpose], s.sayTouch); return e }); err != nil {
		return nil, ownErr(err, "the root card %s gave no signer for its %s: %s", name, companyKind(key.Purpose), causeText(err))
	}
	return plannedSigner{Signer: signer, run: s}, nil
}

// sayTouch says which card waits for the touch of a signature, what for, and the number of the touch.
func (s *companyRenewRun) sayTouch() {
	x := s.current
	if x == nil {
		return
	}
	s.tell.sign()
	s.console.Err("touch %d of %d: touch the root card %s, serial %s, when it blinks, for the %s by the key %s",
		x.N, s.plan.Touches, jsonset.EscapeExact(s.due.card), jsonset.EscapeExact(s.due.serial), jsonset.EscapeExact(x.Kind), jsonset.EscapeExact(s.due.label))
	s.tell.waits()
}

func (s *companyRenewRun) signatureLine(trace Trace, x CompanySignature, sha string) error {
	s.tell.touched()
	at, err := s.in.Env.now()
	if err != nil {
		return err
	}
	key := s.due.pin
	if x.Purpose == port.PurposeOpenPGPPrimary {
		key = s.due.fingerprint
	}
	raw, err := (&files.SignatureLine{At: timeText(at), N: int64(x.N), Kind: x.Kind, Key: key, SignatureSHA256: sha}).Canonical()
	if err == nil {
		err = trace.Signatures().Append(raw)
	}
	if err != nil {
		return ownErr(err, "the line of signature %d was not written: %v", x.N, err)
	}
	s.lines = append(s.lines, raw)
	s.current = nil
	if s.inCloud() {
		s.console.Err("signed: %d of %d, %s", x.N, len(s.plan.CompanyRenewal), jsonset.EscapeExact(x.Kind))
	}
	s.tell.counted()
	s.tell.full()
	return nil
}

func (s *companyRenewRun) attemptAndSign() (*Done, error) {
	now, err := s.in.Env.now()
	if err == nil {
		err = s.ctx.Err()
	}
	if err != nil {
		return nil, s.stop(StepAttempt, err)
	}
	s.started = timeText(now)
	trace, err := s.folder.Start(files.Attempt{Version: files.FormatVersion, Ceremony: s.plan.Name, PlanSHA256: s.plan.SHA256, Root: s.due.label, StartedAt: s.started})
	if err != nil {
		if errors.Is(err, ErrAttemptExists) {
			return nil, &RefusedError{
				Reasons: []string{ReasonPlanUsed},
				Msg: fmt.Sprintf("history/%s holds an attempt already, so another run of this plan was first; this run wrote no attempt; look at the folder and at ritueel check history",
					jsonset.EscapeExact(s.plan.Name)),
			}
		}
		s.attempt = writeTried
		return nil, s.stop(StepAttempt, err)
	}
	s.attempt = written
	if err := s.lookAgainSetup(); err != nil {
		return nil, s.stop(StepLookAgain, err)
	}
	r := s.plan.Plan.Renewal
	in := s.due.renewIn(s.plan.Time, *s.plan.Plan.TrustSequence, s.plan.Plan.LastRecordSHA256, plannedSerial(r.CertificateSerial), plannedSerial(r.CrossSerial), s.sign)
	in.Signer = s.signer
	in.Before = func(x CompanySignature) error { s.current = &x; return nil }
	in.After = func(x CompanySignature, sha string) error { return s.signatureLine(trace, x, sha) }
	made, err := RenewCompany(s.ctx, in)
	s.closeCard()
	if err != nil {
		return nil, s.stop(StepCompanySign, err)
	}
	s.made = made
	if err := s.closeJournal(); err != nil {
		return nil, s.stop(StepJournals, err)
	}
	if err := s.requestStands(); err != nil {
		return nil, s.stop(StepLookAgain, err)
	}
	if err := s.writeSet(); err != nil {
		return nil, s.stop(StepArtifacts, err)
	}
	if err := s.writeAnswer(); err != nil {
		return nil, s.stop(StepArtifacts, err)
	}
	tb, err := s.console.Transcript()
	if err == nil {
		err = s.ctx.Err()
	}
	if err == nil {
		err = s.folder.WriteTranscript(tb)
	}
	if err != nil {
		return nil, s.stop(StepTranscript, err)
	}
	// No line is printed from here to the write of the record.
	if err := s.lookBeforeRecord(); err != nil {
		return nil, s.stop(StepLookAgain, err)
	}
	if err := s.requestStands(); err != nil {
		return nil, s.stop(StepLookAgain, err)
	}
	rb, err := s.writeRecord()
	if err != nil {
		return nil, s.stop(StepRecord, err)
	}
	done, err := s.checkRecord(rb)
	if err != nil {
		return nil, s.stop(StepCheck, err)
	}
	return done, nil
}

func (s *companyRenewRun) closeJournal() error {
	if err := s.folder.End(); err != nil {
		return err
	}
	lines, partial, err := fsx.ReadJournal(s.in.Writer.FS, historyDir+"/"+s.plan.Name+"/"+files.SignaturesFile)
	if err != nil {
		return err
	}
	if len(partial) != 0 || !slices.EqualFunc(lines, s.lines, bytes.Equal) {
		return ownf("%s is not what was written", files.SignaturesFile)
	}
	return nil
}

// writeSet writes the files of the next trust set into a folder that does not exist yet, and reads each back.
func (s *companyRenewRun) writeSet() error {
	if err := s.ensureDir(trustDir); err != nil {
		return err
	}
	s.console.Err("writes: the trust set %s", s.made.SetDir)
	s.setTried = true
	if err := writeCompanySet(s.in.Writer, s.made.SetDir, s.made.Files); err != nil {
		return err
	}
	for _, f := range s.made.Files {
		if err := s.verify(f.Path, f.Data); err != nil {
			return err
		}
	}
	return nil
}

func (s *companyRenewRun) writeRecord() ([]byte, error) {
	now, err := s.in.Env.now()
	if err != nil {
		return nil, err
	}
	in, err := s.recordIn(s.made, s.started, timeText(now))
	if err != nil {
		return nil, err
	}
	s.record = writeTried
	rb, err := s.folder.Record(in)
	if err != nil {
		return nil, err
	}
	s.record = written
	return rb, nil
}

// recordIn is what the record says of a run that wrote the files of made.
func (s *companyRenewRun) recordIn(made *CompanyMade, started, finished string) (RecordIn, error) {
	var paths []string
	for _, f := range slices.Concat(made.Files, made.Answer) {
		paths = append(paths, f.Path)
	}
	root := *s.plan.Plan.Root
	cloud, err := s.cloudRecord()
	if err != nil {
		return RecordIn{}, err
	}
	return RecordIn{
		Requests:         s.recordedRequests(made),
		Command:          files.CommandApply,
		Outcome:          files.OutcomeCompleted,
		PrevRecordSHA256: s.plan.Plan.LastRecordSHA256,
		StartedAt:        started,
		FinishedAt:       finished,
		Root:             &root,
		Confirmation:     &files.Confirmation{By: s.in.Confirm.by(), At: s.confirmed},
		RanOn:            RanOnWorkstation,
		LimitShown:       s.limitShown,
		Artifacts:        paths,
		CloudRoot:        cloud,
	}, nil
}

// checkRecord reads the record again and runs the check of the history, which must be clean, one record longer and end at the new record. Then it
// says what exists and what to publish.
func (s *companyRenewRun) checkRecord(rb []byte) (*Done, error) {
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
		NextSteps: []NextStep{
			{Code: stepNextCommit, Text: keepBundleWords},
			{Code: "publish", Text: s.publishWords()},
		},
	}
	for _, f := range rep.Notices() {
		s.console.Err("check history notice: %s", f.Line())
	}
	s.console.Err("ceremony %s is recorded: %s, digest %s", done.Ceremony, done.RecordPath, done.RecordSHA256)
	for _, item := range s.plan.Plan.Renewal.Items {
		s.console.Err("%s ends %s now", jsonset.EscapeExact(item.Object), jsonset.EscapeExact(item.Ends))
	}
	s.console.Err("the trust set is %s; nothing was published", done.TrustSet)
	s.console.Err("%s", s.publishWords())
	if words := s.answerWords(); words != "" {
		done.NextSteps = append(done.NextSteps, NextStep{Code: "answer", Text: words})
		s.console.Err("%s", words)
	}
	s.console.Err("next: %s", keepBundleWords)
	s.console.Out("%s", done.EndLine)
	return done, nil
}

// plannedSerial is the serial of a certificate as a plan names it, or nil for an empty one.
func plannedSerial(hex string) *big.Int {
	n, _ := new(big.Int).SetString(hex, 16)
	return n
}

// vouchedWords are the fingerprints of the added key that the renewal vouches for again, which the person compares before the
// question. There are none when it vouches for no key.
func (s *companyRenewRun) vouchedWords() []string {
	r, now := s.plan.Plan.Renewal, s.due.vouchNow
	if r.VouchesFor == "" {
		return nil
	}
	return []string{
		fmt.Sprintf("the added key %s, which this renewal vouches for again: compare both with the paper of its ceremony", jsonset.EscapeExact(r.VouchesFor)),
		"  the SHA-256 of its X.509 public key: " + now.pin,
		"  the fingerprint of its OpenPGP primary: " + now.fingerprint,
	}
}

// publishWords says what to publish, to whom, and by when.
func (s *companyRenewRun) publishWords() string {
	words := s.publishSetWords()
	if extras := s.plan.Plan.Renewal.SetFiles()[len(companySetNames(s.due.certificateOnly)):]; len(extras) > 0 {
		words += fmt.Sprintf("; publish with them the revocation lists and the vouches of the same set, %s", strings.Join(extras, ", "))
	}
	return words
}

func (s *companyRenewRun) publishSetWords() string {
	d := s.made.SetDir
	by := func(end time.Time, before, after string) string {
		if end.After(s.due.at) {
			return fmt.Sprintf(before, timeText(end))
		}
		return fmt.Sprintf(after, timeText(end))
	}
	if s.due.certificateOnly {
		return fmt.Sprintf("publish %s/%s (the CA bundle with the new certificate), and %s/%s and %s/%s (the root list)%s to every host and user that trusts the company root; %s",
			d, trustset.CABundleFile, d, trustset.RootListFile, d, trustset.RootListJWSFile, s.crlPublishWords(),
			by(s.due.listEnd, "a host must have the new list before the old one ends, on %s", "the old list ended on %s, so a host refuses it until it has the new one"))
	}
	return fmt.Sprintf("publish %s/%s (the CA bundle with the new certificate), %s/%s and %s/%s (the root list), and %s/%s (the OpenPGP keys)%s to every host and user "+
		"that trusts the company root; %s, and %s",
		d, trustset.CABundleFile, d, trustset.RootListFile, d, trustset.RootListJWSFile, d, trustset.KeyringFile, s.crlPublishWords(),
		by(s.due.listEnd, "a host must have the new list before the old one ends, on %s", "the old list ended on %s, so a host refuses it until it has the new one"),
		by(s.due.primaryEnd, "takes the new primary before its old end, %s", "the old primary ended on %s, so its signatures count again once the new one is there"))
}

// stop is the error of a run that stopped from the attempt on. A renewal makes no key, so what is left is the attempt, the lines of the signatures
// and at most a trust set that no record names. A write that failed may have left its file whole, so the folder is looked at first.
func (s *companyRenewRun) stop(step string, err error) error {
	var already *StoppedError
	if errors.As(err, &already) {
		return err
	}
	s.closeCard()
	s.attempt, s.record = s.probe(files.AttemptFile, s.attempt), s.probe(files.RecordFile, s.record)
	name := jsonset.EscapeExact(s.plan.Name)
	closing := fmt.Sprintf("close the attempt with ritueel close %s --reason TEXT, then run apply again, which asks for all %d touches again", name, s.plan.Touches)
	const check = "run ritueel check history and read what it says"
	kept := "the " + s.what + " makes no key, and nothing on a card changed"
	if s.inCloud() {
		closing = fmt.Sprintf("close the attempt with ritueel close %s --reason TEXT, then run apply again, which signs again", name)
		kept = "the " + s.what + " makes no key, and nothing in the account changed"
	}
	parts := []string{fmt.Sprintf("the ceremony history/%s stopped at %s: %s", name, step, causeText(err)),
		kept,
		fmt.Sprintf("%d of %d signatures have a line in the journal", len(s.lines), len(s.plan.CompanyRenewal))}
	if x := s.current; x != nil && s.inCloud() {
		parts = append(parts, fmt.Sprintf("signature %d may have been made", x.N))
	}
	set := fmt.Sprintf("the trust set %d", *s.plan.Plan.TrustSequence)
	switch {
	case s.record == written:
		parts = append(parts, "the record stands, so the ceremony has ended and "+set+" is the newest of this bundle")
	case s.record == writeTried:
		parts = append(parts, "record.json may or may not stand, and with it "+set+" is the newest of this bundle, and without it that set is not trust")
	case s.setTried:
		parts = append(parts, set+" may stand in trust/, but no record names it, so it is not trust and its number is dead")
	default:
		parts = append(parts, "no file of a trust set was written")
	}
	parts = append(parts, "nothing is published")
	if words := s.leftAnswerStop(); words != "" {
		parts = append(parts, "nothing was retried", words)
	} else {
		parts = append(parts, "nothing was retried: delete nothing by hand")
	}
	switch {
	case s.record == written:
		parts = append(parts, check+": when it is clean, "+keepBundleWords+"; then publish the files of that set")
	case s.record == writeTried:
		parts = append(parts, check+": if record.json stands, there is nothing to close, and if not, "+closing)
	case s.attempt == notWritten:
		parts = append(parts, "no attempt was opened, so nothing needs closing: run apply again")
	case s.attempt == writeTried:
		parts = append(parts, "if attempt.json stands, "+closing+"; if not, run apply again")
	default:
		parts = append(parts, closing)
	}
	return &StoppedError{Ceremony: s.plan.Name, Step: step, Attempt: s.attempt != notWritten && s.record != written,
		Msg: jsonset.Escape(strings.Join(parts, "; ")), err: err}
}

// probe is what is known of a file of the ceremony folder after a write of it that may have failed: a file that reads was written, and one that is
// not there was not. A file that cannot be read stays unknown.
func (s *companyRenewRun) probe(name string, was int) int {
	if was != writeTried {
		return was
	}
	_, err := fsx.ReadFile(s.in.Writer.FS, historyDir+"/"+s.plan.Name+"/"+name)
	switch {
	case err == nil:
		return written
	case errors.Is(err, fs.ErrNotExist):
		return notWritten
	}
	return writeTried
}
