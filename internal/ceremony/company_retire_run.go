package ceremony

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/trustset"
)

// This file is the run of the ceremony that ends a root key of a company. Every active root key signs the next root list, the
// one that ends too (record 0006, rule 18), so the run needs each card, one after the other. Up to the attempt it reads,
// asks and proves; from the attempt on it makes the signatures of its plan, each with one touch, and writes the next trust
// set and the record. It makes no key and changes nothing on a card. Until the record stands the key is as active as before.

// CompanyRetireRunIn is what the run of the end of a root key takes from outside the bundle.
type CompanyRetireRunIn struct {
	// Prompts is required: the PIN of each card is asked for once.
	Prompts RootSignerPrompts
	// Open opens a card for its X.509 root key; nil is package rootcard on the USB devices of the machine.
	Open func(ctx context.Context, serial uint32, row int, purpose string) (RootSignCard, error)
	// Swap asks for a card that is not there. A run without it refuses when a card is not plugged in.
	Swap func(ctx context.Context, swap CompanySwap) error
}

// keepListWords are the last words after the end of a root key. The list that the old key signed too is the one that a host
// with an older list can take.
const keepListWords = "Keep this root list published. A host that is behind takes it first."

// companyRetireNothing is what a refusal before the attempt left untouched.
const companyRetireNothing = "no root key ended and nothing on a card changes, and nothing was written"

// companyRetireRun is one run of the end of a root key.
type companyRetireRun struct {
	*run
	input  CompanyRetireRunIn
	retire *files.CompanyRetirePlan
	due    *dueCompanyRetire
	// spki are the public keys that the cards must hold, and pins the PINs, by the label of the key. release wipes the PINs.
	spki map[string][]byte
	pins map[string][]byte
	card RootSignCard // the open card, or nil
	// current is the signature that was announced and has no line yet.
	current *CompanySignature
	lines   [][]byte
	made    *CompanyMade

	// attempt and record are notWritten, writeTried or written; setTried is true once a file of the set was tried.
	attempt, record int
	setTried        bool
}

// runCompanyRetire is apply of the plan that ends a root key. Every fault from the attempt on is a [*StoppedError].
func (r *run) runCompanyRetire() (*Done, error) {
	s := &companyRetireRun{run: r, pins: map[string][]byte{}}
	defer s.release()
	if err := s.prepare(); err != nil {
		return nil, err
	}
	return s.attemptAndSign()
}

func (s *companyRetireRun) release() {
	s.closeCard()
	for _, pin := range s.pins {
		clear(pin)
	}
	clear(s.pins)
}

func (s *companyRetireRun) closeCard() {
	if s.card != nil {
		_ = guardCard(s.card.Close)
		s.card = nil
	}
}

// left is what a refusal of a card leaves untouched: from the attempt on, files of the ceremony stand.
func (s *companyRetireRun) left() string {
	if s.attempt == notWritten {
		return companyRetireNothing
	}
	return "no root key ended and nothing on a card changes"
}

func (s *companyRetireRun) prepare() error {
	if err := s.beginKind(kindCompanyRetire); err != nil {
		return err
	}
	s.input, s.retire = s.in.CompanyRetire, s.plan.Plan.CompanyRetire
	if isNilValue(s.input.Prompts) {
		return ownf("the input of the run of the end of a root key is not whole; nothing was written")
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
	if err := s.checkConsole(); err != nil {
		return err
	}
	if err := s.checkChangeClock(); err != nil {
		return err
	}
	// the person took time: what depends on the key is judged once more
	if err := s.judge(); err != nil {
		return err
	}
	if err := s.writeFolder(); err != nil {
		return err
	}
	// the state once more, immediately before the attempt
	return s.planned(s.judge())
}

// judge judges the state of the bundle: the history holds, no attempt is open, the plan is what the bundle asks for now, so
// nothing holds the key, and the folder of a saved plan was not used.
func (s *companyRetireRun) judge() error {
	fsys := s.in.Writer.FS
	insp, err := inspect(s.ctx, fsys)
	if err != nil {
		return err
	}
	if err := refuseWhileOpenBundle(fsys, insp.State); err != nil {
		return err
	}
	if s.due, err = checkCompanyRetireStale(s.ctx, fsys, s.in.Env, s.plan); err != nil {
		return err
	}
	if s.in.Saved {
		if err := refuseUsedPlan(fsys, s.plan.Name); err != nil {
			return err
		}
	}
	s.recordsBefore = insp.State.Records
	s.spki, err = s.due.spkiOfSigners()
	return err
}

// seat is the signer of the label, or nil.
func (s *companyRetireRun) seat(label string) *files.CompanyRetireSigner {
	for i := range s.retire.Signers {
		if s.retire.Signers[i].Label == label {
			return &s.retire.Signers[i]
		}
	}
	return nil
}

// proveCards looks at each card, and then asks for the PIN of each. The second round starts with the card that was looked at
// last, and ends with the one that signs first: with one port each card is then put in the fewest times. A card that is not
// there, or whose PIN is not taken, stops the run before anything is written.
func (s *companyRetireRun) proveCards() error {
	defer s.closeCard()
	for i := range s.retire.Signers {
		if err := s.open(s.ctx, &s.retire.Signers[i]); err != nil {
			return err
		}
	}
	for i := len(s.retire.Signers) - 1; i >= 0; i-- {
		if err := s.proveCard(&s.retire.Signers[i]); err != nil {
			return err
		}
	}
	return nil
}

// proveCard asks for the PIN once, gives it to the card and asks for the signer without signing. A wrong PIN is never asked
// for again.
func (s *companyRetireRun) proveCard(k *files.CompanyRetireSigner) error {
	name := jsonset.EscapeExact(k.Card)
	pin, err := s.askRootPIN(s.ctx, name, func() ([]byte, error) { return s.input.Prompts.PIN(s.ctx, k.Card, k.CardSerial) },
		func(format string, args ...any) { s.console.Err(format, args...) }, companyRetireNothing)
	if err != nil {
		return err
	}
	s.pins[k.Label] = pin
	// the person took time, and the card may have been used since
	if _, err := s.unlocked(s.ctx, k, func() {}); err != nil {
		return err
	}
	s.console.Err("done: the root card %s is proven, and nothing was changed on it", name)
	return nil
}

// open opens the card for its X.509 root key and holds it to its serial number, the tries of its PIN and the key of the newest
// trust set. It sends nothing secret. The firmware is not held to policy.min_firmware: an old card may be the reason why its
// key ends, and the key was born on this card.
func (s *companyRetireRun) open(ctx context.Context, k *files.CompanyRetireSigner) error {
	name, serial := jsonset.EscapeExact(k.Card), jsonset.EscapeExact(k.CardSerial)
	_, number, err := serialOfCompanyCard(files.CompanyKeyPlan{Card: k.Card, Serial: k.CardSerial}, s.left())
	if err != nil {
		return err
	}
	s.closeCard()
	card, err := s.bring(ctx, k, number)
	if err != nil {
		return err
	}
	if isNilValue(card) {
		return ownf("the root card %s was not opened; %s", name, s.left())
	}
	s.card = card
	var st rootcard.State
	if err := guardCard(func() (e error) { st, e = card.Look(ctx); return e }); err != nil {
		return s.cardRefusal(k, err)
	}
	at := slices.IndexFunc(st.Slots, func(x rootcard.SlotState) bool {
		return x.Row == int(k.Row) && x.Column == port.PurposeX509Root
	})
	switch {
	case st.Serial != number:
		return refused(ReasonCardUnknown, "the card that was opened for the root card %s, serial %s, is not that card; %s", name, serial, s.left())
	case at < 0 || st.Slots[at].Key != rootcard.Yes || !bytes.Equal(st.Slots[at].SPKI, s.spki[k.Label]):
		return refused(ReasonCardUnknown, "the slot of the X.509 root key in row %d of the root card %s does not hold the key of the newest trust set; %s", k.Row, name, s.left())
	case st.PIN.TriesLeft == 0:
		return pinLocked(name, s.left())
	case st.PIN.TriesLeft < files.MainKeyPINTries:
		return s.cardRefusal(k, rootcard.ErrTriesLow)
	}
	return nil
}

// bring opens the card of the key. A card that is not there is asked for, maxPassphraseTries times at most.
func (s *companyRetireRun) bring(ctx context.Context, k *files.CompanyRetireSigner, number uint32) (RootSignCard, error) {
	for n := 0; ; n++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var card RootSignCard
		err := guardCard(func() (e error) {
			card, e = s.input.Open(ctx, number, int(k.Row), port.PurposeX509Root)
			return e
		})
		if err == nil {
			return card, nil
		}
		if !cardAway(err) || s.input.Swap == nil || n >= maxPassphraseTries {
			return nil, s.cardRefusal(k, err)
		}
		s.console.Err("the root card %s, serial %s, is wanted: it was not found", jsonset.EscapeExact(k.Card), jsonset.EscapeExact(k.CardSerial))
		if err := guardPrompt(func() error { return s.input.Swap(ctx, CompanySwap{Card: k.Card, Serial: k.CardSerial}) }); err != nil {
			return nil, s.answered("the swap of the root cards", err)
		}
	}
}

// cardAway reports whether the error of an open says that the card is not there.
func cardAway(err error) bool {
	return errors.Is(err, rootcard.ErrNoCard) || errors.Is(err, rootcard.ErrWrongCard)
}

// cardRefusal is the refusal of a card that must sign. One that is not there may be lost: its key is then revoked, which
// takes the cards of the other keys alone.
func (s *companyRetireRun) cardRefusal(k *files.CompanyRetireSigner, err error) error {
	name := jsonset.EscapeExact(k.Card)
	if cardAway(err) {
		return refused(ReasonRootAbsent, "the root card %s, serial %s, of the key %s was not found: every root key of the company signs the root list that ends one, "+
			"the one that ends too; plug it in and run apply again; if it is lost, revoke its key with ritueel revoke; %s",
			name, jsonset.EscapeExact(k.CardSerial), jsonset.EscapeExact(k.Label), s.left())
	}
	return rootCardRefusal(name, k.CardSerial, err, s.left())
}

// unlocked opens the card, gives it its PIN once and returns the signer of its X.509 root key.
func (s *companyRetireRun) unlocked(ctx context.Context, k *files.CompanyRetireSigner, touch func()) (signer crypto.Signer, err error) {
	name := jsonset.EscapeExact(k.Card)
	if err := s.open(ctx, k); err != nil {
		return nil, err
	}
	if err := guardCard(func() error { return s.card.Unlock(ctx, s.pins[k.Label]) }); err != nil {
		return nil, rootPINRefusal(name, err, s.left())
	}
	if err := guardCard(func() (e error) { signer, e = s.card.Signer(ctx, s.spki[k.Label], touch); return e }); err != nil {
		return nil, ownErr(err, "the root card %s gave no signer for its X.509 root key: %s; %s", name, causeText(err), s.left())
	}
	return signer, nil
}

// signer is [CompanyRetireIn.Signer].
func (s *companyRetireRun) signer(ctx context.Context, key CompanyKey) (crypto.Signer, error) {
	k := s.seat(key.Label)
	if k == nil || key.Purpose != port.PurposeX509Root {
		return nil, ownf("the plan names no card for the %s key of the label %s", key.Purpose, jsonset.EscapeExact(key.Label))
	}
	return s.unlocked(ctx, k, func() { s.sayTouch(k) })
}

// sayTouch says which card waits for the touch of a signature, what for, and the number of the touch.
func (s *companyRetireRun) sayTouch(k *files.CompanyRetireSigner) {
	x := s.current
	if x == nil {
		return
	}
	s.tell.sign()
	s.console.Err("touch %d of %d: touch the root card %s, serial %s, when it blinks, for the %s by the key %s",
		x.N, s.plan.Touches, jsonset.EscapeExact(k.Card), jsonset.EscapeExact(k.CardSerial), jsonset.EscapeExact(x.Kind), jsonset.EscapeExact(k.Label))
	s.tell.waits()
}

func (s *companyRetireRun) signatureLine(trace Trace, x CompanySignature, sha string) error {
	s.tell.touched()
	at, err := s.in.Env.now()
	if err != nil {
		return err
	}
	k := s.seat(x.Label)
	if k == nil {
		return ownf("signature %d is of no root key of the plan", x.N)
	}
	raw, err := (&files.SignatureLine{At: timeText(at), N: int64(x.N), Kind: x.Kind, Key: k.X509, SignatureSHA256: sha}).Canonical()
	if err == nil {
		err = trace.Signatures().Append(raw)
	}
	if err != nil {
		return ownErr(err, "the line of signature %d was not written: %v", x.N, err)
	}
	s.lines = append(s.lines, raw)
	s.current = nil
	s.tell.counted()
	s.tell.full()
	return nil
}

func (s *companyRetireRun) attemptAndSign() (*Done, error) {
	in, err := s.due.retireIn(s.plan.Time, s.plan.Plan.LastRecordSHA256)
	if err != nil {
		return nil, s.stop(StepAttempt, err)
	}
	now, err := s.in.Env.now()
	if err == nil {
		err = s.ctx.Err()
	}
	if err != nil {
		return nil, s.stop(StepAttempt, err)
	}
	started := timeText(now)
	trace, err := s.folder.Start(files.Attempt{Version: files.FormatVersion, Ceremony: s.plan.Name, PlanSHA256: s.plan.SHA256, StartedAt: started})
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
	in.Signer = s.signer
	in.Before = func(x CompanySignature) error { s.current = &x; return nil }
	in.After = func(x CompanySignature, sha string) error { return s.signatureLine(trace, x, sha) }
	made, err := RetireCompanyKey(s.ctx, in)
	s.closeCard()
	if err != nil {
		return nil, s.stop(StepCompanySign, err)
	}
	s.made = made
	if err := s.closeJournal(); err != nil {
		return nil, s.stop(StepJournals, err)
	}
	if err := s.writeSet(); err != nil {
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
	rb, err := s.writeRecord(started)
	if err != nil {
		return nil, s.stop(StepRecord, err)
	}
	done, err := s.checkRecord(rb)
	if err != nil {
		return nil, s.stop(StepCheck, err)
	}
	return done, nil
}

func (s *companyRetireRun) closeJournal() error {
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
func (s *companyRetireRun) writeSet() error {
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

func (s *companyRetireRun) writeRecord(started string) ([]byte, error) {
	now, err := s.in.Env.now()
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, f := range s.made.Files {
		paths = append(paths, f.Path)
	}
	s.record = writeTried
	rb, err := s.folder.Record(RecordIn{
		Command:          files.CommandApply,
		Outcome:          files.OutcomeCompleted,
		PrevRecordSHA256: s.plan.Plan.LastRecordSHA256,
		StartedAt:        started,
		FinishedAt:       timeText(now),
		Confirmation:     &files.Confirmation{By: s.in.Confirm.by(), At: s.confirmed},
		RanOn:            RanOnWorkstation,
		LimitShown:       s.limitShown,
		Artifacts:        paths,
	})
	if err != nil {
		return nil, err
	}
	s.record = written
	return rb, nil
}

// checkRecord reads the record again and runs the check of the history, which must be clean, one record longer and end at the
// new record. Then it says what exists and what to publish.
func (s *companyRetireRun) checkRecord(rb []byte) (*Done, error) {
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
	publish := publishRetired(s.made.SetDir, s.retire) + ". " + keepListWords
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
			{Code: "publish", Text: publish},
		},
	}
	for _, f := range rep.Notices() {
		s.console.Err("check history notice: %s", f.Line())
	}
	s.console.Err("ceremony %s is recorded: %s, digest %s", done.Ceremony, done.RecordPath, done.RecordSHA256)
	s.console.Err("root key %s ended: it is not on the new root list, and its label never returns", jsonset.EscapeExact(s.retire.Label))
	s.console.Err("the trust set is %s; its root list expires %s; nothing was published", done.TrustSet, jsonset.EscapeExact(s.retire.ListEnds))
	s.console.Err("%s", publish)
	s.console.Err("next: %s", keepBundleWords)
	s.console.Out("%s", done.EndLine)
	return done, nil
}

// stop is the error of a run that stopped from the attempt on. The ceremony makes no key, so what is left is the attempt,
// the lines of the signatures and at most a trust set that no record names. A write that failed may have left its file
// whole, so the folder is looked at first.
func (s *companyRetireRun) stop(step string, err error) error {
	var already *StoppedError
	if errors.As(err, &already) {
		return err
	}
	s.closeCard()
	s.attempt, s.record = s.probeFile(files.AttemptFile, s.attempt), s.probeFile(files.RecordFile, s.record)
	name, label := jsonset.EscapeExact(s.plan.Name), jsonset.EscapeExact(s.retire.Label)
	closing := fmt.Sprintf("close the attempt with ritueel close %s --reason TEXT, then run apply again, which asks for all %d touches again", name, s.plan.Touches)
	const check = "run ritueel check history and read what it says"
	set := fmt.Sprintf("the trust set %d", *s.plan.Plan.TrustSequence)
	parts := []string{fmt.Sprintf("the ceremony history/%s stopped at %s: %s", name, step, causeText(err)),
		"nothing on a card changed",
		fmt.Sprintf("%d of %d signatures have a line in the journal", len(s.lines), len(s.plan.CompanySignatures))}
	switch {
	case s.record == written:
		parts = append(parts, "the record stands, so the root key "+label+" has ended and "+set+" is the newest of this bundle")
	case s.record == writeTried:
		parts = append(parts, "record.json may or may not stand: with it the root key "+label+" has ended and "+set+" is the newest of this bundle, and without it the key is as active as before")
	case s.setTried:
		parts = append(parts, "the root key "+label+" did not end: it is as active as before", set+" may stand in trust/, but no record names it, so it is not trust and its number is dead: do not publish it")
	default:
		parts = append(parts, "the root key "+label+" did not end: it is as active as before", "no file of a trust set was written")
	}
	parts = append(parts, "nothing is published", "nothing was retried: delete nothing by hand")
	switch {
	case s.record == written:
		parts = append(parts, check+": when it is clean, "+keepBundleWords+"; then publish the files of that set, "+trustset.RootListFile+" among them")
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

// probeFile is what is known of a file of the ceremony folder after a write of it that may have failed: a file that reads was
// written, and one that is not there was not. A file that cannot be read stays unknown.
func (s *companyRetireRun) probeFile(name string, was int) int {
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
