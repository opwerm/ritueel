package ceremony

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// This file is the run of a load from its attempt on: the attempt and the two empty journals, the load of the card, the record and the check of what
// stands. A load writes no file beside those of its ceremony folder, and it can be run again: the card says what it holds.

// The steps of a load, which a [*StoppedError] names beside those of every run.
const (
	// StepOpenBackup is the opening of the backup for the card, after the attempt.
	StepOpenBackup = "open-backup"
	// StepLoadCard is the load of the key on the card.
	StepLoadCard = "load-card"
)

// loadProgress is what the run of a load knows it wrote, for the words of a stop.
type loadProgress struct {
	attempt    int // notWritten, writeTried or written
	transcript bool
	record     int
	// sent: the load of the card was started. loaded: it ended without an error.
	sent, loaded bool
	overtaken    bool
}

// attemptAndLoad is the run from the attempt on.
func (s *loadRun) attemptAndLoad() (*Done, error) {
	w := &s.wrote
	now, err := s.in.Env.now()
	if err != nil {
		return nil, s.stopLoad(StepAttempt, err)
	}
	if err := s.ctx.Err(); err != nil {
		return nil, s.stopLoad(StepAttempt, err)
	}
	s.started = timeText(now)
	if _, err := s.folder.Start(files.Attempt{Version: files.FormatVersion, Ceremony: s.plan.Name, PlanSHA256: s.plan.SHA256, StartedAt: s.started}); err != nil {
		if errors.Is(err, ErrAttemptExists) {
			return nil, &RefusedError{
				Reasons: []string{ReasonPlanUsed},
				Msg: fmt.Sprintf("history/%s holds an attempt already, so another run of this plan was first; this run wrote no attempt and did not change the card, and the attempt of the other run was not changed; look at the folder and at ritueel check history",
					jsonset.EscapeExact(s.plan.Name)),
			}
		}
		w.attempt = writeTried
		return nil, s.stopLoad(StepAttempt, err)
	}
	w.attempt = written
	if err := s.lookAgainSetup(); err != nil {
		w.overtaken = errors.Is(err, errBundleChanged)
		return nil, s.stopLoad(StepLookAgain, err)
	}
	if step, err := s.loadCard(); err != nil {
		return nil, s.stopLoad(step, err)
	}
	return s.recordLoad()
}

// loadCard opens the backup once more and gives its key to the card. Nothing is asked of the person while the private key is in memory. It returns the
// step that failed.
func (s *loadRun) loadCard() (step string, err error) {
	private, err := s.openBackup(s.passphrase, s.backup, s.l.Key)
	defer private.Wipe()
	clear(s.passphrase)
	if err != nil {
		return StepOpenBackup, err
	}
	// The last look before the card is changed: the run was not cancelled, the console takes lines, and no other command settled the attempt.
	if err := s.ctx.Err(); err != nil {
		return StepLoadCard, err
	}
	if err := s.checkConsole(); err != nil {
		return StepLoadCard, err
	}
	if err := s.lookAgainSetup(); err != nil {
		s.wrote.overtaken = errors.Is(err, errBundleChanged)
		return StepLookAgain, err
	}
	s.wrote.sent = true
	if err := guardCard(func() error { return s.loader.Load(s.pin, private) }); err != nil {
		return StepLoadCard, err
	}
	s.wrote.loaded = true
	s.console.Err("the card holds the key %s in its decryption slot, and asks for a touch: %s", jsonset.EscapeExact(s.l.Key.Fingerprint), jsonset.EscapeExact(s.l.Touch))
	return "", nil
}

// recordLoad writes the transcript and the record, checks them and returns what was done. Every fault is a stop.
func (s *loadRun) recordLoad() (*Done, error) {
	w := &s.wrote
	if err := s.closeSetupJournals(); err != nil {
		return nil, s.stopLoad(StepJournals, err)
	}
	s.console.Err("checked: the card shows the public key, the fingerprint, the time and the touch setting of the key")
	s.console.Err("writes: the record of this ceremony, which lists no file")
	tb, err := s.console.Transcript()
	if err != nil {
		return nil, s.stopLoad(StepTranscript, err)
	}
	w.transcript = true
	if err := s.folder.WriteTranscript(tb); err != nil {
		return nil, s.stopLoad(StepTranscript, err)
	}
	// No line is printed from here to the write of the record.
	if err := s.lookBeforeRecord(); err != nil {
		w.overtaken = errors.Is(err, errBundleChanged)
		return nil, s.stopLoad(StepLookAgain, err)
	}
	now, err := s.in.Env.now()
	if err != nil {
		return nil, s.stopLoad(StepRecord, err)
	}
	w.record = writeTried
	rb, err := s.folder.Record(RecordIn{
		Command:          files.CommandApply,
		Outcome:          files.OutcomeCompleted,
		PrevRecordSHA256: s.plan.Plan.LastRecordSHA256,
		StartedAt:        s.started,
		FinishedAt:       timeText(now),
		Confirmation:     &files.Confirmation{By: s.in.Confirm.by(), At: s.confirmed},
		RanOn:            RanOnWorkstation,
		LimitShown:       s.limitShown,
		Artifacts:        []string{},
	})
	if err != nil {
		return nil, s.stopLoad(StepRecord, err)
	}
	w.record = written
	done, err := s.loadSelfCheck(rb)
	if err != nil {
		return nil, s.stopLoad(StepCheck, err)
	}
	return done, nil
}

// loadSelfCheck reads the record again, runs the check of the history, which must be clean, one record longer and end at the new record, and reads what
// the card was loaded with as the next ceremony reads it. Then it prints the result.
func (s *loadRun) loadSelfCheck(rb []byte) (*Done, error) {
	ctx := context.WithoutCancel(s.ctx)
	fsys := s.in.Writer.FS
	recPath := historyDir + "/" + s.plan.Name + "/" + files.RecordFile
	disk, err := fsx.ReadFile(fsys, recPath)
	if err != nil {
		return nil, ownErr(err, "record.json cannot be read back")
	}
	if !bytes.Equal(disk, rb) {
		return nil, ownf("record.json on disk is not what was written")
	}
	rep, err := history.Check(ctx, fsys)
	if err != nil {
		return nil, ownErr(err, "the history check could not run on the bundle that was written")
	}
	if !rep.Clean() || rep.Records != s.recordsBefore+1 || len(rep.Ends) != 1 || rep.Ends[0] != files.Digest(rb) {
		return nil, ownf("the ceremony wrote a bundle that its own check refuses: run ritueel check history")
	}
	insp, err := history.Inspect(ctx, fsys)
	if err != nil {
		return nil, ownErr(err, "the history cannot be read again")
	}
	facts, err := personalstate.ReadFacts(fsys, insp.State)
	if err != nil {
		return nil, ownErr(err, "the history does not give the load of the card")
	}
	if got, ok := facts.LoadedOf(s.l.Card, s.l.Serial); !ok || got.Key != s.l.Key || got.SetupGeneration != s.l.Generation || got.Touch != s.l.Touch {
		return nil, ownf("the history does not give the load of this ceremony as that of the card")
	}
	for _, f := range rep.Notices() {
		s.console.Err("check history notice: %s", f.Line())
	}
	done := &Done{
		Ceremony:     s.plan.Name,
		RecordPath:   recPath,
		RecordSHA256: files.Digest(disk),
		End:          rep.Ends[0],
		Records:      rep.Records,
		EndLine:      rep.EndLine(),
		NextSteps:    loadNextSteps(s.key, s.l.Published != ""),
	}
	s.console.Err("ceremony %s is recorded: %s, digest %s", done.Ceremony, done.RecordPath, done.RecordSHA256)
	s.console.Err("the card %s holds the encryption key %s", jsonset.EscapeExact(s.l.Card), jsonset.EscapeExact(s.l.Key.Fingerprint))
	for _, step := range done.NextSteps {
		s.console.Err("next: %s", step.Text)
	}
	s.console.Out("%s", done.EndLine)
	return done, nil
}

// loadNextSteps are the next steps after a load, which is when a card holds the key: import the certificate of the newest trust set, commit the bundle,
// and publish by hand if wanted. Under the published key the certificate is compared with the plan of its make first.
func loadNextSteps(key *personalstate.State, underPublished bool) []NextStep {
	compare := ""
	if underPublished {
		compare = "If you did not compare the result of the make with its plan on a second device, do that first. "
	}
	steps := []NextStep{
		{NextImportCertificate, compare + fmt.Sprintf("Import the public certificate into your own OpenPGP program on each machine that decrypts or signs: %s/%s.asc in the bundle.", key.SetDir, key.Fingerprint)},
		{NextCommitBundle, "Commit the bundle in your own repository."},
		{NextPublishOptional, "Publishing is optional and not built into the tool yet: a sender needs this certificate to encrypt to you, and you can upload the file by hand."},
	}
	if key.Test {
		return testSteps(steps)
	}
	return steps
}

// stopLoad is the stop of a step of a load: the step and what failed, what stands in the bundle, what the card may hold, and how to go on.
func (s *loadRun) stopLoad(step string, err error) error {
	var already *StoppedError
	if errors.As(err, &already) {
		return err
	}
	w := &s.wrote
	s.probeLoad(w)
	name := jsonset.EscapeExact(s.plan.Name)
	cause, goOn := causeText(err), s.loadGoOn(w)
	var stop *daycard.LoadStopError
	switch {
	case errors.As(err, &stop) && errors.Is(err, openpgpapp.ErrWrongPIN):
		left := -1
		if t, e := s.sess.PINTries(); e == nil {
			left = t.Admin
		}
		cause = sealedPINWords(s.l.Card, s.sealedPath, left)
		goOn = "close the attempt first, with ritueel close " + name + " --reason \"<why>\""
		err = &BackendError{Reasons: []string{ReasonWrongPIN}, Msg: cause}
	case errors.Is(err, daycard.ErrTouchLost):
		cause = "the card does not keep the touch setting of the decryption slot, so its key may decrypt without a touch: " +
			"do not rely on the card for that until a load completes; if it happens again, use another card; " +
			"if you reset its OpenPGP application all the same, " + resetWarning + "; " + cause
	case errors.Is(err, daycard.ErrOtherPrivateKey):
		cause = "the backup holds another private key than the one of the certificate, and no PIN was sent; take the backup from an earlier commit, " +
			"or raise encryption_generation in the root file, and apply makes a new key"
	}
	msg := fmt.Sprintf("the ceremony history/%s stopped at %s: %s; %s; %s; %s; nothing was retried, and ritueel deleted nothing",
		name, step, cause, s.loadStands(w), s.loadCardStands(w, stop), goOn)
	return &StoppedError{Ceremony: s.plan.Name, Step: step, Attempt: w.attempt != notWritten && w.record != written, Msg: jsonset.Escape(msg), err: err}
}

// probeLoad looks at the disk for what a failed write leaves open. What cannot be read stays not known.
func (s *loadRun) probeLoad(w *loadProgress) {
	look := func(state *int, file string) {
		if *state != writeTried {
			return
		}
		switch _, err := fsx.ReadFile(s.in.Writer.FS, historyDir+"/"+s.plan.Name+"/"+file); {
		case err == nil:
			*state = written
		case errors.Is(err, fs.ErrNotExist):
			*state = notWritten
		}
	}
	look(&w.attempt, files.AttemptFile)
	look(&w.record, files.RecordFile)
}

// loadStands says what stands in the bundle after a stop.
func (s *loadRun) loadStands(w *loadProgress) string {
	name := "history/" + jsonset.EscapeExact(s.plan.Name)
	var words []string
	switch {
	case w.record == written:
		return name + " holds the whole ceremony, and its record closes the attempt"
	case w.attempt == notWritten:
		words = append(words, "the plan folder "+name+" may hold some or all of its files, and no attempt was written")
	case w.attempt == writeTried:
		words = append(words, "the plan folder "+name+" stands, and attempt.json may or may not stand in it")
	case w.overtaken:
		words = append(words, name+" holds the attempt of this run and no record of it, and the attempt may be closed by now")
	default:
		words = append(words, name+" holds an attempt that is open, and no record")
	}
	if w.transcript {
		words = append(words, "transcript.txt may stand")
	}
	if w.record == writeTried {
		words = append(words, "record.json may or may not stand")
	}
	return strings.Join(words, ", ")
}

// loadCardStands says what the card may hold after a stop.
func (s *loadRun) loadCardStands(w *loadProgress, stop *daycard.LoadStopError) string {
	switch {
	case w.loaded:
		return "the card holds the key, and only the record of it is not complete"
	case stop != nil:
		return "on the card: " + stop.Left.String()
	case w.sent:
		return "on the card: " + daycard.LoadUnsure.String()
	}
	return "nothing was written to the card"
}

// loadGoOn says how to go on after a stop: an open attempt is closed with ritueel close, and apply then runs the load again and completes it.
func (s *loadRun) loadGoOn(w *loadProgress) string {
	name := jsonset.EscapeExact(s.plan.Name)
	const again = "run ritueel apply again"
	closing := "close the attempt with ritueel close " + name + " --reason \"<why>\", and then " + again + ", which runs the load again and completes it"
	switch {
	case w.overtaken && w.loaded:
		return "another command changed the bundle while the card was loaded: the card holds the key, and this run wrote no record of that; " +
			"run ritueel check history and read what it says; then run ritueel status, close the attempt of this run if it is still open, and " +
			again + ": it finds the key on the card and records the load"
	case w.overtaken:
		return "another command may have changed the bundle during this run: run ritueel check history and read what it says; then run ritueel status, " +
			"close the attempt of this run if it is still open, and " + again
	case w.record == written:
		return "the ceremony has its record: run ritueel check history and read what it says before this bundle is used; commit the bundle"
	case w.record == writeTried:
		return "if record.json stands, it closes the attempt, and ritueel check history says so; if not, " + closing
	case w.attempt == writeTried:
		return "if attempt.json stands, " + closing + "; if not, " + again
	case w.attempt == notWritten:
		return "no attempt was opened, so nothing needs closing; " + again
	}
	return closing
}
