package ceremony

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the run of an answer to a request for card secrets. It uses no card. A line of the console never holds a secret. Nothing is
// retried. The answer is never written over a file and never removed.

// CardAnswerPrompts is what the run of an answer asks a person at a terminal. Each call asks once. The run wipes every secret that it gets.
type CardAnswerPrompts interface {
	// SourcePassphrase asks for the passphrase of the sealed file at the path. again is true after one that did not open it.
	SourcePassphrase(ctx context.Context, path string, again bool) ([]byte, error)
	// NewHandOverPassphrase asks for the passphrase of the answer, typed twice.
	NewHandOverPassphrase(ctx context.Context) ([]byte, error)
}

// CardAnswerIn is what the run of an answer takes from outside the bundle.
type CardAnswerIn struct {
	// Prompts is required.
	Prompts CardAnswerPrompts
}

// cardAnswerRun is one run of an answer.
type cardAnswerRun struct {
	*run
	a *files.CardSecretsAnswerPlan

	source     []byte // the bytes of the sealed file
	generation int
	sealedBy   string // the ceremony that wrote it, as the history says
	// sourcePass opens the sealed file, handOver seals the answer, and content is what the answer holds.
	sourcePass, handOver []byte
	content              *software.CardSecrets
	answerSHA            string
	wrote                cardAnswerProgress
}

// cardAnswerProgress is what the run knows it wrote, for the words of a stop: notWritten, writeTried or written.
type cardAnswerProgress struct {
	attempt, answer, record int
}

// release wipes every secret of the run. It is safe on a run that holds only some of them.
func (s *cardAnswerRun) release() {
	clear(s.sourcePass)
	clear(s.handOver)
	s.content.Wipe()
}

// runCardAnswer is apply of the plan of an answer. Every fault from the attempt on is a [*StoppedError].
func (r *run) runCardAnswer() (*Done, error) {
	if !wanted.CardBornKeys() || isNilValue(r.in.CardAnswer.Prompts) {
		return nil, fmt.Errorf("%w: the run of an answer to a request for card secrets; apply --plan-only makes its plan, and nothing was written", ErrNotBuilt)
	}
	s := &cardAnswerRun{run: r}
	defer s.release()
	if err := s.prepare(); err != nil {
		return nil, err
	}
	return s.attemptAndAnswer()
}

// prepare is the run up to the attempt: everything that can refuse, the confirmation and the passphrases.
func (s *cardAnswerRun) prepare() error {
	if err := s.begin(); err != nil {
		return err
	}
	if err := s.judge(); err != nil {
		return err
	}
	data, err := s.readSealed(s.a.Source.Path, s.a.Source.SHA256)
	if err != nil {
		return err
	}
	s.source = data
	if s.in.Saved {
		if err := checkVersion(s.in.Env, s.plan); err != nil {
			return err
		}
	}
	if err := checkClock(s.in.Env, s.plan); err != nil {
		return err
	}
	// the copies of the wanted files are taken as a set-up takes them
	common := &setupRun{run: s.run}
	if _, err := common.setupCopies(); err != nil {
		return err
	}
	if err := s.show(); err != nil {
		return err
	}
	s.limitShown = false // the words of an answer hold no accepted limit
	if err := s.confirm(); err != nil {
		return err
	}
	now, err := s.in.Env.now()
	if err != nil {
		return err
	}
	s.confirmed = timeText(now)
	if err := s.checkConsole(); err != nil {
		return err
	}
	if err := s.ask(); err != nil {
		return err
	}
	if err := s.checkConsole(); err != nil {
		return err
	}
	if err := checkClock(s.in.Env, s.plan); err != nil {
		return err
	}
	return s.writePlanFolder()
}

// begin judges the input that needs no file.
func (s *cardAnswerRun) begin() error {
	switch {
	case s.ctx == nil:
		return errors.New("ceremony: there is no context")
	case s.ctx.Err() != nil:
		return s.ctx.Err()
	case s.in.Writer == nil || s.in.Writer.FS == nil:
		return errors.New("ceremony: there is no bundle folder to run in")
	case s.in.Env.Out == nil || !consoleMade(s.in.Env.Out):
		return errors.New("ceremony: there is no console, and a person must read the plan before it is confirmed")
	}
	s.console = s.in.Env.Out
	own, err := ReadPlanOut(s.in.Plan.JSON)
	if err != nil {
		return fmt.Errorf("the plan is refused by its reader, and nothing was written: %w", err)
	}
	if own.SHA256 != s.in.Plan.SHA256 || !own.AnswersCardSecrets() || own.Plan == nil {
		return ownf("the plan is not the plan of an answer, or its digest is not the digest of its bytes; nothing was written")
	}
	s.plan, s.a = own, own.CardSecretsAnswer
	return nil
}

// judge judges the state of the bundle, before the questions and again just before the attempt. It writes nothing.
func (s *cardAnswerRun) judge() error {
	fsys := s.in.Writer.FS
	insp, err := inspect(s.ctx, fsys)
	if err != nil {
		return err
	}
	st := insp.State
	if err := refuseWhileOpenPersonal(fsys, st); err != nil {
		return err
	}
	if err := checkCardAnswerStale(s.ctx, fsys, s.in.Env, s.plan); err != nil {
		return err
	}
	if s.in.Saved {
		if err := refuseUsedPlan(fsys, s.plan.Name); err != nil {
			return err
		}
	}
	facts, err := personalstate.ReadFacts(fsys, st)
	if err != nil {
		return factsError(err)
	}
	source, err := cardAnswerSource(facts, s.a)
	if err != nil {
		return err
	}
	s.generation, s.sealedBy, s.recordsBefore = int(source.Generation), source.Ceremony, st.Records
	return nil
}

// ask asks for the passphrase of the sealed file, then for the hand-over passphrase.
func (s *cardAnswerRun) ask() error {
	name := jsonset.EscapeExact(s.a.Source.Path)
	from := sealedPassphraseSource{ask: s.in.CardAnswer.Prompts.SourcePassphrase}
	err := s.askSealed(s.a.Source.Path, from, func(pass []byte) (bool, error) {
		opened, err := software.OpenPIVCardSecrets(pass, s.source, software.SecretsOfCard(s.a.Card, s.a.Serial, s.generation))
		switch {
		case errors.Is(err, software.ErrWrongPassphrase), errors.Is(err, software.ErrPassphrase):
			return true, nil
		case err != nil:
			return false, refused(ReasonSealedWrong, "the file %s does not open as the sealed file of this root card, of this generation", name)
		}
		defer opened.Wipe()
		if opened.Ceremony != s.sealedBy {
			return false, refused(ReasonSealedWrong, "the file %s is of another ceremony than the one that the history names; restore it from a copy of the bundle", name)
		}
		s.sourcePass = slices.Clone(pass)
		return false, s.take(opened)
	})
	if err != nil {
		return err
	}
	s.handOver, err = s.newSealedPassphrase(func(ctx context.Context) ([]byte, error) {
		pass, err := s.in.CardAnswer.Prompts.NewHandOverPassphrase(ctx)
		if err == nil && subtle.ConstantTimeCompare(pass, s.sourcePass) == 1 {
			clear(pass)
			return nil, software.RuleRefusal("it is the passphrase of the sealed file")
		}
		return pass, err
	}, "so nothing was written")
	return err
}

// take makes the content of the answer: the secrets of the opened file under the card file name and generation of the request, and the name of this
// ceremony.
func (s *cardAnswerRun) take(opened *software.CardSecrets) error {
	s.content = &software.CardSecrets{Card: s.a.ForCard, Serial: s.a.Serial, Generation: int(s.a.Generation), Ceremony: s.plan.Name}
	for _, x := range opened.Secrets {
		s.content.Secrets = append(s.content.Secrets, software.NewCardSecret(x.Application, x.Name, slices.Clone(x.Value())))
	}
	return nil
}

// writePlanFolder writes the plan folder of a direct apply, and then judges the state of the bundle a second time.
func (s *cardAnswerRun) writePlanFolder() error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	if !s.in.Saved {
		if err := s.folder.WritePlan(s.plan.JSON, s.copies); err != nil {
			if errors.Is(err, fs.ErrExist) {
				return fmt.Errorf("a plan was made in the same second, and the folder history/%s exists already; run apply again a second later; nothing was written: %w", jsonset.EscapeExact(s.plan.Name), err)
			}
			return s.stop(StepWritePlan, err)
		}
	}
	err := s.judge()
	if err == nil || s.in.Saved {
		return err
	}
	return s.stop(StepAttempt, err)
}

// attemptAndAnswer is the run from the attempt on: the attempt, the answer, which is read back and opened, the transcript and the record.
func (s *cardAnswerRun) attemptAndAnswer() (*Done, error) {
	now, err := s.in.Env.now()
	if err != nil {
		return nil, s.stop(StepAttempt, err)
	}
	if err := s.ctx.Err(); err != nil {
		return nil, s.stop(StepAttempt, err)
	}
	s.started = timeText(now)
	if _, err := s.folder.Start(files.Attempt{Version: files.FormatVersion, Ceremony: s.plan.Name, PlanSHA256: s.plan.SHA256, StartedAt: s.started}); err != nil {
		if errors.Is(err, ErrAttemptExists) {
			return nil, &RefusedError{Reasons: []string{ReasonPlanUsed},
				Msg: fmt.Sprintf("history/%s holds an attempt already, so another run of this plan was first", jsonset.EscapeExact(s.plan.Name))}
		}
		s.wrote.attempt = writeTried
		return nil, s.stop(StepAttempt, err)
	}
	s.wrote.attempt = written
	if err := s.lookAgainSetup(); err != nil {
		return nil, s.stop(StepLookAgain, err)
	}
	if step, err := s.seal(); err != nil {
		return nil, s.stop(step, err)
	}
	return s.record()
}

// seal seals the content, writes the answer beside the request, never over a file, reads it back and opens it. It returns the step that failed.
func (s *cardAnswerRun) seal() (step string, err error) {
	if err := s.ctx.Err(); err != nil {
		return StepSeal, err
	}
	data, err := software.SealCardSecrets(s.handOver, s.content)
	if err != nil {
		return StepSeal, err
	}
	s.answerSHA, s.wrote.answer = files.Digest(data), writeTried
	if err := s.in.Writer.WriteFile(s.a.Writes, data, sealedFileMode); err != nil {
		if errors.Is(err, fs.ErrExist) {
			s.wrote.answer = notWritten
			return StepSeal, ownErr(err, "a file of the name %s stands already, and it was not changed", jsonset.EscapeExact(s.a.Writes))
		}
		return StepSeal, err
	}
	s.wrote.answer = written
	back, err := fsx.ReadFile(s.in.Writer.FS, s.a.Writes)
	if err != nil {
		return StepReadBack, err
	}
	if files.Digest(back) != s.answerSHA {
		return StepReadBack, ownf("the file on the disk is not the file that was sealed")
	}
	opened, err := software.OpenCardSecretsAnswer(s.handOver, back, s.a.ForCard, s.a.Serial, int(s.a.Generation))
	if err != nil {
		return StepReadBack, err
	}
	defer opened.Wipe()
	if !software.SameCardSecrets(s.content, opened) {
		return StepReadBack, ownf("the file holds other content than what was sealed")
	}
	s.console.Err("the answer is sealed in %s; the file was read back and opened", jsonset.EscapeExact(s.a.Writes))
	return "", nil
}

// record writes the transcript and the record, and checks them. Every fault is a stop.
func (s *cardAnswerRun) record() (*Done, error) {
	if err := s.closeSetupJournals(); err != nil {
		return nil, s.stop(StepJournals, err)
	}
	tb, err := s.console.Transcript()
	if err != nil {
		return nil, s.stop(StepTranscript, err)
	}
	if err := s.folder.WriteTranscript(tb); err != nil {
		return nil, s.stop(StepTranscript, err)
	}
	if err := s.lookBeforeRecord(); err != nil {
		return nil, s.stop(StepLookAgain, err)
	}
	now, err := s.in.Env.now()
	if err != nil {
		return nil, s.stop(StepRecord, err)
	}
	s.wrote.record = writeTried
	rb, err := s.folder.Record(RecordIn{
		Command:          files.CommandApply,
		Outcome:          files.OutcomeCompleted,
		PrevRecordSHA256: s.plan.Plan.LastRecordSHA256,
		StartedAt:        s.started,
		FinishedAt:       timeText(now),
		Confirmation:     &files.Confirmation{By: s.in.Confirm.by(), At: s.confirmed},
		RanOn:            RanOnWorkstation,
		LimitShown:       s.limitShown,
	})
	if err != nil {
		return nil, s.stop(StepRecord, err)
	}
	s.wrote.record = written
	done, err := s.check(rb)
	if err != nil {
		return nil, s.stop(StepCheck, err)
	}
	return done, nil
}

// check reads the record again and runs the check of the history, which must be clean, one record longer and end at the new record.
func (s *cardAnswerRun) check(rb []byte) (*Done, error) {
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
	rec, err := files.ReadRecord(disk)
	if err != nil {
		return nil, ownErr(err, "the record is refused by its reader")
	}
	if a := rec.CardSecretsAnswer; a == nil || a.AnswerSHA256 != s.answerSHA || a.RequestSHA256 != s.a.Request.SHA256 {
		return nil, ownf("the record names another answer or another request than those of this ceremony")
	}
	rep, err := history.Check(ctx, fsys)
	if err != nil {
		return nil, ownErr(err, "the history check could not run on the bundle that was written")
	}
	if !rep.Clean() || rep.Records != s.recordsBefore+1 || len(rep.Ends) != 1 || rep.Ends[0] != files.Digest(rb) {
		return nil, ownf("the ceremony wrote a bundle that its own check refuses: run ritueel check history")
	}
	for _, f := range rep.Notices() {
		s.console.Err("check history notice: %s", f.Line())
	}
	done := &Done{Ceremony: s.plan.Name, RecordPath: recPath, RecordSHA256: files.Digest(disk), End: rep.Ends[0], Records: rep.Records,
		EndLine: rep.EndLine(), NextSteps: []NextStep{{Code: stepNextCommit,
			Text: "commit the bundle without the answer " + jsonset.EscapeExact(s.a.Writes) + ", and take that file to the second bundle"}}}
	s.console.Err("ceremony %s is recorded: %s, digest %s", done.Ceremony, done.RecordPath, done.RecordSHA256)
	s.console.Err("the answer is %s; give the hand-over passphrase only to the person who asked you", jsonset.EscapeExact(s.a.Writes))
	for _, step := range done.NextSteps {
		s.console.Err("next: %s", step.Text)
	}
	s.console.Out("%s", done.EndLine)
	return done, nil
}

// stop is the stop of a step of an answer: the step and what failed, what stands in the bundle and how to go on.
func (s *cardAnswerRun) stop(step string, err error) error {
	var already *StoppedError
	if errors.As(err, &already) {
		return err
	}
	w := &s.wrote
	probe := func(state *int, path string) {
		if *state != writeTried {
			return
		}
		switch _, err := fsx.ReadFile(s.in.Writer.FS, path); {
		case err == nil:
			*state = written
		case errors.Is(err, fs.ErrNotExist):
			*state = notWritten
		}
	}
	dir := historyDir + "/" + s.plan.Name + "/"
	probe(&w.attempt, dir+files.AttemptFile)
	probe(&w.answer, s.a.Writes)
	probe(&w.record, dir+files.RecordFile)

	answer := jsonset.EscapeExact(s.a.Writes)
	stands := "no answer was written"
	switch w.answer {
	case written:
		stands = "the answer " + answer + " stands"
	case writeTried:
		stands = "whether the answer " + answer + " stands is not known"
	}
	var way string
	switch {
	case w.record == written:
		way = "the record stands: run ritueel check history and read what it says"
	case w.attempt == notWritten:
		way = "no attempt was written: run apply again"
	case w.answer == notWritten:
		way = "run ritueel close with the name of this ceremony, then ritueel apply again"
	default:
		way = "run ritueel close with the name of this ceremony, delete " + answer + " by hand, then run ritueel apply again"
	}
	// a write that failed leaves its temporary file, which holds what was sealed: it was made by this run, so it is deleted by hand
	if s.answerSHA != "" && mayHoldTemporaryName(s.in.Writer.FS, path.Dir(s.a.Writes)) {
		way += "; " + answerTemporaryWords(s.a.Writes)
	}
	msg := fmt.Sprintf("the ceremony history/%s stopped at %s: %s; %s; no card was used; %s; nothing was retried, and ritueel deleted nothing",
		jsonset.EscapeExact(s.plan.Name), step, causeText(err), stands, way)
	return &StoppedError{Ceremony: s.plan.Name, Step: step, Attempt: w.attempt != notWritten && w.record != written, Msg: jsonset.Escape(msg), err: err}
}
