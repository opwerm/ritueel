package ceremony

import (
	"bytes"
	"context"
	"errors"
	"slices"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/personalstate"
)

// This file is the run of an adoption after the card: the two empty journals are closed, the transcript and the ceremony record are written, and
// what stands is checked. The record lists one artifact, the sealed file.

// recordRootCard writes the transcript and the record, checks them and returns what was done. Every fault is a stop.
func (s *rootCardRun) recordRootCard() (*Done, error) {
	w := &s.wroteAdoption
	if err := s.closeSetupJournals(); err != nil {
		return nil, s.stopRootCard(StepJournals, err)
	}
	s.console.Err("writes: the record of this ceremony, which lists %s", jsonset.EscapeExact(s.path))
	tb, err := s.console.Transcript()
	if err != nil {
		return nil, s.stopRootCard(StepTranscript, err)
	}
	w.transcript = true
	if err := s.folder.WriteTranscript(tb); err != nil {
		return nil, s.stopRootCard(StepTranscript, err)
	}
	// No line is printed from here to the write of the record.
	if err := s.lookBeforeRecord(); err != nil {
		w.overtaken = errors.Is(err, errBundleChanged)
		return nil, s.stopRootCard(StepLookAgain, err)
	}
	now, err := s.in.Env.now()
	if err != nil {
		return nil, s.stopRootCard(StepRecord, err)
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
		Artifacts:        []string{s.path},
		CardFirmware:     s.state.Firmware,
	})
	if err != nil {
		return nil, s.stopRootCard(StepRecord, err)
	}
	w.record = written
	done, err := s.checkAdoption(rb)
	if err != nil {
		return nil, s.stopRootCard(StepCheck, err)
	}
	return done, nil
}

// checkAdoption reads the record again, runs the check of the history, which must be clean, one record longer and end at the new record, and
// reads the sealed file of the card as the next ceremony finds it, which must be the file of this one. Only then is the run said to be done.
func (s *rootCardRun) checkAdoption(rb []byte) (*Done, error) {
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
	if len(rec.Artifacts) != 1 || rec.Artifacts[0].Path != s.path || s.a.Finishes != nil && rec.Artifacts[0] != *s.a.Finishes {
		return nil, ownf("the record lists another file than the sealed file of this ceremony")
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
		return nil, ownErr(err, "the history does not give the sealed file of the card")
	}
	if current := facts.RootCards[s.a.Serial].Current; current == nil || current.File != rec.Artifacts[0] {
		return nil, ownf("the history does not give the sealed file of this ceremony as that of the card")
	}
	for _, f := range rep.Notices() {
		s.console.Err("check history notice: %s", f.Line())
	}
	done := &Done{
		Ceremony:     s.plan.Name,
		RecordPath:   recPath,
		RecordSHA256: files.Digest(disk),
		Artifacts:    slices.Clone(rec.Artifacts),
		End:          rep.Ends[0],
		Records:      rep.Records,
		EndLine:      rep.EndLine(),
		NextSteps: []NextStep{{Code: stepNextCommit,
			Text: copyBundleWords + ": the sealed file is the only copy of the PUK and of the management key; " + commitLaterWords}},
	}
	s.console.Err("ceremony %s is recorded: %s, digest %s", done.Ceremony, done.RecordPath, done.RecordSHA256)
	s.console.Err("the root card %s is adopted; its PUK and management key are sealed in %s; its PIN is as you set it",
		jsonset.EscapeExact(s.a.Card), jsonset.EscapeExact(s.path))
	for _, step := range done.NextSteps {
		s.console.Err("next: %s", step.Text)
	}
	s.console.Out("%s", done.EndLine)
	return done, nil
}
