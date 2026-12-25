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
)

// This file is the run of a set-up after the card: the two empty journals are closed, the transcript and the ceremony record are written, and what stands
// is checked. The record lists one artifact, the sealed file, and holds no root, trust sequence or signature. From here on a cancelled context is not
// looked at: the card is changed, and the record of it is written.

// stepNextCommit is the code of the one next step of a set-up.
const stepNextCommit = "commit-and-back-up"

// recordSetup writes the transcript and the record, checks them and returns what was done. Every fault is a stop.
func (s *setupRun) recordSetup() (*Done, error) {
	w := &s.wroteSetup
	if err := s.closeSetupJournals(); err != nil {
		return nil, s.stopSetup(StepJournals, err)
	}
	s.console.Err("checked: the card took the Admin PIN of the sealed file")
	s.console.Err("writes: the record of this ceremony, which lists %s", jsonset.EscapeExact(s.path))
	tb, err := s.console.Transcript()
	if err != nil {
		return nil, s.stopSetup(StepTranscript, err)
	}
	w.transcript = true
	if err := s.folder.WriteTranscript(tb); err != nil {
		return nil, s.stopSetup(StepTranscript, err)
	}
	// No line is printed from here to the write of the record.
	if err := s.lookBeforeRecord(); err != nil {
		w.overtaken = errors.Is(err, errBundleChanged)
		return nil, s.stopSetup(StepLookAgain, err)
	}
	now, err := s.in.Env.now()
	if err != nil {
		return nil, s.stopSetup(StepRecord, err)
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
	})
	if err != nil {
		return nil, s.stopSetup(StepRecord, err)
	}
	w.record = written
	done, err := s.setupSelfCheck(rb)
	if err != nil {
		return nil, s.stopSetup(StepCheck, err)
	}
	return done, nil
}

// closeSetupJournals closes the two journals and reads them back: a set-up and a load write no line in either.
func (s *run) closeSetupJournals() error {
	if err := s.folder.End(); err != nil {
		return err
	}
	for _, name := range []string{files.BirthsFile, files.SignaturesFile} {
		lines, partial, err := fsx.ReadJournal(s.in.Writer.FS, historyDir+"/"+s.plan.Name+"/"+name)
		if err != nil {
			return err
		}
		if len(lines) != 0 || len(partial) != 0 {
			return ownf("%s is not empty, and a set-up or a load makes no key and signs nothing", name)
		}
	}
	return nil
}

// setupSelfCheck reads the record again, runs the check of the history, which must be clean, one record longer and end at the new record, and reads the
// sealed file of the card as the next ceremony finds it, which must be the file of this one. Then it prints the result.
func (s *setupRun) setupSelfCheck(rb []byte) (*Done, error) {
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
	if len(rec.Artifacts) != 1 || rec.Artifacts[0].Path != s.path || s.s.Finishes != nil && rec.Artifacts[0] != *s.s.Finishes {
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
	// without the adoptions of root cards, so that one of them cannot refuse the card that was just set up (part 11b moves this into the reader)
	facts, _, err := adoptionFacts(fsys, insp.State)
	if err != nil {
		return nil, ownErr(err, "the history does not give the sealed file of the card")
	}
	if current := facts.SealedOf(s.s.Card, s.s.Serial).Current; current == nil || current.Path != s.path || current.SHA256 != rec.Artifacts[0].SHA256 {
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
			Text: "commit the bundle and back it up now: the sealed file is the only copy of the Admin PIN of the card"}},
	}
	s.console.Err("ceremony %s is recorded: %s, digest %s", done.Ceremony, done.RecordPath, done.RecordSHA256)
	s.console.Err("the Admin PIN of the card %s is set; it is sealed in %s", jsonset.EscapeExact(s.s.Card), jsonset.EscapeExact(s.path))
	for _, step := range done.NextSteps {
		s.console.Err("next: %s", step.Text)
	}
	s.console.Out("%s", done.EndLine)
	return done, nil
}
