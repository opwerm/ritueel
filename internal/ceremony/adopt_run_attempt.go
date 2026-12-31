package ceremony

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"syscall"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keydir"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/personalset"
)

// This file is the run of an adoption AFTER its attempt is opened (record 0008, rule 5): the attempt, the make step, the
// journals, the transcript, the artifacts, the record and the self-check, each a stop with its own words when it fails.

// The steps of the run of an adoption after the make step's own five, which a [*StoppedError] names in its Step. StepAdoptInput
// is a fault that the make step found in its own input after the attempt was opened, before it wrote anything.
const (
	StepWritePlan  = "write-plan"
	StepAttempt    = "attempt"
	StepAdoptInput = "adopt-input"
	StepJournals   = "journals"
	StepTranscript = "transcript"
	StepArtifacts  = "artifacts"
	StepRecord     = "record"
	StepCheck      = "check"
)

// adoptProgress is what the run of an adoption knows it wrote, for the words of a stop.
type adoptProgress struct {
	attempt  int // 0 no attempt tried, 1 the write was tried, 2 written
	made     *AdoptionMade
	arts     *AdoptedArtifacts
	tried    map[string]bool // transcript, root.json, set, record: a write was tried
	recorded bool
	// late: the look just before the record failed; overtaken: it found the bundle not as this run left it.
	late, overtaken bool
}

func (a *adoptProgress) try(what string) {
	if a.tried == nil {
		a.tried = map[string]bool{}
	}
	a.tried[what] = true
}

// runAdoption is the run of an adoption: [run.prepareAdoption], and then, in this order: the input of the make step once more,
// the attempt (11), the make step (12), the journals (13), the transcript (14), the artifacts (15), the record (16) and the
// self-check (17). The value that the preparation holds is released when the run ends, whatever happens: the make step wipes
// only the verified plan. Every fault from the attempt on is a [*StoppedError] (exit code 1), also one whose cause is a refusal.
func (r *run) runAdoption() (*Done, error) {
	prep, err := r.prepareAdoption()
	if err != nil {
		return nil, err
	}
	defer prep.Release()
	label := r.plan.Adoption.Label
	// A clock edge or a cancel after the last judgement of the preparation must not reach the make step with the attempt open.
	if _, err := checkAdoptionInput(r.ctx, r.in.Env, prep.Store, prep.Verified, prep.Confirmed, label); err != nil {
		return nil, r.beforeAttempt(err)
	}
	now, err := r.in.Env.now()
	if err != nil {
		return nil, r.beforeAttempt(err)
	}
	// every refusal comes before the attempt: the context is looked at once more, after the input was judged and the clock was read, and right before the attempt is
	// written; a context that ended there ends the run with no attempt
	if err := r.ctx.Err(); err != nil {
		return nil, r.beforeAttempt(err)
	}
	r.started = timeText(now)
	ad := &adoptProgress{}
	r.ad = ad
	trace, err := r.folder.Start(files.Attempt{Version: files.FormatVersion, Ceremony: r.plan.Name, PlanSHA256: r.plan.SHA256, Root: label, StartedAt: r.started})
	if err != nil {
		if errors.Is(err, ErrAttemptExists) {
			return nil, &RefusedError{
				Reasons: []string{ReasonPlanUsed},
				Msg: fmt.Sprintf("history/%s holds an attempt already, so another run of this plan was first; this run wrote no attempt and made no key, and the attempt of the other run was not changed; look at the folder and at ritueel check history",
					jsonset.EscapeExact(r.plan.Name)),
			}
		}
		ad.attempt = 1
		return nil, r.adoptStop(StepAttempt, err)
	}
	ad.attempt = 2
	// the run looks again, now that its attempt stands and before the key is made: it is the only run of this bundle, or it stops with no key and no signature
	if err := r.lookAgain(); err != nil {
		return nil, r.adoptStop(StepLookAgain, err)
	}
	made, err := MakeAdoption(r.ctx, AdoptMakeIn{Env: r.in.Env, Store: prep.Store, Plan: prep.Verified, Confirmed: prep.Confirmed, Label: label, Trace: trace})
	if err != nil {
		return nil, r.adoptMakeStop(err)
	}
	ad.made = made
	if err := r.closeAdoptionJournals(made); err != nil {
		return nil, err
	}
	if err := r.writeAdoptionTranscript(made); err != nil {
		return nil, err
	}
	// The last moment to stop. What follows writes the root file and the trust set, and close does not settle a run that stopped
	// between them and the record: the bundle would take no other ceremony. So a cancel is not heard from here on.
	if err := r.ctx.Err(); err != nil {
		return nil, r.adoptStop(StepArtifacts, err)
	}
	r.ctx = context.WithoutCancel(r.ctx)
	arts, err := r.writeAdoptedArtifacts(prep, made)
	if err != nil {
		return nil, err
	}
	// the last look before the record, as in the other runs: another command may have written while this run worked
	if err := r.lookBeforeRecord(); err != nil {
		ad.late, ad.overtaken = true, errors.Is(err, errBundleChanged)
		return nil, r.adoptStop(StepLookAgain, err)
	}
	rb, err := r.recordAdoption(prep, made, arts)
	if err != nil {
		return nil, err
	}
	return r.adoptionSelfCheck(made, arts, rb)
}

// beforeAttempt turns a fault found before the attempt is opened into the error of the run: a refusal stays a refusal, and says
// that this run wrote the plan folder when it did; any other fault of a direct apply is a stop that says what stands.
func (r *run) beforeAttempt(err error) error {
	var refused *RefusedError
	if errors.As(err, &refused) {
		if r.in.Saved {
			return err
		}
		msg := strings.TrimSuffix(refused.Msg, "; nothing was written")
		msg += fmt.Sprintf("; this run wrote the plan folder history/%s before it found this, and wrote no attempt and made no key", jsonset.EscapeExact(r.plan.Name))
		return &RefusedError{Reasons: slices.Clone(refused.Reasons), Msg: msg}
	}
	if r.in.Saved || errors.Is(err, ErrNotConfirmed) {
		return err
	}
	r.ad = &adoptProgress{}
	return r.adoptStop(StepAttempt, err)
}

// closeAdoptionJournals is step 13: the journals are closed and read back, the journal of births is empty, and the lines of
// the journal of signatures are the made signatures.
func (r *run) closeAdoptionJournals(made *AdoptionMade) error {
	if err := r.ctx.Err(); err != nil {
		return r.adoptStop(StepJournals, err)
	}
	if err := r.folder.End(); err != nil {
		return r.adoptStop(StepJournals, err)
	}
	dir := historyDir + "/" + r.plan.Name + "/"
	var read [2]JournalRead
	for i, name := range []string{files.BirthsFile, files.SignaturesFile} {
		lines, partial, err := fsx.ReadJournal(r.in.Writer.FS, dir+name)
		if err != nil {
			return r.adoptStop(StepJournals, err)
		}
		read[i] = JournalRead{Lines: lines, Partial: partial}
	}
	if err := CheckAdoptionJournals(r.plan, made, read[0], read[1]); err != nil {
		return r.adoptStop(StepJournals, err)
	}
	return nil
}

// writeAdoptionTranscript is step 14: what was printed, with the lines of the checks that passed and of what will be written.
// It holds no passphrase and no packet. No line is printed from here to the write of the record.
func (r *run) writeAdoptionTranscript(made *AdoptionMade) error {
	r.console.Err("checked: %s", strings.Join(made.Checked, ", "))
	r.console.Err("writes: %s", strings.Join(adoptionWrites(made.Label, made.Fingerprint, r.plan.Adoption.Reasons), ", "))
	tb, err := r.console.Transcript()
	if err != nil {
		return r.adoptStop(StepTranscript, err)
	}
	r.ad.try("transcript")
	if err := r.folder.WriteTranscript(tb); err != nil {
		return r.adoptStop(StepTranscript, err)
	}
	return nil
}

// writeAdoptedArtifacts is step 15: roots/, roots/<label>/ and trust/ are made where they are absent, root.json is written, read
// back and judged on the bytes that were read, and the personal trust set is written last, whole or not at all, and judged
// against the digest that the make step returned and never a file. Last, before any record is written, the stored revocations are
// held to root.json and the kept key is checked once more by the store itself, which opens the key file and signs once: a fault
// of either is a stop with an open attempt and no record.
func (r *run) writeAdoptedArtifacts(prep *adoptionPrep, made *AdoptionMade) (*AdoptedArtifacts, error) {
	if err := r.ctx.Err(); err != nil {
		return nil, r.adoptStop(StepArtifacts, err)
	}
	arts, err := BuildAdoptedArtifacts(r.plan, made)
	if err != nil {
		return nil, r.adoptStop(StepArtifacts, err)
	}
	r.ad.arts = arts
	w := r.in.Writer
	r.ad.try("folders")
	if err := r.ensureDir(rootsDir); err != nil {
		return nil, r.adoptStop(StepArtifacts, err)
	}
	// the folder of a closed attempt of this label may stand, empty
	if err := r.ensureDir(rootsDir + "/" + made.Label); err != nil {
		return nil, r.adoptStop(StepArtifacts, err)
	}
	r.ad.try("root.json")
	if err := w.WriteFile(arts.RootJSONPath, arts.RootJSON, fileMode); err != nil {
		return nil, r.adoptStop(StepArtifacts, err)
	}
	back, err := fsx.ReadFile(w.FS, arts.RootJSONPath)
	if err != nil {
		return nil, r.adoptStop(StepArtifacts, err)
	}
	if err := CheckAdoptedRootJSON(back, r.plan, made); err != nil {
		return nil, r.adoptStop(StepArtifacts, err)
	}
	if err := r.ensureDir(trustDir); err != nil {
		return nil, r.adoptStop(StepArtifacts, err)
	}
	r.ad.try("set")
	if err := arts.WriteSet(w); err != nil {
		return nil, r.adoptStop(StepArtifacts, err)
	}
	if err := CheckAdoptedSet(w.FS, arts.SetDir, made.Fingerprint, made.CertificateSHA256); err != nil {
		return nil, r.adoptStop(StepArtifacts, err)
	}
	if err := CheckStoredRevocations(r.ctx, prep.Store, made.Label, back); err != nil {
		return nil, r.adoptStop(StepArtifacts, &checkFault{what: checkRevocations, err: err})
	}
	a := r.plan.Adoption
	created, err := time.Parse(time.RFC3339, a.Created)
	if err != nil {
		return nil, r.adoptStop(StepArtifacts, &checkFault{what: checkKeyFile, err: err})
	}
	want := software.Expect{Fingerprint: a.Fingerprint, Created: created.UTC(), Cert: made.Certificate}
	if err := guardMake("key store", func() error { return prep.Store.CheckAdopted(r.ctx, made.Label, want) }); err != nil {
		return nil, r.adoptStop(StepArtifacts, &checkFault{what: checkKeyFile, err: err})
	}
	return arts, nil
}

// recordAdoption is step 16: the ceremony record, last, with the confirmation and its time from the preparation.
func (r *run) recordAdoption(prep *adoptionPrep, made *AdoptionMade, arts *AdoptedArtifacts) ([]byte, error) {
	if err := r.ctx.Err(); err != nil {
		return nil, r.adoptStop(StepRecord, err)
	}
	now, err := r.in.Env.now()
	if err != nil {
		return nil, r.adoptStop(StepRecord, err)
	}
	root := made.Record
	r.ad.try("record")
	rb, err := r.folder.Record(RecordIn{
		Command:          files.CommandApply,
		Outcome:          files.OutcomeCompleted,
		PrevRecordSHA256: r.plan.Plan.LastRecordSHA256,
		StartedAt:        r.started,
		FinishedAt:       timeText(now),
		Root:             &root,
		Confirmation:     &files.Confirmation{By: r.in.Confirm.by(), At: prep.ConfirmedAt},
		RanOn:            RanOnWorkstation,
		LimitShown:       r.limitShown,
		Artifacts:        arts.Paths(),
		Revocations:      arts.Revocations,
	})
	if err != nil {
		return nil, r.adoptStop(StepRecord, err)
	}
	r.ad.recorded = true
	return rb, nil
}

// adoptionSelfCheck is step 17: the record is read again and held to what was written; the personal set is judged against the
// digest of its certificate IN THE RECORD; the history check of the whole bundle is clean and ends at this record. (The stored
// revocations and the kept key were checked before the record, since a record says that the key was adopted.) Then the result.
func (r *run) adoptionSelfCheck(made *AdoptionMade, arts *AdoptedArtifacts, rb []byte) (*Done, error) {
	w := r.in.Writer
	recPath := historyDir + "/" + r.plan.Name + "/" + files.RecordFile
	stop := func(what string, err error) error { return r.adoptStop(StepCheck, &checkFault{what: what, err: err}) }
	disk, err := fsx.ReadFile(w.FS, recPath)
	if err != nil {
		return nil, stop(checkRecord, err)
	}
	if !bytes.Equal(disk, rb) {
		return nil, stop(checkRecord, &adoptFault{msg: "record.json on disk is not what was written"})
	}
	rec, err := files.ReadRecord(disk)
	if err != nil {
		return nil, stop(checkRecord, err)
	}
	certPath := arts.SetDir + "/" + made.Fingerprint + personalset.CertificateExt
	i := slices.IndexFunc(rec.Artifacts, func(f files.FileRef) bool { return f.Path == certPath })
	if i < 0 {
		return nil, stop(checkRecord, &adoptFault{msg: "the record does not list the certificate"})
	}
	if err := CheckAdoptedSet(w.FS, arts.SetDir, made.Fingerprint, rec.Artifacts[i].SHA256); err != nil {
		return nil, stop(checkTrustSet, err)
	}
	rep, err := history.Check(r.ctx, w.FS)
	if err != nil {
		return nil, stop(checkHistory, err)
	}
	if !rep.Clean() || rep.Records != r.recordsBefore+1 || len(rep.Ends) != 1 || rep.Ends[0] != files.Digest(rb) {
		return nil, stop(checkHistory, errAdoptedBundleRefused)
	}
	for _, f := range rep.Notices() {
		r.console.Err("check history notice: %s", f.Line())
	}
	a := r.plan.Adoption
	done := &Done{
		Ceremony:      r.plan.Name,
		RecordPath:    recPath,
		RecordSHA256:  files.Digest(disk),
		Artifacts:     slices.Clone(rec.Artifacts),
		TrustSequence: rec.TrustSequence,
		TrustSet:      arts.SetDir,
		Roots:         []RootInfo{{Label: made.Label, Store: storeSoftware, OpenPGPFingerprint: made.Fingerprint, NotAfter: a.ValidUntil, Test: r.plan.testKey()}},
		End:           rep.Ends[0],
		Records:       rep.Records,
		EndLine:       rep.EndLine(),
	}
	r.adoptionSummary(done, made)
	return done, nil
}

// The checks that a stop names, in fixed words.
const (
	checkRecord      = "the record read back"
	checkTrustSet    = "the trust set"
	checkHistory     = "the history of the bundle"
	checkRevocations = "a revocation file"
	checkKeyFile     = "the key file"
)

// checkFault is a check that refused what was written, or could not be done: which check, in fixed words, and the cause, which
// stays reachable with errors.Is and errors.As.
type checkFault struct {
	what string
	err  error
}

func (e *checkFault) Error() string { return "the check of " + e.what + " did not pass" }
func (e *checkFault) Unwrap() error { return e.err }

// errAdoptedBundleRefused is the fault of a finished bundle that its own check refuses.
var errAdoptedBundleRefused = errors.New("the history check refuses the bundle that was just written, or does not end at the new record")

// adoptionSummary prints what the run did. These lines come after the record and are not in the transcript. The last line, on
// standard output, is the end line of the history.
func (r *run) adoptionSummary(done *Done, made *AdoptionMade) {
	r.console.Err("ceremony %s is recorded: %s, digest %s", done.Ceremony, done.RecordPath, done.RecordSHA256)
	r.console.Err("trust set %s, sequence %d: the certificate of the key and its armoured form", done.TrustSet, done.TrustSequence)
	r.console.Err("the key %s, fingerprint %s, now ends %s", made.Label, made.Fingerprint, done.Roots[0].NotAfter)
	names := []string{made.Label + ".openpgp.key.age"}
	for _, rv := range made.Revocations {
		names = append(names, made.Label+".revocation."+rv.Reason+".pgp.age")
	}
	r.console.Err("the key file and the revocation files are in the key directory: %s; copy the key directory to two places, and keep the revocation files apart from the key file", strings.Join(names, ", "))
	r.console.Err("nothing was published, and the exported file and your own OpenPGP program were not touched")
	done.NextSteps = adoptionNextSteps(done)
	r.console.Err("next steps:")
	for i, step := range done.NextSteps {
		r.console.Err("%d. %s", i+1, step.Text)
	}
	r.console.Out("%s", done.EndLine)
}

// adoptMakeStop is the error of a fault of the make step: its own stop, which keeps its sentences, with the words about the
// bundle and how to go on added; a fault that the make step found in its own input, and the passphrase of the exported file
// that does not open it now, are stops too.
func (r *run) adoptMakeStop(err error) error {
	var st *StoppedError
	if errors.As(err, &st) {
		return &StoppedError{Ceremony: st.Ceremony, Step: st.Step, Attempt: true, Msg: st.Msg + "; " + r.bundleWords(st.Step, nil) + "; " + goOn(goOpen, true, st.Ceremony, false), err: st}
	}
	step := StepAdoptInput
	if errors.Is(err, ErrExportPassphrase) {
		step = StepAdoptKeyFile
	}
	return r.adoptStop(step, err)
}

// adoptStop is the stop of a step of the run of an adoption, in plain short sentences that are true for every way of reaching
// it: the step, what stands in the bundle and in the key directory, that the exported file was not touched and that ritueel
// deleted nothing, and how to go on. It is a [*StoppedError] whatever the cause is, also a refusal.
func (r *run) adoptStop(step string, err error) error {
	var already *StoppedError
	if errors.As(err, &already) {
		return err
	}
	ad := r.ad
	if ad == nil {
		ad = &adoptProgress{}
	}
	r.probe(step, ad)
	open := !ad.recorded
	mode := goOpen
	switch {
	case ad.recorded:
		mode = goRecorded
	case step == StepWritePlan:
		mode = goNoPlan
	case ad.attempt == 0:
		mode = goNoAttempt
	case step == StepRecord && ad.tried["record"]:
		mode = goRecordMaybe
	case step == StepAttempt && ad.attempt == 1:
		mode = goAttemptMaybe
	}
	msg := fmt.Sprintf("the ceremony history/%s stopped at %s%s; %s; %s; the exported file was not touched; ritueel deleted nothing; %s",
		jsonset.EscapeExact(r.plan.Name), step, plainCause(err), r.bundleWords(step, ad), r.keyDirWords(step, ad), goOn(mode, step != StepAttempt && step != StepWritePlan && step != StepAdoptInput && (step != StepLookAgain || ad.late), r.plan.Name, adoptSetMayStand(step, ad)))
	return &StoppedError{Ceremony: r.plan.Name, Step: step, Attempt: open && ad.attempt > 0, Msg: msg, err: err}
}

// probe looks at the folder for what a stop cannot know from what was tried: attempt.json after a write that failed, and record.json after a
// write that failed. A file that stands is known to stand, and one that does not is known not to; any other fault of the look leaves it
// unknown.
func (r *run) probe(step string, ad *adoptProgress) {
	w := r.in.Writer
	if w == nil {
		return
	}
	dir := historyDir + "/" + r.plan.Name + "/"
	switch {
	case step == StepAttempt && ad.attempt == 1:
		if _, err := fsx.ReadFile(w.FS, dir+files.AttemptFile); err == nil {
			ad.attempt = 2
		} else if errors.Is(err, fs.ErrNotExist) {
			ad.attempt = 0
		}
	case step == StepRecord && ad.tried["record"] && !ad.recorded:
		if _, err := fsx.ReadFile(w.FS, dir+files.RecordFile); err == nil {
			ad.recorded = true
		} else if errors.Is(err, fs.ErrNotExist) {
			ad.tried["record"] = false
		}
	}
}

// plainCause says what failed in fixed words: the program's own faults in their own plain words, and an operating-system fault
// from a small table of words, never the text of a wrapper or of a path error. Any other cause is not shown, and stays reachable
// with errors.Is and errors.As.
func plainCause(err error) string {
	var parts []string
	add := func(w string) {
		for _, p := range parts {
			if strings.Contains(p, w) {
				return
			}
		}
		parts = append(parts, w)
	}
	// every own fault of the chain, the outer words first, so that a person sees which check failed and what failed under it
	group := -1
	for e := err; e != nil; e = errors.Unwrap(e) {
		switch f := e.(type) { //nolint:errorlint // the chain is walked by hand
		case *checkFault:
			add(f.Error())
		case *adoptFault:
			// the own faults of one chain read as one phrase, the outer words first: "the signature 3 does not verify: its reason is not ..."
			if group >= 0 {
				parts[group] += ": " + f.msg
			} else {
				add(f.msg)
				group = len(parts) - 1
			}
		case *ArtifactError:
			add(f.Error())
		case *personalset.Error:
			add(f.Error())
		case *RefusedError:
			add(strings.TrimSuffix(f.Msg, "; nothing was written"))
		case *ExportPassphraseError:
			add(f.Error())
		}
	}
	switch {
	case errors.Is(err, context.Canceled):
		add("the run was cancelled")
	case errors.Is(err, errAdoptedBundleRefused):
		add(errAdoptedBundleRefused.Error())
	}
	system := systemWords(err)
	for _, w := range seamWords(err) {
		// one phrase for one cause: the operating system's own words stand for a permission or a missing file that it names
		if system != "" && (w == wordsPermission || w == wordsNotExist) {
			continue
		}
		add(w)
	}
	if w := storeWords(err); w != "" {
		add(w)
	}
	// the general words of an error number that the table does not name give way to a more specific phrase
	if system != "" && !(system == wordsOtherFault && len(parts) > 0 && slices.ContainsFunc(parts, func(p string) bool { return p == wordsExist })) {
		add(system)
	}
	if len(parts) == 0 {
		return ""
	}
	return ": " + jsonset.Escape(strings.Join(parts, "; "))
}

// Words of seamWords and systemWords that stand for one cause.
const (
	wordsPermission = "permission was denied"
	wordsNotExist   = "a file or folder does not exist"
	wordsExist      = "a file or folder of that name stands already"
	wordsOtherFault = "an operating-system fault happened"
)

// seamWords is the fixed words for the faults that come from the seams of the run: the clock, the context, the console, the
// ceremony folder and its writer, the kind of a file, and the make step's own input check. A fault can be of more than one of these
// (the folder's own words and the kind of the file under them), and each is said once. It is nil for any other cause.
func seamWords(err error) []string {
	var out []string
	var me *MakeError
	for _, c := range []struct {
		is    error
		words string
	}{
		{errClockRead, "the clock could not be read"},
		{errClockRange, "the clock gives a time outside the years 1 to 9999"},
		{errNoClock, "there is no clock to read"},
		{context.DeadlineExceeded, "the time that the run was given ran out"},
		{ErrPrintFailed, "a line of the console could not be shown"},
		{ErrNotConfirmed, "what was passed is not the digest of the plan that was confirmed"},
		{fsx.ErrStopped, "the writer stopped after an earlier fault, and writes no more"},
		{ErrFolderStopped, "a write of the ceremony folder failed, so the folder writes no more"},
		{ErrDiskMismatch, "a file in the ceremony folder is not what was written"},
		{ErrInvalidInput, "the ceremony folder refused what it was given"},
		{ErrOutOfOrder, "a step of the ceremony folder came out of order"},
		{fsx.ErrLink, "a link stands where a file belongs"},
		{fsx.ErrNotRegular, "something that is not a plain file stands where a file belongs"},
		{fsx.ErrTooLarge, "a file is longer than a read takes"},
		{fsx.ErrTooMany, "a file is longer than a read takes"},
		{fs.ErrPermission, wordsPermission},
		{fs.ErrExist, wordsExist},
		{fs.ErrNotExist, wordsNotExist},
	} {
		if errors.Is(err, c.is) && !slices.Contains(out, c.words) {
			out = append(out, c.words)
		}
	}
	if errors.As(err, &me) && me.plain != "" {
		out = append(out, me.plain)
	}
	return out
}

// storeWords is the fixed words for the refusals of the key store that a stop can carry, and "" for any other cause.
func storeWords(err error) string {
	switch {
	case errors.Is(err, software.ErrKeyExists):
		return "a key file of that name stands already in the key directory"
	case errors.Is(err, software.ErrWrongPassphrase):
		return "the passphrase did not open the key file"
	case errors.Is(err, software.ErrKeyFile):
		return "a key file is missing, or is not of the shape that ritueel writes"
	case errors.Is(err, software.ErrWrongMode):
		return "a key file of the other mode stands in the key directory"
	case errors.Is(err, software.ErrKeyDir), errors.Is(err, keydir.ErrKeyDir):
		return "the key directory is refused"
	case errors.Is(err, software.ErrOpenBeforeChosen):
		return "the key file was asked to open before a new passphrase was chosen"
	case errors.Is(err, software.ErrPassphrase):
		return "the passphrase is not accepted: " + ruleWords(err)
	case errors.Is(err, software.ErrParams):
		return "the key store refused a request of the program"
	}
	return ""
}

// systemWords is the fixed words for an operating-system error number that the cause holds, and "" for a cause that holds none.
func systemWords(err error) string {
	var en syscall.Errno
	if !errors.As(err, &en) {
		return ""
	}
	switch en {
	case syscall.ENOSPC:
		return "the operating system says that there is no space left"
	case syscall.EDQUOT:
		return "the operating system says that the quota is used up"
	case syscall.EROFS:
		return "the operating system says that the file system is read-only"
	case syscall.EACCES:
		return "the operating system says that permission was denied"
	case syscall.EPERM:
		return "the operating system says that the operation is not permitted"
	case syscall.ENOENT:
		return "the operating system says that a file or folder does not exist"
	case syscall.ENOTDIR:
		return "the operating system says that something that should be a folder is not one"
	case syscall.EIO:
		return "the operating system says that an input or output error happened"
	}
	return wordsOtherFault
}

// lostWords says that the new certificate, with the signatures on the user IDs, was made in memory only and is gone with this
// run: it is not in the bundle, and a new run makes it again from the key file's key.
const lostWords = "the new certificate, with the signatures on the user IDs, was not written to the bundle and is gone with this run"

// lostInTempWords is lostWords for a stop where the set writer was reached: the certificate is in no trust set, and a copy may stand in
// the temporary folder of the writer, which is not a trust set and which nothing reads.
const lostInTempWords = "the new certificate, with the signatures on the user IDs, is in no trust set; a copy of it may stand in the temporary folder of the writer in trust/, which is not a trust set and which nothing reads, and otherwise it is gone with this run"

// bundleWords says what stands in the bundle after a stop at step.
func (r *run) bundleWords(step string, ad *adoptProgress) string {
	name := jsonset.EscapeExact(r.plan.Name)
	base := "the plan folder history/" + name + " stands, with an attempt that is open and its two journals"
	if ad == nil { // a stop of the make step: the words about its journal lines are its own
		return base + "; no transcript, root.json, trust set or record was written by this run"
	}
	switch step {
	case StepWritePlan:
		return "the plan folder history/" + name + " may hold some of its files, and no attempt, journal line, root.json, trust set or record was written"
	case StepLookAgain:
		if !ad.late {
			return lookStopWords(r.plan.Name, lookNothingAdoption)
		}
		words := "the plan folder history/" + name + " holds the attempt of this run and its two journals; the transcript, root.json and the trust set were written; record.json was not written"
		if ad.overtaken {
			words += "; the attempt may be closed by now; run ritueel check history and read what it says"
		}
		return words
	case StepAttempt:
		switch ad.attempt {
		case 0:
			return "the plan folder history/" + name + " stands, and no attempt, journal line, root.json, trust set or record was written"
		case 2:
			return "the plan folder history/" + name + " stands, attempt.json was written, so an attempt is open, and no journal line, root.json, trust set or record was written"
		}
		return "the plan folder history/" + name + " stands, attempt.json may or may not have been written, and no journal line, root.json, trust set or record was written"
	case StepJournals:
		return fmt.Sprintf("%s; the journal of signatures holds the %d lines that the make step wrote; no transcript, root.json, trust set or record was written; %s", base, len(ad.made.Signatures), lostWords)
	case StepTranscript:
		return base + "; transcript.txt " + mayStand(ad.tried["transcript"]) + "; no root.json, trust set or record was written; " + lostWords
	case StepArtifacts:
		words, setStands := r.artifactWords(ad)
		out := base + "; transcript.txt was written; " + words
		if ad.tried["folders"] {
			out += "; the folders roots/, roots/" + r.plan.Adoption.Label + "/ and trust/ may stand, some of them empty"
		}
		out += "; no record was written"
		switch {
		case setStands:
		case ad.tried["set"]:
			out += "; " + lostInTempWords
		default:
			out += "; " + lostWords
		}
		return out
	case StepRecord:
		own := "the plan folder history/" + name + " stands, with its attempt and its two journals; the transcript, root.json and the trust set were written; "
		switch {
		case ad.recorded:
			return own + "record.json stands, and it closes the attempt"
		case ad.tried["record"]:
			return own + "record.json may or may not stand" + recordNote(true) + "; if it stands, it closes the attempt, and if not, the attempt is open"
		}
		return base + "; the transcript, root.json and the trust set were written; record.json was not written"
	case StepCheck:
		return "the plan folder history/" + name + " holds the whole ceremony, which means the transcript, root.json, the trust set and the record were written, and the record closes the attempt"
	}
	return base + "; no transcript, root.json, trust set or record was written by this run"
}

// recordNote adds what is known of a record that may stand: a cut at the flush of the folder may leave it there.
func recordNote(tried bool) string {
	if tried {
		return " (a cut at the flush of the folder may leave it there)"
	}
	return ""
}

func mayStand(tried bool) string {
	if tried {
		return "may or may not stand"
	}
	return "was not written"
}

// artifactWords says what stands of root.json and the trust set, from the folder as it is now: a temporary folder of the set
// writer may stand in trust/ and a set may stand although the writer returned an error.
func (r *run) artifactWords(ad *adoptProgress) (string, bool) {
	w := r.in.Writer
	rootState := "root.json was not written"
	if ad.tried["root.json"] && ad.arts != nil {
		if _, err := fsx.ReadFile(w.FS, ad.arts.RootJSONPath); err == nil {
			rootState = "root.json stands"
		} else if errors.Is(err, fs.ErrNotExist) {
			rootState = "root.json was not written"
		} else {
			rootState = "root.json may stand"
		}
	}
	setState := "the trust set was not written"
	setStands := false
	if ad.tried["set"] && ad.arts != nil {
		ents, err := fsx.ReadDir(w.FS, ad.arts.SetDir)
		switch {
		case err == nil && len(ents) == len(ad.arts.SetFiles):
			setState = "the trust set stands"
			setStands = true
		case err == nil:
			setState = "a folder of the trust set stands with some of its files"
		case errors.Is(err, fs.ErrNotExist):
			setState = "no trust set stands, and a temporary folder of the writer may stand in trust/"
		default:
			setState = "the trust set may stand, and a temporary folder of the writer may stand in trust/"
		}
	}
	return rootState + "; " + setState, setStands
}

// keyDirWords says what stands in the key directory after a stop at step, for the steps after the make step; the make step's own
// stop says it for its five.
func (r *run) keyDirWords(step string, ad *adoptProgress) string {
	if (step == StepAttempt || step == StepWritePlan || step == StepLookAgain) && ad.made == nil {
		return "ritueel wrote nothing to the key directory"
	}
	if step == StepAdoptInput {
		return "ritueel wrote nothing to the key directory: the make step refused its input before it wrote"
	}
	if step == StepAdoptKeyFile {
		return "ritueel wrote nothing to the key directory, or the key file may stand if the make step got as far as writing it"
	}
	names := []string{r.plan.Adoption.Label + ".openpgp.key.age"}
	if ad.made != nil {
		for _, rv := range ad.made.Revocations {
			names = append(names, r.plan.Adoption.Label+".revocation."+rv.Reason+".pgp.age")
		}
	}
	return "the key directory holds " + strings.Join(names, ", ")
}

// setMayStand says whether a stop at a step may leave a root file or a trust set standing: from the step that writes them on, before the record.
func setMayStand(step string) bool { return step == StepArtifacts || step == StepRecord }

// adoptSetMayStand is setMayStand for the run of an adoption, which knows more: a stop at the artifacts step that did not try to write root.json or the
// trust set (it made the folders roots/ and trust/ at most) leaves no root file and no trust set, and close does not refuse it.
func adoptSetMayStand(step string, ad *adoptProgress) bool {
	if step == StepRecord || step == StepLookAgain && ad != nil && ad.late {
		return true
	}
	return step == StepArtifacts && (ad == nil || ad.tried["root.json"] || ad.tried["set"])
}

// goOn says how to go on. With an open attempt the bundle keeps it until the person closes it with ritueel close,
// and a person who wants to try again then runs apply again in this bundle with a fresh key directory, or, where a root file or a trust set may
// stand, makes a new bundle; nothing is to be deleted or changed in the history by hand. What the files of the key directory are is said, and what to do with them is left to the person.
func goOn(mode goMode, keyDir bool, ceremony string, setStands bool) string {
	// ritueel close refuses an attempt after which a root file or a trust set may stand (set-stands): the words name it only where it will not.
	keeps := "this bundle keeps its open attempt until you close it with ritueel close " + jsonset.EscapeExact(ceremony) + " --reason \"<why>\""
	if setStands {
		keeps = "this bundle keeps its open attempt, and a root file or a trust set may stand from this ceremony; closing an attempt after which one stands is not built yet, so ritueel close refuses it if one stands"
	}
	// Where no root file and no trust set may stand, the close settles the attempt and a new adoption is made in this bundle with a new plan; where one
	// may stand, close refuses the attempt, and the way on is a new bundle.
	tryAgain := "the same plan is never run again, and once the attempt is closed, run ritueel apply again in this bundle with a fresh key directory: it makes a new plan"
	if setStands {
		tryAgain = "the same plan is never run again, and to try again, make a new bundle with the same wanted files and use a fresh key directory"
	}
	var b strings.Builder
	switch mode {
	case goOpen:
		b.WriteString(keeps + "; " + tryAgain)
	case goRecordMaybe:
		b.WriteString("if record.json stands, it closes the attempt, and ritueel check history says so; if it does not stand, " + keeps + "; " + tryAgain)
	case goAttemptMaybe:
		b.WriteString("if attempt.json stands, " + keeps + "; " + tryAgain + "; if it does not stand, no attempt was opened")
	case goNoAttempt:
		b.WriteString("no attempt was opened, so nothing needs closing, and the plan folder stands")
	case goNoPlan:
		b.WriteString("no attempt was opened, so nothing needs closing")
	default:
		b.WriteString("the ceremony has its record: run ritueel check history and read what it says before this bundle is used")
	}
	if keyDir {
		switch mode {
		case goRecorded:
			b.WriteString("; the key file in the key directory is an encrypted copy of the key under the new passphrase, and the revocation files are those that the record of this ceremony lists; what to do with them is for you to decide")
		case goRecordMaybe:
			b.WriteString("; the key file in the key directory is an encrypted copy of the key under the new passphrase, and the revocation files are revocation signatures that no finished ceremony records, unless record.json stands, and then the record lists them; what to do with them is for you to decide, and if record.json does not stand, this key directory is not to be used as the copy for the restore check")
		default:
			b.WriteString("; a key file in the old key directory is an encrypted copy of the key under the new passphrase, and the revocation files are revocation signatures that no finished ceremony records; what to do with them is for you to decide, and the old key directory is not to be used as the copy for the restore check")
		}
	}
	return b.String()
}

// goMode is how a stop says to go on.
type goMode uint8

const (
	goOpen goMode = iota
	goRecorded
	goNoAttempt
	goRecordMaybe
	goAttemptMaybe
	goNoPlan
)
