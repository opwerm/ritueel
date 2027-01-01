package ceremony

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/keydir"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/passfd"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/prompt"
)

// The restore check of a copy of the key directory of an adopted key (docs/reference/drill.md, record 0007 rules 24 to 26,
// record 0008 rules 5 and 6). It answers one question: is this copy the kept key of this bundle, whole and usable? It
// reads the bundle and the copy, writes nothing, in either, and signs nothing: the key file is opened and its secret is held to
// the public part of the certificate, which the store's opening of an adopted key does, and no digest is signed.

// The numbers of the steps are those that the page of the drill gives its checks; the names say what each step checks for an adopted
// key in a personal bundle. The step 3, the signed commits, is not built and is always not run.
const (
	RestoreStepHistory = iota + 1
	RestoreStepLast
	RestoreStepCommits
	RestoreStepKey
	RestoreStepKeyFile
	RestoreStepRevocations
	RestoreStepTrust
	restoreSteps = RestoreStepTrust
)

// The results of a step.
const (
	RestorePassed = "passed"
	RestoreFailed = "failed"
	RestoreNotRun = "not-run"
)

// The reason codes of a refusal of the restore check: a bundle that it does not apply to (exit code 3), and the codes of the steps
// that failed or did not run (exit code 3), in the order of the steps.
const (
	ReasonNotPersonal    = "not-personal"
	ReasonNoAdoption     = "no-adoption"
	ReasonNotJudged      = "record-not-judged"
	ReasonHistoryTooLong = "history-too-long"
	ReasonHistory        = "history"
	ReasonLastDigest     = "last-digest"
	ReasonAttemptOpen    = "attempt-open"
	ReasonKeyEnding      = "key-ending"
	ReasonRevocation     = "revocation-file"
	ReasonTrustSet       = "trust-set"
	ReasonRestoreNotRun  = "not-run"
)

// RestoreEndWithin is how long before its end a key counts as ending, for the step 4.
const RestoreEndWithin = 30 * 24 * time.Hour

// restoreNames are the names of the steps, by number: those of the report file, which is where they are fixed.
var restoreNames = func() (names [restoreSteps + 1]string) {
	copy(names[1:], files.RestoreStepNames[:])
	return names
}()

// RestoreStep is one step of the check.
type RestoreStep struct {
	// N is the number of the step, 1 to 7, and Name its name.
	N    int
	Name string
	// Result is RestorePassed, RestoreFailed or RestoreNotRun.
	Result string
	// Reason says in plain words why a step failed or did not run; it is empty for a step that passed. Codes are the reason codes
	// of the same, for a script.
	Reason string
	Codes  []string
	// StartedAt is when the step began and Duration how long it took, by the clock of the check; a step that did not run has a
	// duration of 0.
	StartedAt time.Time
	Duration  time.Duration
	// Accepted is true for a step that did not run and that the caller accepted by its number.
	Accepted bool
	// AcceptedButRan is true for a step that ran, passed or failed, although the caller accepted it as not run: the acceptance
	// changes nothing and the person is told.
	AcceptedButRan bool
}

// RestoreIn is what the check needs.
type RestoreIn struct {
	// FS is the bundle folder, read only.
	FS fsx.FS
	// KeyDir is the copy of the key directory, and BundleDir the bundle folder that it must not be in; both as the person gave them.
	KeyDir, BundleDir string
	// Passphrases gives the one passphrase of the key files, asked once. The check wraps it in a session and wipes what it
	// remembers; it does not close the source.
	Passphrases software.PassphraseSource
	// Now is the time by which the end of the key is judged, read once by the caller.
	Now time.Time
	// Clock is the clock of the command, for the times and the durations of the report; nil reads Now every time, so that every
	// duration is 0. The check reads no other clock.
	Clock func() time.Time
	// ExpectLast is the digest that the newest record must have, or "" when none was given.
	ExpectLast string
	// Accept are the numbers of the steps that did not run and are accepted.
	Accept []int
}

// RestoreReport is the result of the check.
type RestoreReport struct {
	// Steps are the seven steps, in the order of their numbers.
	Steps []RestoreStep
	// Passed is true only when every step passed or did not run and was accepted, and Outcome is "passed" then; "failed" when a step
	// failed; "incomplete" when nothing failed and a step did not run and was not accepted.
	Passed  bool
	Outcome string
	// StartedAt is when the check began, and FinishedAt when it ended, by the clock of the check.
	StartedAt, FinishedAt time.Time
	// Fingerprint is the fingerprint of the adopted key, and Last the digest of the newest record. Both are "" unless the state of
	// the bundle was read and verified without a fault: a fingerprint that was not verified is never shown.
	Fingerprint string
	Last        string
	// EndedAs is the reason of the revocation when the person ended the adopted key with revoke, and "" when not. Such a key does not
	// fail the step 4: that it is revoked, and when it ends, is no fault of the copy. The caller says it in words.
	EndedAs string
}

// CheckRestore runs the check. A bundle that has no adopted key to check is a *[RefusedError] (not-personal, no-adoption); a
// passphrase that did not open a key file is a *[BackendError] with the reason wrong-passphrase, and a key directory that is
// refused or cannot be read one with the reason key-dir; any other error stopped the check (the source of the passphrase, an
// interrupt, a read of the bundle that failed). Nothing is written on any path, and the passphrase and every secret that was
// opened are wiped.
func CheckRestore(ctx context.Context, in RestoreIn) (*RestoreReport, error) {
	if err := bundleNotInCopy(in.KeyDir, in.BundleDir); err != nil {
		return nil, err
	}
	clock := in.Clock
	if clock == nil {
		clock = func() time.Time { return in.Now }
	}
	started := clock()
	st, err := personalstate.Read(ctx, in.FS)
	readEnd := clock()
	var pe *personalstate.Error
	if err != nil && !errors.As(err, &pe) {
		return nil, err
	}
	if pe != nil && pe.ReadFault {
		// a read that failed is a fault of the run, as it always was: no verdict, and the cause is the error
		return nil, pe.Unwrap()
	}
	if pe != nil && pe.Stage == personalstate.StageApplicable {
		code := ReasonNoAdoption
		switch {
		case errors.Is(pe, personalstate.ErrNotPersonal):
			code = ReasonNotPersonal
		case errors.Is(pe, personalstate.ErrNotJudged):
			code = ReasonNotJudged
		case errors.Is(pe, personalstate.ErrTooManyApplies):
			code = ReasonHistoryTooLong
		}
		return nil, &RefusedError{Reasons: []string{code}, Msg: pe.Reason + ", so there is nothing to restore-check; nothing was read from the key directory"}
	}
	if st != nil && st.NoEarlierKey {
		return nil, &RefusedError{Reasons: []string{ReasonNoAdoption}, Msg: "the main keys of this bundle were born on root cards and no earlier key was adopted, so there is no key file to restore-check; nothing was read from the key directory"}
	}
	endedAs := ""
	if st != nil {
		if a := st.Adopted(); a != nil && a.Revoked && a.Ended {
			endedAs = a.Reason
		}
		st = st.AdoptedState() // the key file holds the adopted key, whichever main key is the active one
	}
	facts := restoreFacts{st: st, endedAs: endedAs}
	if st != nil {
		facts.last, facts.open, facts.unfinished = st.Last, st.AttemptOpen, len(st.Unfinished)
	} else {
		u := pe.Unverified
		facts.last, facts.open, facts.unfinished = u.Last, u.AttemptOpen, len(u.Unfinished)
	}
	steps := make([]RestoreStep, restoreSteps)
	for i := range steps {
		steps[i] = RestoreStep{N: i + 1, Name: restoreNames[i+1]}
	}
	step := func(n int) *RestoreStep { return &steps[n-1] }
	// timed runs a step and notes when it began and how long it took.
	timed := func(s *RestoreStep, run func()) {
		s.StartedAt = clock()
		run()
		s.Duration = clock().Sub(s.StartedAt)
	}
	// The steps 1 and 7 are the two judgments of the one read of the bundle.
	for _, n := range []int{RestoreStepHistory, RestoreStepTrust} {
		step(n).StartedAt, step(n).Duration = started, readEnd.Sub(started)
	}
	step(RestoreStepHistory).set(pe == nil || pe.Stage != personalstate.StageHistory, ReasonHistory, historyWords(pe))
	if pe != nil && pe.Stage == personalstate.StageHistory {
		for _, n := range []int{RestoreStepLast, RestoreStepKey, RestoreStepKeyFile, RestoreStepRevocations, RestoreStepTrust} {
			step(n).skip("the ceremony records are not clean (step 1)")
		}
	} else {
		timed(step(RestoreStepLast), func() { stepLast(step(RestoreStepLast), facts, in.ExpectLast) })
		timed(step(RestoreStepKey), func() { stepKey(step(RestoreStepKey), facts, in.Now) })
		step(RestoreStepTrust).set(pe == nil, ReasonTrustSet, restoreReason(pe))
		if pe != nil {
			step(RestoreStepKeyFile).skip("the files of the bundle are not whole (step 7), so the key has nothing to be held to")
			step(RestoreStepRevocations).skip("the files of the bundle are not whole (step 7), so the revocations have nothing to be held to")
		} else if err := restoreFiles(ctx, in, st, step(RestoreStepKeyFile), step(RestoreStepRevocations), timed); err != nil {
			return nil, err
		}
	}
	step(RestoreStepCommits).skip("the check of signed commits is not built yet")
	rep := &RestoreReport{Steps: steps, Passed: true, Outcome: files.ReportPassed, StartedAt: started}
	if st != nil {
		rep.Fingerprint, rep.Last, rep.EndedAs = st.Fingerprint, st.Last, endedAs
	}
	for i := range steps {
		s := &steps[i]
		if s.StartedAt.IsZero() {
			s.StartedAt = clock() // a step that did not run: the time at which that was settled, and no duration
		}
		if s.Result == RestoreNotRun {
			s.Duration = 0 // whatever was read to settle it: a step that did not run has no duration
		}
		switch {
		case s.Result == RestoreNotRun && slices.Contains(in.Accept, s.N):
			s.Accepted = true
		case s.Result != RestoreNotRun && slices.Contains(in.Accept, s.N):
			s.AcceptedButRan = true
		}
		switch {
		case s.Result == RestoreFailed:
			rep.Passed, rep.Outcome = false, files.ReportFailed
		case s.Result != RestorePassed && !s.Accepted:
			rep.Passed = false
			if rep.Outcome == files.ReportPassed {
				rep.Outcome = files.ReportIncomplete
			}
		}
	}
	rep.FinishedAt = clock()
	return rep, nil
}

// File is the report file of the check, for a caller that writes it: the times in whole seconds of UTC, the codes of each step and
// nothing of the words. A duration is clamped to the range that a report holds, as a time is, so that a clock that jumped never costs
// the verdict its report. program is the member ritueel, the copy of the running program, filled as the plan fills it. A clock that went back is clamped: no time is
// before the start, and the end is not before it.
func (r *RestoreReport) File(program buildinfo.Program) (*files.RestoreReport, error) {
	if r == nil {
		return nil, errors.New("there is no report of the check")
	}
	at := func(t time.Time) string {
		if t.Before(r.StartedAt) {
			t = r.StartedAt
		}
		return timeText(t)
	}
	out := &files.RestoreReport{
		Version: files.FormatVersion, Kind: files.RestoreReportKind,
		StartedAt: timeText(r.StartedAt), FinishedAt: at(r.FinishedAt), Ritueel: &program,
		Fingerprint: r.Fingerprint, LastRecordSHA256: r.Last, Outcome: r.Outcome,
	}
	for _, s := range r.Steps {
		step := files.ReportStep{
			N: int64(s.N), Name: s.Name, Result: s.Result, StartedAt: at(s.StartedAt),
			DurationMS: min(max(s.Duration.Milliseconds(), 0), files.MaxDurationMS), Accepted: s.Accepted,
		}
		if s.Result != RestorePassed {
			for _, code := range s.Codes {
				if !slices.Contains(step.Reasons, code) {
					step.Reasons = append(step.Reasons, code)
				}
			}
		}
		out.Steps = append(out.Steps, step)
	}
	return out, nil
}

// bundleNotInCopy refuses a bundle folder that is the key directory or lies inside it: the report of the check is written into the
// bundle, and the copy is never written. It is judged as the key store judges a key directory inside the bundle, the other way
// round: the same file up the parents of the bundle folder, with the links resolved the same way. It runs before the key directory is
// opened and before any passphrase is asked, and for the restore check only: what apply accepts is not changed. A key directory that
// is not there is left to the key store, which refuses it in its own words; a pair that cannot be compared is refused.
func bundleNotInCopy(keyDir, bundleDir string) error {
	if info, err := os.Stat(keyDir); err != nil || !info.IsDir() {
		return nil
	}
	place, err := keydir.Where(bundleDir, keyDir)
	switch {
	case err != nil:
		return &BackendError{Reasons: []string{ReasonKeyDir}, Msg: "the bundle folder cannot be compared with the key directory; nothing was read or written"}
	case place.InBundle:
		return &BackendError{Reasons: []string{ReasonKeyDir}, Msg: "the bundle folder is the key directory or lies inside it, so the report of the check would be written into the copy; give the copy of the key directory outside the bundle, and the bundle outside the copy; nothing was read or written"}
	}
	return nil
}

// restoreFacts is what the steps 2 and 4 take from the bundle: the facts of the history, which are there whenever the history was
// judged clean, and the verified state, which is nil unless every file of the adopted key was read and held to the record.
type restoreFacts struct {
	last       string
	open       bool
	unfinished int
	st         *personalstate.State
	// endedAs is the reason of the adopted key that the person ended with revoke, as in [RestoreReport.EndedAs].
	endedAs string
}

// set records the result of a step that ran: passed when ok, otherwise failed with the code and the reason.
func (s *RestoreStep) set(ok bool, code, reason string) {
	if ok {
		s.Result = RestorePassed
		return
	}
	s.Result, s.Reason, s.Codes = RestoreFailed, reason, []string{code}
}

// skip records a step that did not run.
func (s *RestoreStep) skip(reason string) {
	s.Result, s.Reason, s.Codes = RestoreNotRun, reason, []string{ReasonRestoreNotRun}
}

// historyWords is the reason of a failing step 1.
func historyWords(pe *personalstate.Error) string {
	if pe == nil || pe.Stage != personalstate.StageHistory {
		return ""
	}
	return pe.Reason + "; run check history to see them"
}

// restoreReason is the reason of the step 7 for a fault of the files of the bundle.
func restoreReason(pe *personalstate.Error) string {
	if pe == nil {
		return ""
	}
	return pe.Reason
}

// stepLast is the step 2: the digest of the newest record is the one that the holder kept apart.
func stepLast(s *RestoreStep, f restoreFacts, expect string) {
	switch {
	case expect == "":
		s.skip("--expect-last was not given")
	case f.last == "":
		s.set(false, ReasonLastDigest, "the history holds no record, so it has no last digest")
	default:
		s.set(f.last == expect, ReasonLastDigest, "the digest of the newest record is not the one that was given")
	}
}

// stepKey is the step 4: no attempt is open, the key is not revoked, and its end is not within 30 days. The clock is the one
// that the caller read once. The end and the revocation come only from a verified state. A key that the person ended with revoke
// is held to neither: it is revoked for ever, so its copy could never pass again.
func stepKey(s *RestoreStep, f restoreFacts, now time.Time) {
	var codes, words []string
	if f.open {
		codes = append(codes, ReasonAttemptOpen)
		if f.unfinished == 1 {
			words = append(words, "1 ceremony attempt is open: no record settles it")
		} else {
			words = append(words, plural(int64(f.unfinished), "ceremony attempt", "ceremony attempts")+" are open: no record settles them")
		}
	}
	if st := f.st; st == nil {
		if len(codes) == 0 {
			s.skip("the certificate could not be read (step 7), so the end of the key is not known")
			return
		}
	} else if f.endedAs == "" {
		if st.Revoked {
			codes = append(codes, ReasonKeyEnding)
			words = append(words, "the key is revoked")
		}
		switch {
		case !st.HasEnd:
			codes = append(codes, ReasonKeyEnding)
			words = append(words, "the certificate states no end: an adopted key always has one")
		case st.End.Sub(now) < RestoreEndWithin:
			codes = append(codes, ReasonKeyEnding)
			if !st.End.After(now) {
				words = append(words, "the key ended on "+st.End.Format("2006-01-02"))
			} else {
				words = append(words, "the key ends on "+st.End.Format("2006-01-02")+", within 30 days")
			}
		}
	}
	if len(codes) == 0 {
		s.Result = RestorePassed
		return
	}
	s.Result, s.Reason, s.Codes = RestoreFailed, strings.Join(words, "; "), slices.Compact(codes)
}

// restoreFiles runs the steps 5 and 6 on the copy: it opens the key directory, asks for the passphrase once, at the first file
// that has a header worth a passphrase, and opens the key file and each revocation file under it.
func restoreFiles(ctx context.Context, in RestoreIn, st *personalstate.State, keyStep, revStep *RestoreStep, timed func(*RestoreStep, func())) error {
	sess, err := software.NewSession(in.Passphrases, software.ZeroIsRemembered)
	if err != nil {
		return &adoptFault{msg: "the session of passphrases cannot be made", err: err}
	}
	defer func() { _ = sess.Close() }()
	store, err := software.Open(software.Config{KeyDir: in.KeyDir, BundleDir: in.BundleDir, Mode: software.ModePassphrase, Passphrases: sess})
	if err != nil {
		return restoreBackend(err)
	}
	defer func() { _ = store.Close() }()
	r := &restorer{ctx: ctx, store: store, st: st}
	timed(keyStep, func() { r.keyFile(keyStep) })
	if r.err == nil {
		timed(revStep, func() { r.revocations(revStep) })
	}
	return r.err
}

// restorer is the state of the steps 5 and 6: err is the fault that ends the check. Once the store has decrypted any file of
// the copy under the passphrase, a file that does not open is a fault of that file and not of the passphrase.
type restorer struct {
	ctx   context.Context
	store *software.Store
	st    *personalstate.State
	err   error
}

// fault classifies the error of the opening of one file. It returns the plain words of the fault of that file, or "" when the
// error ends the check, which it then sets in r.err.
func (r *restorer) fault(what string, err error) string {
	switch {
	case errors.Is(err, software.ErrWrongPassphrase):
		if !r.store.Decrypted() {
			r.err = &BackendError{Reasons: []string{ReasonWrongPassphrase}, Msg: "that passphrase did not open " + what + ", or the file is damaged; it is not asked again, and nothing was written"}
			return ""
		}
		return what + " did not open with the passphrase that opened another file of the copy"
	case errors.Is(err, prompt.ErrInterrupted):
		r.err = &adoptFault{msg: "the entry of the passphrase was interrupted, so the check stopped; nothing was read or written", err: err}
	case errors.Is(err, passfd.ErrProtocol), errors.Is(err, passfd.ErrTimeout), errors.Is(err, prompt.ErrRead),
		errors.Is(err, prompt.ErrNoEntry), errors.Is(err, prompt.ErrNotTerminal), errors.Is(err, prompt.ErrWrite):
		r.err = &adoptFault{msg: "the passphrase could not be read from its source, so the check stopped; nothing was written", err: err}
	case errors.Is(err, fs.ErrNotExist):
		return what + " is not in the copy"
	case errors.Is(err, fs.ErrPermission):
		r.err = &BackendError{Reasons: []string{ReasonKeyDir}, Msg: "the key directory cannot be read: permission was denied; nothing was written"}
	case errors.Is(err, software.ErrOtherKey):
		return what + " holds another key than the adopted one: its fingerprint, creation time or public part differ"
	case errors.Is(err, software.ErrWrongMode):
		return what + " is a file of a test root, not an encrypted file of the key store"
	case errors.Is(err, software.ErrKeyFile):
		return what + " is not of the form that ritueel keeps, or is damaged"
	default:
		if _, ok := software.RuleWords(err); ok {
			r.err = &BackendError{Reasons: []string{ReasonWrongPassphrase}, Msg: "that passphrase is not accepted (" + ruleWords(err) + "), so it cannot be the one of the key files; nothing was written"}
		} else {
			r.err = err
		}
	}
	return ""
}

// keyFile is the step 5: the key file is in the copy, opens with the passphrase, and is the adopted key.
func (r *restorer) keyFile(s *RestoreStep) {
	key, err := r.store.OpenAdopted(r.ctx, r.st.Label, software.Expect{Fingerprint: r.st.Fingerprint, Created: r.st.Created, Cert: r.st.Certificate})
	if err != nil {
		if words := r.fault("the key file", err); words != "" {
			s.set(false, ReasonKeyFile, words)
		}
		return
	}
	defer func() { _ = key.Close() }()
	s.set(key.Fingerprint() == r.st.Fingerprint && key.Created().Equal(r.st.Created), ReasonKeyFile, "the key file holds another key than the adopted one")
}

// revocations is the step 6: each revocation file that root.json lists is in the copy, opens under the same passphrase, is exactly
// one revocation of the key by its primary, has the recorded digest, carries the reason that its name says and verifies against
// the primary of the certificate; and the copy holds no revocation file that root.json does not list.
func (r *restorer) revocations(s *RestoreStep) {
	pk, err := libraryKey(r.st.Certificate)
	if err != nil {
		s.set(false, ReasonRevocation, "the primary of the certificate cannot be read to check the revocations against")
		return
	}
	var words []string
	for _, reason := range adoptReasonWords {
		want, listed := r.st.Revocations[reason]
		if !listed {
			continue
		}
		what := "the revocation file for " + reason
		pkt, err := r.store.ReadRevocation(r.ctx, r.st.Label, reason)
		if err != nil {
			if w := r.fault(what, err); w != "" {
				words = append(words, w)
				continue
			}
			return
		}
		if w := revocationFault(what, pk, pkt, reason, want); w != "" {
			words = append(words, w)
		}
		clear(pkt)
	}
	files, err := r.store.RevocationFiles()
	if err != nil {
		r.err = &BackendError{Reasons: []string{ReasonKeyDir}, Msg: "the key directory cannot be listed; nothing was written"}
		return
	}
	for _, f := range files {
		if _, listed := r.st.Revocations[f.Reason]; !listed || !f.Encrypted || f.Label != r.st.Label {
			words = append(words, "the copy holds a revocation file for "+f.Reason+" that root.json does not list")
		}
	}
	if len(words) == 0 {
		s.Result = RestorePassed
		return
	}
	s.Result, s.Reason, s.Codes = RestoreFailed, strings.Join(words, "; "), []string{ReasonRevocation}
}

// restoreBackend turns the refusal of the key store at its opening into the refusal of the command.
func restoreBackend(err error) error {
	if errors.Is(err, software.ErrKeyDir) {
		msg := strings.TrimPrefix(err.Error(), software.ErrKeyDir.Error()+": ")
		return &BackendError{Reasons: []string{ReasonKeyDir}, Msg: msg + "; nothing was read or written"}
	}
	return fmt.Errorf("the key directory cannot be opened: %w", err)
}
