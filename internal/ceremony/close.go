package ceremony

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
)

// close settles the attempt of a ceremony that stopped (record 0005, rules 10, 14 and 15; record 0006, rules 34 and 45): it reads the
// attempt, the plan and the two journals of that ceremony from the bundle, prints what the journals show, asks the person to type the first eight
// characters of the digest of the plan of the attempt (a script gives the whole digest), and writes one closing record in a ceremony folder of its
// own, history/<time>-close-<8 characters of the digest of the attempt>/, with its transcript. It reads no key directory, opens no key and asks for no
// passphrase.
//
// The folder is made whole under a temporary name that every reader of the history skips, and renamed into place in one step that never replaces: a
// cut at any moment leaves the bundle closed, or as it was but for a temporary folder that every reader skips. After a cut the command can be run again, and the check of the history does not mind the
// leftover. A bundle where the stopped run of an adoption or of a first apply left a root file or a trust set standing is refused (set-stands): closing
// that case is not built ([setStands]).
//
// The name of the closing folder is the same for every close of one attempt: the time part of the name of the closed ceremony's own folder,
// "-close-" and the first eight characters of the digest of the attempt. The rename that never replaces lets exactly one close win, so two closes of
// one attempt cannot leave two closing records; the loser, and any later close, ends as the refusal already-resolved. The time of the close is in
// finished_at and in confirmation.at of the record.
//
// For a set-up of a card the closing record lists the sealed file of the stopped run, when one stands (close_setup.go). For a birth of main keys it
// lists the files that the run left (close_birth.go). For a birth of a company's root, and for the adding of a root key, it lists both
// (close_company.go).
//
// THE LOCK IS THE CALLER'S, AND THERE IS A LOOK. The caller holds the bundle alone (package next), which keeps out every other command on the same
// computer that asks for the lock. The look is for the rest. close judges the bundle, waits for the person at the confirmation, and then, right before it writes the closing folder, reads the
// bundle again and holds that the attempt is still open and that the end of the history is still the one that it judged; if not it refuses with [ReasonBundleChanged] and
// writes nothing. What this does not hold is what [run.lookAgain] says (two copies of a bundle, a file system whose listings are not consistent, and the short moment between
// the look and the write): a close at the same moment as a command on another computer that writes a ceremony record can still leave two records after the same one. The
// check of the history says so, and nothing repairs it. One computer at a time in a bundle.

// The reason codes of a refusal of close.
const (
	// ReasonNoAttempt is a ceremony that is not in the bundle or holds no attempt.
	ReasonNoAttempt = "no-attempt"
	// ReasonAlreadyResolved is an attempt that a record settles: its own, or a closing record.
	ReasonAlreadyResolved = "already-resolved"
	// ReasonSetStands is a stopped run of an adoption that left a root file or a trust set standing, and a stopped run of a change that left a trust set standing in a
	// state that close will not list, and says why (more than one such folder, an empty one, one with a temporary name, a link or a folder in it, a name or a number that a
	// run of the plan could not have written, a journal that does not show every signature); "not built" is said only of a stopped adoption.
	ReasonSetStands = "set-stands"
	// ReasonClosingNameTaken is something that is not the closing record of this attempt standing at the name of its closing folder.
	ReasonClosingNameTaken = "closing-name-taken"
	// ReasonAttemptDamaged is an attempt, plan or journal of the ceremony that is not whole or does not agree with the others.
	ReasonAttemptDamaged = "attempt-damaged"
)

// MaxCloseReasonBytes is the longest reason that close takes.
const MaxCloseReasonBytes = 200

// CheckCloseReason judges the reason that a person gives: not empty after trimming, valid UTF-8, no control or format character, at most
// [MaxCloseReasonBytes] bytes. It returns the trimmed reason, or a *[UsageError].
func CheckCloseReason(reason string) (string, error) {
	r := strings.TrimSpace(reason)
	switch {
	case r == "":
		return "", &UsageError{Msg: "--reason needs the reason for closing the attempt, as a few words"}
	case len(r) > MaxCloseReasonBytes:
		return "", &UsageError{Msg: fmt.Sprintf("--reason is longer than %d bytes", MaxCloseReasonBytes)}
	case !utf8.ValidString(r):
		return "", &UsageError{Msg: "--reason is not valid UTF-8 text"}
	}
	for _, c := range r {
		if unicode.IsControl(c) || unicode.Is(unicode.Cf, c) || unicode.Is(unicode.Zl, c) || unicode.Is(unicode.Zp, c) {
			return "", &UsageError{Msg: "--reason holds a control or format character, such as a line break"}
		}
	}
	return r, nil
}

// ReasonStoredWords say once, before the confirmation, where the reason goes: it is written in the ceremony record of the bundle, and whoever reads
// the bundle reads it.
const ReasonStoredWords = "the reason is stored in the ceremony record of the bundle, and whoever reads the bundle reads it: put no secret and no private detail in it"

// takenWords are the words of a name of the closing folder that something else holds: they take the name, and the caller adds what was written.
const takenWords = "something that is not the closing record of this attempt stands at the name of the closing folder, history/%s, so the closing record cannot be written; ritueel check history shows what stands there"

// tempWords are said after a write of the closing folder that did not end: a temporary folder may stand, and every reader skips it. Nothing else of the
// bundle changed, and the same close can be run again.
const tempWords = "no closing record was written; a temporary folder may stand in history/, which every reader skips; the same close can be run again"

// writeFailureWords says what is known of a write of the closing folder that failed for a reason other than a name that stands. The writer renames the
// folder into place and then flushes its parent, and its error tells the step: a failure of that flush means that the record stands; any other step
// of the writer is before the rename, so no record was written; an error that is not the writer's is not known.
func writeFailureWords(err error, closing string) string {
	var fe *fsx.Error
	if !errors.As(err, &fe) {
		return "the closing record may or may not have been written; ritueel check history says whether history/" + jsonset.EscapeExact(closing) +
			" stands; a temporary folder may also stand in history/, which every reader skips; if no record stands, the same close can be run again"
	}
	if recordStands(fe) {
		return "the closing record was written and the attempt is settled, but the flush of the folder history/ after it failed, so the record may be lost with a power cut; ritueel check history says whether history/" +
			jsonset.EscapeExact(closing) + " stands"
	}
	return tempWords
}

// recordStands says that the writer's error is the one of the flush of history/ after the rename: the closing record stands.
func recordStands(fe *fsx.Error) bool { return fe.Step == fsx.StepSyncDir && fe.Path == historyDir }

// CloseIn is what close needs. The writer is the bundle folder, opened once: what is judged and what is written are one folder.
type CloseIn struct {
	Writer *fsx.Writer
	// Env gives the clock, the input for a typed confirmation, and the console; the clock is read once.
	Env Env
	// Ceremony is the name of the ceremony folder of the attempt, and Reason what the person gave (judged by [CheckCloseReason] by the caller).
	Ceremony string
	Reason   string
	// Confirm is the confirmation of a script; the zero value asks the person at a terminal.
	Confirm Confirm
	// NoCloudKey is the member of the same name of the [StoppedError] of this attempt, from a caller that ran it and closes it in the same program: the
	// journal alone cannot tell a refusal from an answer that was lost.
	NoCloudKey bool
}

// CloseDone is what close wrote.
type CloseDone struct {
	// Ceremony is the folder of the closing record, and Closed the ceremony that it closes.
	Ceremony string
	Closed   string
	// RecordPath and RecordSHA256 are the closing record, and AttemptSHA256 the digest of the attempt that it names.
	RecordPath    string
	RecordSHA256  string
	AttemptSHA256 string
	// Set is the folder name of the trust set that the closing record lists (a closed set, without trust/), "" when it lists none, and Artifacts are the files that
	// it lists, in path order.
	Set       string
	Artifacts []files.FileRef
	// EndLine is the end line of the history after the closing record, and Records the number of records.
	EndLine string
	Records int
}

// closeFacts is what the files of the stopped ceremony say.
type closeFacts struct {
	attempt      *files.Attempt
	attemptBytes []byte
	plan         *files.Plan
	adoption     bool
	// change is true for the plan of a change of the adopted key, and set is the trust set that its stopped run left whole, nil when it left none: what
	// the closing record lists ([standingSet]).
	change bool
	// visit is true for the visit of a standby's card ([visitsStandby]).
	visit     bool
	set       *closedSet
	births    [][]byte
	birthsCut bool
	signs     [][]byte
	signsCut  bool
	// birthsSHA and signsSHA are the digests of the two journals over all their bytes, a cut last line included, or
	// [files.JournalAbsent].
	birthsSHA string
	signsSHA  string
	kinds     map[string]int
	labels    []string
	// trustTemp is what the look at trust/ found: a name there that starts with the temporary prefix of the writer, which every reader of the bundle skips.
	trustTemp standing
	// born are the births of the plan of a change, with what the folder of each request shows ([readCloseBirths]).
	born []closeBirth
	// boundKeys are the keys in the cloud key service that the main key signed for, read for a plan that makes one, and noCloudKey is that of [CloseIn].
	boundKeys  []string
	noCloudKey bool
	// sealed is what the look at sealed/cards/ found for a set-up ([standingSealed]), nil for any other plan.
	sealed *sealedState
	// backup is what the look at sealed/encryption/ found for a make ([standingBackup]), nil for any other plan.
	backup *sealedState
	// left is what the look at roots/ and trust/ found for a birth of main keys ([standingBirth]), nil for any other plan.
	left *birthLeft
	// company is what the stopped run of the birth of a company's root, or of the adding of a root key, left ([standingCompany]), nil for any other
	// plan.
	company *companyLeft
	// answer is what the stopped signature of an intermediate left beside the request ([leftAnswer]), nil for any other plan. No
	// closing record lists it.
	answer []files.FileRef
	// temp is what the look at the names under a temporary name found, with the digests of the files.
	temp tempLook
}

// Close runs the close of an attempt. When the closing record was written and the run still ended in an error (the flush of history/ after the
// rename failed, or the history could not be checked after it), the [CloseDone] of that record is returned together with the error; in every other
// failure it is nil. A refusal is a *[RefusedError] with one of the reasons above, or history when the history does not hold apart
// from this open attempt; nothing is written then, and nothing is written when the person does not confirm ([ErrNotConfirmed]).
func Close(ctx context.Context, in CloseIn) (*CloseDone, error) {
	if in.Writer == nil || in.Writer.FS == nil || in.Env.Out == nil {
		return nil, errors.New("close needs the bundle folder and a console")
	}
	reason, err := CheckCloseReason(in.Reason)
	if err != nil {
		return nil, err
	}
	now, err := in.Env.now()
	if err != nil {
		return nil, err
	}
	fsys, out := in.Writer.FS, in.Env.Out
	name := in.Ceremony
	if fsx.CheckName(name) != nil || strings.Contains(name, "/") {
		return nil, refused(ReasonNoAttempt, "%s is not the name of a ceremony folder of this bundle", jsonset.EscapeExact(name))
	}
	insp, err := history.Inspect(ctx, fsys)
	if err != nil {
		return nil, err
	}
	if !insp.Report.Clean() || insp.State == nil {
		if err := sealedRefusal(fsys, insp, name); err != nil {
			return nil, err
		}
		if err := backupRefusal(fsys, insp, name); err != nil {
			return nil, err
		}
		if err := companyRefusal(fsys, insp, name); err != nil {
			return nil, err
		}
		return nil, refused(ReasonHistory, "the history of the bundle does not hold apart from an open attempt, and close never repairs a history; run ritueel check history and read what it says")
	}
	st := insp.State
	if !slices.Contains(st.Unfinished, name) {
		return nil, notOpen(fsys, name)
	}
	facts, err := readCloseFacts(fsys, name)
	if err != nil {
		return nil, err
	}
	if err := setStands(fsys, st, facts); err != nil {
		return nil, err
	}
	if _, _, ok := sealingOf(facts.plan); ok {
		if facts.sealed, err = standingSealed(fsys, insp.Report, facts.plan); err != nil {
			return nil, err
		}
	}
	if facts.plan.EncryptionKey != nil {
		if facts.backup, err = standingBackup(fsys, insp.Report, facts.plan); err != nil {
			return nil, err
		}
	}
	if companyMadeBy(facts.plan) != nil {
		if facts.company, err = standingCompany(fsys, st, insp.Report, facts.plan); err != nil {
			return nil, err
		}
	}
	facts.born = readCloseBirths(fsys, facts)
	facts.noCloudKey = in.NoCloudKey
	if facts.plan.CloudSigningKey != nil {
		if facts.boundKeys, err = BoundCloudKeys(fsys); err != nil {
			return nil, err
		}
	}
	facts.temp = lookAtTemporaryNames(fsys, name, facts.looksAt(facts.born)...)
	switch {
	case facts.temp.trustUnknown:
		facts.trustTemp = standsUnknown
	case facts.temp.trust:
		facts.trustTemp = standsYes
	}
	if err := checkCloseClock(now, facts); err != nil {
		return nil, err
	}
	// what stands in the way of a new apply is looked at before the record is written, and said after it
	way := &closeWay{}
	if facts.adoption || facts.change || facts.sealed != nil || facts.loads() || facts.answers() {
		way.words, way.known = inTheWay(fsys, st, name)
	}
	if facts.sealed != nil && facts.plan.CardSetup != nil {
		way.otherCandidate = facts.otherCandidate(fsys, st)
	}
	planDigest := facts.attempt.PlanSHA256
	attemptDigest := files.Digest(facts.attemptBytes)
	closing, ok := closingName(name, attemptDigest)
	if !ok {
		// no run makes such a folder, and a name without the time of the ceremony would bring the fork of two closes back
		return nil, refused(ReasonAttemptDamaged, "the name of the folder of the ceremony does not start with a time, so no closing folder can be named for it")
	}
	// Something that already stands at the name is found before a temporary folder is made, so only a close that loses a race leaves one.
	ents, err := fsx.ReadDir(fsys, historyDir)
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		if e.Name() == closing {
			return nil, refused(ReasonClosingNameTaken, takenWords, jsonset.EscapeExact(closing))
		}
	}
	// what the closing record will list, the look at it and the warning are shown BEFORE the confirmation is asked or checked: the person confirms having read them
	shownFrom := out.count()
	facts.describe(out, name, attemptDigest, reason)
	by, err := confirmClose(ctx, in, planDigest, shownFrom)
	if err != nil {
		return nil, err
	}
	transcript, err := out.Transcript()
	if err != nil {
		return nil, err
	}
	if err := checkTranscript(transcript); err != nil {
		return nil, fmt.Errorf("the transcript of the close cannot be written, and nothing was written: %w", err)
	}
	rec := &files.Record{
		Version: files.RecordVersion(by), Ceremony: closing, Command: files.CommandClose, Outcome: files.OutcomeClosed,
		PrevRecordSHA256: st.End, FinishedAt: timeText(now), RanOn: RanOnWorkstation,
		Confirmation:     &files.Confirmation{By: by, At: timeText(now)},
		Artifacts:        facts.refs(),
		TranscriptSHA256: files.Digest(transcript),
		Closes: &files.Closes{Ceremony: name, AttemptSHA256: attemptDigest, Reason: reason,
			BirthsSHA256: facts.birthsSHA, SignaturesSHA256: facts.signsSHA},
	}
	data, err := rec.Canonical()
	if err != nil {
		return nil, fmt.Errorf("the closing record cannot be made, and nothing was written: %w", err)
	}
	if _, err := files.ReadRecord(data); err != nil {
		return nil, fmt.Errorf("the closing record does not read back, and nothing was written: %w", err)
	}
	folder := historyDir + "/" + closing
	// close judged the bundle, and then waited for a person. Right before it writes it judges again what it showed (several reads of files, which take their time), and the look
	// at the history comes LAST, right before the write: the attempt is still open and the end of the history is still the one that it judged, so that a record that was written
	// during the reads is seen too. A record that was written in between (another command, a run that was alive) is not a thing to close over.
	if now, ierr := history.Inspect(ctx, fsys); ierr != nil {
		return nil, ierr
	} else if !sameShown(fsys, now, name, facts) {
		// what the closing record would list, and what close printed of the files under temporary names, was read before the confirmation: anything that differs from what was
		// shown is a refusal with nothing written, so that the record never holds digests that are not the digests of the files, and the transcript holds what stands
		return nil, refused(ReasonBundleChanged, "what close showed changed while it waited: the files that the closing record would list, the attempt, or what stands under a temporary name are not what was shown above; run close again and read what it shows")
	}
	again, ierr := history.Inspect(ctx, fsys)
	if ierr != nil {
		return nil, ierr
	}
	// a sealed file that a live run of a set-up wrote during the reads is a notice of the history only, and is looked for by itself
	opened := func(n string) bool { return !slices.Contains(st.Unfinished, n) }
	if !sameEnd(again, name, st.End) || slices.ContainsFunc(again.State.Unfinished, opened) || !sameSealed(fsys, again, facts.plan, facts) {
		return nil, refused(ReasonBundleChanged, "the bundle changed while close waited: the attempt of history/%s is no longer open, or another one was opened, or the history moved, or it does not hold now; run ritueel status and read what it says, and run close again if the attempt is still open", jsonset.EscapeExact(name))
	}
	err = in.Writer.WriteSet(folder, []fsx.NewFile{
		{Name: files.TranscriptFile, Data: transcript, Perm: fileMode},
		{Name: files.RecordFile, Data: data, Perm: fileMode},
	})
	if errors.Is(err, fs.ErrExist) {
		// Something stands at the name, and the name is the same for every close of one attempt. It is a close of this attempt that got there
		// first only when the attempt is settled now; otherwise it is something else, and the closing record cannot be written.
		again, ierr := history.Inspect(ctx, fsys)
		if ierr != nil {
			// what stands there was not established, so it is not said: this is a fault of the run
			return nil, fmt.Errorf("%s: the history could not be read again to see why: %w", tempWords, ierr)
		}
		if again.State != nil && !slices.Contains(again.State.Unfinished, name) {
			return nil, &RefusedError{Reasons: []string{ReasonAlreadyResolved},
				Msg: fmt.Sprintf("the attempt of the ceremony history/%s is no longer an open attempt: something settled it while this close ran; %s", jsonset.EscapeExact(name), tempWords)}
		}
		return nil, &RefusedError{Reasons: []string{ReasonClosingNameTaken}, Msg: fmt.Sprintf(takenWords, jsonset.EscapeExact(closing)) + "; " + tempWords}
	}
	done := &CloseDone{Ceremony: closing, Closed: name, RecordPath: folder + "/" + files.RecordFile, RecordSHA256: files.Digest(data), AttemptSHA256: attemptDigest,
		Artifacts: facts.refs()}
	if facts.set != nil {
		done.Set = facts.set.name
	}
	if facts.left != nil {
		done.Set = facts.left.set
	}
	if facts.company != nil {
		done.Set = facts.company.left.set
	}
	if err != nil {
		failure := fmt.Errorf("%s: %w", writeFailureWords(err, closing), err)
		var fe *fsx.Error
		if errors.As(err, &fe) && recordStands(fe) {
			// the record stands although the run failed: a caller that reads the failure must be able to see it
			return done, failure
		}
		return nil, failure
	}
	rep, err := history.Check(ctx, fsys)
	if err != nil {
		return done, fmt.Errorf("the closing record is written, and the history could not be checked after it: %w", err)
	}
	if !rep.Clean() || len(rep.Ends) != 1 || rep.Ends[0] != done.RecordSHA256 {
		return done, errors.New("the closing record is written, and the check of the history refuses the bundle or does not end at it: run ritueel check history and read what it says")
	}
	done.EndLine, done.Records = rep.EndLine(), rep.Records
	out.Err("the closing record is history/%s/record.json, digest %s", jsonset.EscapeExact(closing), done.RecordSHA256)
	for _, line := range facts.wayOn(way) {
		out.Err("%s", line)
	}
	out.Out("%s", done.EndLine)
	return done, nil
}

// ReasonBundleChanged is the refusal of close when the bundle changed while it waited for the confirmation: the attempt is no longer open, or the history moved, or it
// does not hold now.
const ReasonBundleChanged = "bundle-changed"

// sameEnd says that the end of the history that close judged is still the end of the history now.
func sameEnd(again *history.Inspection, name, end string) bool {
	return again != nil && again.State != nil && again.Report.Clean() && slices.Contains(again.State.Unfinished, name) && again.State.End == end
}

// sameShown judges the bundle again as close judged it before the confirmation, and says that it came to the same: the attempt files (the attempt, the plan and the two
// journals), the set that the closing record would list (its name, the digest of each file and the sentence of the look), and the lines about the files under temporary names.
func sameShown(fsys fsx.FS, again *history.Inspection, name string, was *closeFacts) bool {
	now, err := readCloseFacts(fsys, name)
	if err != nil || files.Digest(now.attemptBytes) != files.Digest(was.attemptBytes) || now.attempt.PlanSHA256 != was.attempt.PlanSHA256 ||
		!slices.EqualFunc(now.births, was.births, sameLine) || !slices.EqualFunc(now.signs, was.signs, sameLine) ||
		now.birthsSHA != was.birthsSHA || now.signsSHA != was.signsSHA {
		return false
	}
	if was.change {
		if again == nil || again.State == nil {
			return false
		}
		set, err := standingSet(fsys, again.State, now)
		if err != nil || !slices.Equal(set.refs(), was.set.refs()) || !slices.Equal(leftAnswer(fsys, now.plan), was.answer) {
			return false
		}
	}
	if !sameSealed(fsys, again, now.plan, was) {
		return false
	}
	if was.left != nil {
		if again == nil || again.State == nil {
			return false
		}
		left, err := standingBirth(fsys, again.State, now.plan)
		if err != nil || !left.same(was.left) {
			return false
		}
	}
	born := readCloseBirths(fsys, now)
	if !slices.Equal(born, was.born) {
		return false
	}
	t := lookAtTemporaryNames(fsys, name, was.looksAt(born)...)
	return slices.Equal(t.lines, was.temp.lines) && t.more == was.temp.more && t.trust == was.temp.trust && t.trustUnknown == was.temp.trustUnknown
}

// sameSealed looks again for the sealed file of a set-up or the backup of a make, and says that it is the one that was shown. It is true for any
// other plan.
func sameSealed(fsys fsx.FS, again *history.Inspection, plan *files.Plan, was *closeFacts) bool {
	if was.company != nil {
		if again == nil || again.State == nil || again.Report == nil || companyMadeBy(plan) == nil {
			return false
		}
		company, err := standingCompany(fsys, again.State, again.Report, plan)
		return err == nil && company.same(was.company)
	}
	if was.backup != nil {
		if again == nil || again.Report == nil || plan.EncryptionKey == nil {
			return false
		}
		backup, err := standingBackup(fsys, again.Report, plan)
		return err == nil && backup.same(was.backup)
	}
	if was.sealed == nil {
		return true
	}
	if _, _, ok := sealingOf(plan); again == nil || again.Report == nil || !ok {
		return false
	}
	sealed, err := standingSealed(fsys, again.Report, plan)
	return err == nil && sealed.same(was.sealed)
}

// refs are the files that the closing record lists, never nil: the sealed file of a set-up, or the files of the trust set of a change, and for a make
// the backup too, all in the order of their paths.
func (f *closeFacts) refs() []files.FileRef {
	if f.loads() || f.answers() {
		return []files.FileRef{}
	}
	if f.company != nil {
		return f.company.refs()
	}
	if f.left != nil {
		return append([]files.FileRef{}, f.left.files...)
	}
	if f.sealed != nil {
		return f.sealed.refs()
	}
	if f.backup == nil {
		return f.set.refs()
	}
	// "sealed/" comes before "trust/"
	return append(f.backup.refs(), f.set.refs()...)
}

// looksAt are the folders that close looks at for temporary names beside its own: for a set-up the folder of the sealed files.
func (f *closeFacts) looksAt(born []closeBirth) []string {
	if _, _, ok := sealingOf(f.plan); ok {
		return []string{files.SealedCardsDir}
	}
	if f.plan.EncryptionKey != nil {
		return []string{files.SealedEncryptionDir}
	}
	if a := f.plan.CardSecretsAnswer; a != nil {
		return []string{path.Dir(a.Writes)}
	}
	if f.left != nil {
		return f.left.dirs
	}
	if f.company != nil {
		return append(slices.Clone(f.company.left.dirs), files.SealedCardsDir)
	}
	if in := f.plan.Intermediate; in != nil {
		return []string{"requests/" + in.Stem}
	}
	return closeLooksAt(born)
}

// sameLine says that two lines of a journal are the same bytes.
func sameLine(a, b []byte) bool { return string(a) == string(b) }

// closingName is the name of the closing folder of an attempt: the time part of the name of the ceremony that is closed, "-close-" and the first eight
// characters of the digest of the attempt. It is the same for every close of one attempt. A name that does not start with a time has none (ok is false).
func closingName(closed, attemptDigest string) (name string, ok bool) {
	part, _, found := strings.Cut(closed, "-")
	if !found {
		return "", false
	}
	if _, err := time.Parse(ceremonyTimeLayout, part); err != nil {
		return "", false
	}
	return part + "-" + files.CommandClose + "-" + attemptDigest[:8], true
}

// notOpen is the refusal for a ceremony that is not an open attempt: one that holds an attempt that a record settles, or none.
func notOpen(fsys fsx.FS, name string) error {
	ents, err := fsx.ReadDir(fsys, historyDir+"/"+name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return refused(ReasonNoAttempt, "there is no ceremony history/%s in this bundle", jsonset.EscapeExact(name))
	case err != nil:
		return fmt.Errorf("the folder history/%s cannot be listed: %w", jsonset.EscapeExact(name), err)
	}
	for _, e := range ents {
		if e.Name() == files.AttemptFile {
			return refused(ReasonAlreadyResolved, "the attempt of the ceremony history/%s is settled by a record, its own or a closing record%s", jsonset.EscapeExact(name), settledSetUp(fsys, name))
		}
	}
	return refused(ReasonNoAttempt, "the ceremony history/%s holds no attempt", jsonset.EscapeExact(name))
}

// readCloseFacts reads the attempt, the plan and the two journals of the ceremony, and holds them to each other.
func readCloseFacts(fsys fsx.FS, name string) (*closeFacts, error) {
	dir := historyDir + "/" + name + "/"
	damaged := func(format string, args ...any) error {
		return refused(ReasonAttemptDamaged, format, args...)
	}
	f := &closeFacts{kinds: map[string]int{}}
	b, err := fsx.ReadFile(fsys, dir+files.AttemptFile)
	if err != nil {
		return nil, damaged("the attempt of the ceremony cannot be read")
	}
	f.attemptBytes = b
	if f.attempt, err = files.ReadAttempt(b); err != nil || f.attempt.Ceremony != name {
		return nil, damaged("the attempt of the ceremony is not an attempt of that ceremony")
	}
	pb, err := fsx.ReadFile(fsys, dir+files.PlanFile)
	if err != nil {
		return nil, damaged("the plan of the ceremony cannot be read")
	}
	if files.Digest(pb) != f.attempt.PlanSHA256 {
		return nil, damaged("the plan of the ceremony is not the plan that its attempt names")
	}
	if f.plan, err = files.ReadPlan(pb); err != nil {
		return nil, damaged("the plan of the ceremony cannot be read")
	}
	if f.plan.Ceremony != name {
		return nil, damaged("the plan in the folder of the ceremony is the plan of another ceremony")
	}
	// the history links the trust set of an attempt only when the plan names that folder, and the root file is looked for under the label of the
	// plan, so the attempt and the plan must name one root
	if (f.plan.Root == nil && f.attempt.Root != "") || (f.plan.Root != nil && f.attempt.Root != f.plan.Root.Label) {
		return nil, damaged("the attempt and the plan of the ceremony do not name the same root")
	}
	if f.plan.CardLoad != nil && files.CheckLoadAttempt(f.attempt) != nil {
		return nil, damaged("the attempt of a load names a root, and a load uses none")
	}
	f.adoption = len(f.plan.Adoption) > 0
	// a renewal is a change: its run writes a trust set and nothing else
	f.change = len(f.plan.Bindings) > 0 || f.plan.EncryptionKey != nil || f.plan.ChangesSubkeys() != nil || f.plan.Renewal != nil || f.plan.CompanyRetire != nil
	// told here, so that every reader of these facts judges the same ([standingSet] and [closeFacts.wayOn] use it)
	f.visit = visitsStandby(fsys, f.plan.Renewal, f.plan.Root)
	f.labels = planLabels(f.plan)
	read := func(file string, parse func([]byte) error) ([][]byte, bool, string, error) {
		lines, partial, err := fsx.ReadJournal(fsys, dir+file)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, false, files.JournalAbsent, nil
		}
		if err != nil {
			return nil, false, "", damaged("the journal %s cannot be read", file)
		}
		// the bytes of the file, from the one read: each line with its line feed, then what follows the last one
		var all []byte
		for _, l := range lines {
			if err := parse(l); err != nil {
				return nil, false, "", damaged("the journal %s holds a line that is not of the form that ritueel writes", file)
			}
			all = append(append(all, l...), '\n')
		}
		return lines, len(partial) > 0, files.Digest(append(all, partial...)), nil
	}
	if f.births, f.birthsCut, f.birthsSHA, err = read(files.BirthsFile, func(l []byte) error { _, err := files.ReadBirthLine(l); return err }); err != nil {
		return nil, err
	}
	if f.signs, f.signsCut, f.signsSHA, err = read(files.SignaturesFile, func(l []byte) error {
		s, err := files.ReadSignatureLine(l)
		if err == nil {
			f.kinds[s.Kind]++
		}
		return err
	}); err != nil {
		return nil, err
	}
	return f, nil
}

// AdoptionBeyondClose reports whether the open ceremony name of the bundle is an adoption that stopped after it wrote its
// root file or its trust set, which [Close] does not settle. It reads only. It is false for a bundle that holds a
// completed ceremony, and when that cannot be told: a bundle whose history does not hold, or an attempt that cannot be
// read, is left to Close and its own words.
func AdoptionBeyondClose(ctx context.Context, fsys fsx.FS, name string) (bool, error) {
	insp, err := history.Inspect(ctx, fsys)
	if err != nil {
		return false, err
	}
	if !insp.Report.Clean() || insp.State == nil || !slices.Contains(insp.State.Unfinished, name) {
		return false, nil
	}
	// a folder where a ceremony was completed holds what is not to be left behind
	completed := func(c history.CeremonyInfo) bool { return c.Outcome == files.OutcomeCompleted }
	if slices.ContainsFunc(insp.State.Chain, completed) {
		return false, nil
	}
	f, err := readCloseFacts(fsys, name)
	if err != nil {
		var ref *RefusedError
		if errors.As(err, &ref) {
			return false, nil
		}
		return false, err
	}
	return f.adoption && standsFrom(fsys, insp.State, name) == standsYes, nil
}

// setStands refuses a ceremony whose stopped run left a root file or a trust set standing, where closing that case is not built. It is told by the kind of the
// plan. The plan of an adoption writes a root file and a trust set, and both are looked for: any that stands is refused. The plan of a change of the adopted key writes a
// trust set only: the root.json that stands in the bundle is the adoption's, always, and is no sign of the stopped run. A trust set that a change left is
// listed by the closing record ([standingSet], which is kept in f), so only a state that [standingSet] does not cover is refused here, as the refusal that it gives.
func setStands(fsys fsx.FS, st *history.State, f *closeFacts) error {
	const words = "the stopped run left %s standing, and closing that case is not built yet; ritueel check history says what stands"
	if companyMadeBy(f.plan) != nil {
		return nil // whatever it left is listed by the closing record, or is refused ([standingCompany])
	}
	if f.plan.MainKeyBirth != nil || f.plan.CloudBirth != nil {
		var err error
		f.left, err = standingBirth(fsys, st, f.plan)
		return err
	}
	if f.change {
		var err error
		f.answer = leftAnswer(fsys, f.plan)
		f.set, err = standingSet(fsys, st, f)
		return err
	}
	if f.plan.TrustSequence != nil {
		for _, u := range st.Unlisted {
			if u.Number == *f.plan.TrustSequence {
				return refused(ReasonSetStands, words, "a trust set")
			}
		}
	}
	// A plan can name more than one root: the first apply of a bundle that is not personal makes two keys (record 0005, rule 20) and writes the
	// root.json of each, in the order of their labels, so every label that the plan lists is looked at, and not only the first (the root of the plan).
	// The root file is what stands; an empty folder roots/<label>/, or a temporary name in it, is not a root file.
	for _, label := range f.labels {
		ents, err := fsx.ReadDir(fsys, "roots/"+label)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		for _, e := range ents {
			if e.Name() == files.RootJSONFile {
				return refused(ReasonSetStands, words, "a root file")
			}
		}
	}
	return nil
}

// checkCloseClock refuses a clock that shows a time before the ceremony that is closed, as apply refuses a clock behind the ceremony time of its plan
// ([ReasonClockBehind], no tolerance): the closing record would be dated before the attempt that it settles. The time of the ceremony is the later of the
// ceremony time that its plan states and the time that its attempt states; one that neither states is not judged.
func checkCloseClock(now time.Time, f *closeFacts) error {
	var at time.Time
	for _, text := range []string{f.plan.CeremonyTime, f.attempt.StartedAt} {
		if text == "" {
			continue
		}
		if t, err := time.Parse(time.RFC3339, text); err == nil && t.After(at) {
			at = t
		}
	}
	if !at.IsZero() && now.Before(at) {
		return refused(ReasonClockBehind, "the clock of this machine is before the ceremony it closes; set the clock")
	}
	return nil
}

// planLabels are the labels of the roots that a plan lists: the label of its root and the label of each key it makes, once each, in order.
func planLabels(p *files.Plan) []string {
	var out []string
	add := func(l string) {
		if l != "" && !slices.Contains(out, l) && fsx.CheckName(l) == nil && !strings.Contains(l, "/") {
			out = append(out, l)
		}
	}
	if p.Root != nil {
		add(p.Root.Label)
	}
	if b, err := json.Marshal(p.Births); err == nil {
		var births []struct {
			Label string `json:"label"`
		}
		if json.Unmarshal(b, &births) == nil {
			for _, x := range births {
				add(x.Label)
			}
		}
	}
	return out
}

// confirmClose asks for the confirmation of the close, as apply asks for the one of a plan (record 0005, rules 9 and 14): the first eight
// characters of the digest of the plan of the attempt typed at a terminal, or the whole digest with --confirm. A close signs nothing, so in the
// window it is a button, under what close printed from the line shownFrom on. It returns how it was confirmed.
func confirmClose(ctx context.Context, in CloseIn, digest string, shownFrom int) (string, error) {
	out, c := in.Env.Out, in.Confirm
	out.Err("%s", ReasonStoredWords)
	if c.Window != nil {
		if c.Flag {
			return "", errTwoConfirmations
		}
		q := WindowQuestion{Title: "Close the ceremony that stopped", Button: "Close it", Words: out.linesFrom(shownFrom), Digest: digest}
		return askInWindow(ctx, in.Writer.FS, out, c.Window, q, nil)
	}
	if c.Flag {
		if c.Digest != digest {
			out.Err("not confirmed: --confirm is not the digest of the plan of this attempt")
			return "", ErrNotConfirmed
		}
		out.Err("confirmed with --confirm, the whole plan digest")
		return ConfirmedFlag, nil
	}
	if !in.Env.InIsTerminal || in.Env.In == nil {
		out.Err("not confirmed: standard input is not a terminal: a script passes --confirm DIGEST, the digest of the plan of the attempt")
		return "", ErrNotConfirmed
	}
	out.Err("the plan digest of the attempt is %s", digest)
	out.Err("type the first %d characters of that digest, and nothing more, and press Enter:", typedLength)
	line, err := readTypedLine(in.Env.In)
	if err != nil {
		out.Err("not confirmed: no line of at most %d bytes was read", maxTypedLine)
		return "", ErrNotConfirmed
	}
	if !typedMatches(line, digest) {
		out.Err("not confirmed: what was typed is not the first %d characters of the plan digest", typedLength)
		return "", ErrNotConfirmed
	}
	out.Err("confirmed by typing the first %d characters of the plan digest", typedLength)
	return ConfirmedTyped, nil
}

// describe prints what the files of the stopped ceremony show, and the two journals.
func (f *closeFacts) describe(out *Console, name, attemptDigest, reason string) {
	out.Err("closing the attempt of the ceremony history/%s: the attempt is %s, written for the plan %s, and no record settles it", jsonset.EscapeExact(name), attemptDigest[:8], f.attempt.PlanSHA256[:8])
	out.Err("the reason given: %s", jsonset.Escape(reason))
	// a set-up, a load or the adoption of a card says its journals only when they hold something
	empty := len(f.births) == 0 && len(f.signs) == 0 && !f.birthsCut && !f.signsCut
	if !empty || (f.sealed == nil && !f.loads() && !f.answers()) {
		for _, j := range []struct{ file, digest string }{{files.BirthsFile, f.birthsSHA}, {files.SignaturesFile, f.signsSHA}} {
			if j.digest == files.JournalAbsent {
				out.Err("the closing record says that %s is not there", j.file)
			} else {
				out.Err("the closing record holds the digest of %s as it stands: %s", j.file, j.digest)
			}
		}
	}
	if f.plan.CloudBirth != nil {
		for _, line := range append(f.cloudLines(), f.temp.words()...) {
			out.Err("%s", line)
		}
		out.Err("this command did not ask the cloud key service")
		return
	}
	if f.company != nil {
		for _, line := range append(f.companyLines(), f.temp.words()...) {
			out.Err("%s", line)
		}
		out.Err("this command did not look at any card or key directory")
		return
	}
	if f.left != nil {
		for _, line := range append(f.birthLines(), f.temp.words()...) {
			out.Err("%s", line)
		}
		out.Err("this command did not look at any card or key directory")
		return
	}
	// a set-up of a card signs nothing and makes no key: its journals are empty, and are said only when they are not
	if f.sealed != nil {
		lines := f.setupLines
		if f.plan.CardAdoption != nil {
			lines = f.rootCardLines
		}
		for _, line := range lines() {
			out.Err("%s", line)
		}
	}
	if f.loads() {
		for _, line := range f.loadLines() {
			out.Err("%s", line)
		}
	}
	if f.answers() {
		for _, line := range f.cardAnswerLines() {
			out.Err("%s", line)
		}
	}
	if (f.sealed != nil || f.loads() || f.answers()) && len(f.births) == 0 && len(f.signs) == 0 && !f.birthsCut && !f.signsCut {
		for _, line := range f.temp.words() {
			out.Err("%s", line)
		}
		out.Err("this command did not look at the card")
		return
	}
	keys := 0
	for _, l := range f.births {
		if line, err := files.ReadBirthLine(l); err != nil || line.Purpose != files.PurposeHalfBornDeleted {
			keys++
		}
	}
	out.Err("the journal of births lists %s", plural(int64(keys), "key", "keys"))
	for _, l := range f.births {
		out.Err("  %s", string(l))
	}
	if f.birthsCut {
		out.Err("the last line of the journal of births was cut and is not counted")
	}
	kinds := make([]string, 0, len(f.kinds))
	for k := range f.kinds {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	by := make([]string, 0, len(kinds))
	for _, k := range kinds {
		by = append(by, fmt.Sprintf("%d of the kind %s", f.kinds[k], k))
	}
	line := "the journal of signatures lists " + plural(int64(len(f.signs)), "signature", "signatures")
	if len(by) > 0 {
		line += ": " + strings.Join(by, ", ")
	}
	out.Err("%s", line)
	for _, l := range f.signs {
		out.Err("  %s", string(l))
	}
	if f.signsCut {
		out.Err("the last line of the journal of signatures was cut and is not counted")
	}
	out.Err("the journals show what was recorded; a signature that was made just before the stop may have no line")
	for _, line := range f.changeWords() {
		out.Err("%s", line)
	}
	switch {
	case !f.adoption:
	case f.trustTemp == standsYes:
		out.Err("a temporary name stands in trust/, and every reader of the bundle skips it: what stands under it is named below, with its digests, and this command did not read it as a certificate; it stays in the bundle for good, whoever reads the bundle can read it, and a certificate in it is not to be imported into any OpenPGP program; nothing is to be deleted by hand")
	case f.trustTemp == standsUnknown:
		out.Err("whether a temporary folder of the writer stands in trust/ was not established: if one does, every reader of the bundle skips it, it may hold the certificate of the stopped run with the signatures of the user IDs, which the real key made, it stays in the bundle for good, whoever reads the bundle can read it, and that certificate is not to be imported into any OpenPGP program")
	case f.adoption:
		out.Err("the signatures of the user IDs of an adoption lived only in the certificate that was never written, so no file of the bundle holds them")
	}
	if f.kinds[files.KindPrimaryRevocation] > 0 {
		out.Err("each revocation signature in the journal may have an encrypted revocation file in the key directory of the stopped run, and the key file there, if it stands, is an encrypted copy of the key under the new passphrase; what to do with them is for you to decide")
	}
	for _, line := range f.temp.words() {
		out.Err("%s", line)
	}
	out.Err("this command did not look at any key directory")
}

// closeWay is what stands in the way of an apply in the bundle after the close: the words, and whether it was established.
type closeWay struct {
	words []string
	known bool
	// otherCandidate is true when another sealed file of the card and the generation of a set-up waits too.
	otherCandidate bool
}

// wayOn says how to go on after the close: nothing is to be deleted or changed by hand. For the attempt of an adoption the way on is to apply again
// in this bundle with a fresh key directory, which makes a new plan, and it is said only when the facts of the bundle make it true: nothing stands in
// the way. Otherwise the words say what stands in the way, or that it was not established, and promise nothing. For any other plan the way on is a
// new bundle, since only a personal bundle is applied to again after a close.
func wayOn(adoption bool, way *closeWay) []string {
	if adoption {
		lines := []string{"the plan of this ceremony is never run again, and ritueel apply refuses it"}
		switch {
		case way != nil && way.known && len(way.words) == 0:
			lines = append(lines, "to try again, run ritueel apply again in this bundle with a fresh key directory: it makes a new plan; nothing is to be deleted or changed in the history by hand")
		case way != nil && way.known:
			lines = append(lines, "ritueel apply cannot be run again in this bundle yet: "+strings.Join(way.words, "; ")+"; nothing is to be deleted or changed in the history by hand")
		default:
			lines = append(lines, "whether ritueel apply can be run again in this bundle was not established; run ritueel apply and read what it says; nothing is to be deleted or changed in the history by hand")
		}
		return append(lines, "the key directory of the stopped run may hold an encrypted copy of the key under the passphrase chosen then and revocation files that no record lists; it is not to be used as the copy for the restore check")
	}
	return []string{
		"the plan of this ceremony is never run again, and ritueel apply refuses it",
		"to try again, make a new bundle with the same wanted files and use a fresh key directory; nothing is to be deleted or changed in the history by hand",
	}
}
