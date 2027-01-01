package ceremony

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/personalset"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/trustset"
)

// This file is the run of a change of the adopted key AFTER its attempt is opened, in the order of writes of every ceremony: the attempt, the signatures
// with a journal line each, the journals, the transcript, the next trust set, the record, and the check of what stands. A change writes one trust set and
// nothing else beside its ceremony folder: the root.json of the adoption stays as it is, and the key directory is only read.

// changeProgress is what the run of a change knows it wrote, for the words of a stop.
type changeProgress struct {
	attempt     int // 0 no attempt stands, 1 the write was tried and is not known, 2 written
	lines       int // the lines of the journal of signatures that were written
	lineMaybe   bool
	transcript  bool // a write was tried
	set         bool // a write was tried
	setDir      string
	recordTried bool
	recorded    bool
	// late: the look just before the record failed; overtaken: it found the bundle not as this run left it.
	late, overtaken bool
	// slots says what the slot of each birth of the plan may hold, once the births began; requests are the names of the requests whose write was tried.
	slots    []string
	requests []string
	// unlisted is the slot of a new key that was asked to sign and whose signature has no line in the journal, "" when there is none.
	unlisted string
	// cloud is there once the run began to make a signing key in the cloud key service.
	cloud *cloudKeyProgress
}

// runChange is the run of a change: [run.prepareChange], and then the attempt, the look at the history ([run.lookAgain]), the make step, the journals, the
// transcript, the trust set, the record and the self-check. Every fault from the attempt on is a [*StoppedError] (exit code 1), also one whose cause is a
// refusal, and says how to settle the attempt.
func (r *run) runChange() (*Done, error) {
	prep, err := r.prepareChange()
	if err != nil {
		return nil, err
	}
	defer prep.release()
	if err := r.checkChangeClock(); err != nil {
		return nil, r.beforeChangeAttempt(err)
	}
	now, err := r.in.Env.now()
	if err != nil {
		return nil, r.beforeChangeAttempt(err)
	}
	if err := r.ctx.Err(); err != nil {
		return nil, r.beforeChangeAttempt(err)
	}
	r.started = timeText(now)
	w := &changeProgress{}
	r.wrote = w
	k := r.plan.changeKey()
	trace, err := r.folder.Start(files.Attempt{Version: files.FormatVersion, Ceremony: r.plan.Name, PlanSHA256: r.plan.SHA256, Root: k.label, StartedAt: r.started})
	if err != nil {
		if errors.Is(err, ErrAttemptExists) {
			return nil, &RefusedError{
				Reasons: []string{ReasonPlanUsed},
				Msg: fmt.Sprintf("history/%s holds an attempt already, so another run of this plan was first; this run wrote no attempt and signed nothing, and the attempt of the other run was not changed; look at the folder and at ritueel check history",
					jsonset.EscapeExact(r.plan.Name)),
			}
		}
		w.attempt = 1
		return nil, r.changeStop(StepAttempt, err)
	}
	w.attempt = 2
	if err := r.lookAgain(); err != nil {
		return nil, r.changeStop(StepLookAgain, err)
	}
	made, err := r.makeChangeCounted(prep, trace)
	if err != nil {
		return nil, err
	}
	// the backup of a new encryption key stands, read back and opened, before anything public is written
	enc := prep.op.enc
	if enc != nil {
		if step, err := r.sealBackup(enc, made); err != nil {
			return nil, r.changeStop(step, err)
		}
	}
	if err := r.closeChangeJournals(made); err != nil {
		return nil, r.changeStop(StepJournals, err)
	}
	if err := r.writeChangeTranscript(made); err != nil {
		return nil, r.changeStop(StepTranscript, err)
	}
	if enc != nil {
		if err := r.beforeMakeSet(enc); err != nil {
			return nil, r.changeStop(StepArtifacts, err)
		}
	}
	var set *changeSet
	if made.set != nil {
		set, err = r.writeRootSet(made.set, prep.op.records())
	} else {
		set, err = r.writeChangeSet(made)
	}
	if err != nil {
		return nil, r.changeStop(StepArtifacts, err)
	}
	// the last look before the record, as in the other runs: another command may have written while this run worked
	if err := r.lookBeforeRecord(); err != nil {
		r.wrote.late, r.wrote.overtaken = true, errors.Is(err, errBundleChanged)
		return nil, r.changeStop(StepLookAgain, err)
	}
	rb, err := r.recordChange(set, prep.op.records())
	if err != nil {
		return nil, r.changeStop(StepRecord, err)
	}
	r.sayCloudAudit(prep) // before the check: the root card signed for the key, whatever the check finds
	done, err := r.changeSelfCheck(made, rb)
	if err != nil {
		return nil, r.changeStop(StepCheck, err)
	}
	return done, nil
}

// beforeChangeAttempt is the error of a fault that was found after the preparation and before the attempt.
func (r *run) beforeChangeAttempt(err error) error {
	if r.in.Saved {
		return err
	}
	var refused *RefusedError
	if errors.As(err, &refused) {
		return &RefusedError{Reasons: slices.Clone(refused.Reasons), Msg: strings.TrimSuffix(refused.Msg, "; nothing was written") + r.wroteNothingMore()}
	}
	return r.changeStop(StepAttempt, err)
}

// makeChangeCounted is the make step with the journal of the attempt.
func (r *run) makeChangeCounted(prep *changePrep, trace Trace) (*ChangeMade, error) {
	old, held0 := r.signedCertificate()
	m := &changeMaker{env: r.in.Env, plan: r.plan, old: old, journal: trace.Signatures(), tell: r.tell}
	listed := r.plan.changeKey().certSHA256
	if r.plan.Renews() {
		// the plan of a renewal names no certificate: the one that the newest record lists is held, as judged under the lock
		listed = held0
	}
	held, err := certificateHeld(m.old, listed)
	if err != nil {
		return nil, r.changeStop(StepChangeSign, err)
	}
	m.held = held
	var births []MadeBirth
	var birthLines [][]byte
	if prep.card != nil {
		var step string
		births, birthLines, step, err = r.makeCardKeys(prep, trace, m)
		r.wrote.lines, r.wrote.lineMaybe = len(m.lines), m.cut
		if err != nil {
			return nil, r.changeStop(step, err)
		}
	}
	if prep.cloud != nil {
		births, birthLines, err = r.makeCloudKey(prep, trace, m)
		r.wrote.lines, r.wrote.lineMaybe = len(m.lines), m.cut
		if err != nil {
			return nil, r.changeStop(StepCloudKeys, err)
		}
	}
	var signer crypto.Signer // none for a plan that signs nothing
	if prep.key != nil {
		signer = prep.key
	}
	var root *RootSigner
	if prep.root != nil { // the day card is closed by now, or was never opened
		root, err = r.openRoot(prep, m)
		if err == nil {
			signer, err = root.Open(r.ctx)
		}
		if err != nil {
			return nil, r.changeStop(StepChangeSign, err)
		}
	}
	made, err := makeChange(r.ctx, m, prep.op, signer)
	if root != nil {
		if stopped := root.Stopped(); err != nil && stopped != nil {
			err = stopped // the signer's own words, whatever wrapped them
		}
		_ = root.Close() // every signature that was made is counted already
	}
	r.wrote.lines, r.wrote.lineMaybe = len(m.lines), m.cut
	if err != nil {
		step := StepChangeSign
		if m.merging {
			step = StepChangeCertificate
		}
		return nil, r.changeStop(step, err)
	}
	made.set = m.set
	if births != nil {
		made.Births, made.BirthJournal = births, JournalRead{Lines: birthLines}
	}
	switch {
	case prep.cloud != nil:
		made.Checked = append(made.Checked, checkedCloudKey)
	case births != nil:
		made.Checked = append(made.Checked, checkedCardKeys)
	}
	return made, nil
}

// closeChangeJournals closes the two journals, reads them back and holds them to what was made.
func (r *run) closeChangeJournals(made *ChangeMade) error {
	if err := r.ctx.Err(); err != nil {
		return err
	}
	if err := r.folder.End(); err != nil {
		return err
	}
	dir := historyDir + "/" + r.plan.Name + "/"
	var read [2]JournalRead
	for i, name := range []string{files.BirthsFile, files.SignaturesFile} {
		lines, partial, err := fsx.ReadJournal(r.in.Writer.FS, dir+name)
		if err != nil {
			return err
		}
		read[i] = JournalRead{Lines: lines, Partial: partial}
	}
	return CheckChangeJournals(r.plan, made, read[0], read[1])
}

// CheckChangeJournals judges the two journals of a change of the adopted key as they were read back from their files, against what was made and the plan
// that was run: whole lines, no birth, and for each signature of the plan the line that was written for it, byte for byte, and nothing more. The error is
// an [*ArtifactError].
func CheckChangeJournals(p *PlanOut, made *ChangeMade, births, signatures JournalRead) error {
	const art = "journals"
	bad := func(member, format string, args ...any) error { return artifactErr(art, member, format, args...) }
	planned := p.changeSignatures()
	switch {
	case len(planned) == 0 && !p.SignsNothing() || p.SHA256 == "" || made == nil:
		return bad("plan", "is not the plan of a change of the adopted key, or nothing was made")
	case len(births.Partial) != 0 || len(signatures.Partial) != 0:
		return bad("journal", "ends in a half line")
	case len(p.CardBirths) == 0 && len(births.Lines) != 0:
		return bad("births.jsonl", "holds %d lines, and a change gives birth to no key", len(births.Lines))
	case !p.MakesCloudKey() && (len(births.Lines) != len(p.CardBirths) || len(made.Births) != len(p.CardBirths) || len(made.BirthJournal.Lines) != len(p.CardBirths)):
		return bad("births.jsonl", "does not hold one line for each of the %d births of the plan", len(p.CardBirths))
	case !sameSignatures(planned, made.Signatures) || len(signatures.Lines) != len(planned) || len(made.Journal.Lines) != len(planned):
		return bad("signatures.jsonl", "does not hold one line for each of the %d signatures of the plan", len(planned))
	}
	// the new keys that signed, by the name of their request
	newKeys := map[string]string{}
	var held map[string]string // the public keys of the subkeys of the new certificate
	if len(p.CardBirths) > 0 {
		var err error
		if held, err = boundKeys(made.Certificate); err != nil {
			return artifactCause(art, "births.jsonl", err, "the new certificate cannot be read")
		}
	}
	onCards := births.Lines
	if p.MakesCloudKey() {
		var err error
		if newKeys, err = checkCloudJournal(p, made, births, held); err != nil {
			return err
		}
		onCards = nil
	}
	for i, raw := range onCards {
		l, err := files.ReadBirthLine(raw)
		if err != nil {
			return artifactCause(art, "births.jsonl", err, "the line %d is not a line of the form that ritueel writes", i+1)
		}
		b, m := p.CardBirths[i], made.Births[i]
		if l.Label != b.Label || l.Purpose != b.Purpose || l.Store != b.Store || l.Place != b.Place || l.PublicKeySHA256 != m.PublicKeySHA256 || held[l.PublicKeySHA256] == "" {
			return bad("births.jsonl", "the line %d is not the key of the plan that was bound", i+1)
		}
		if !bytes.Equal(raw, made.BirthJournal.Lines[i]) {
			return bad("births.jsonl", "the line %d is not the line that was written", i+1)
		}
		newKeys[m.Request] = m.Fingerprint
	}
	for i, raw := range signatures.Lines {
		l, err := files.ReadSignatureLine(raw)
		if err != nil {
			return artifactCause(art, "signatures.jsonl", err, "the line %d is not a line of the form that ritueel writes", i+1)
		}
		m := made.Signatures[i]
		signer := p.changeKey().fingerprint
		if m.Kind == files.KindSubkeyBackSignature {
			signer = newKeys[m.Subject]
		}
		if l.N != m.N || l.Kind != m.Kind || l.Key != m.Key || signer == "" || m.Key != signer || l.SignatureSHA256 != m.SignatureSHA256 || !isPin(m.SignatureSHA256) {
			return bad("signatures.jsonl", "the line %d is not the signature that was made", i+1)
		}
		if !bytes.Equal(raw, made.Journal.Lines[i]) {
			return bad("signatures.jsonl", "the line %d is not the line that was written", i+1)
		}
	}
	return nil
}

// writeChangeTranscript prints the checks that passed and what is written next, and writes what was printed. No line is printed from here to the record.
func (r *run) writeChangeTranscript(made *ChangeMade) error {
	r.console.Err("checked: %s", strings.Join(made.Checked, ", "))
	var born []PlanSubkey
	if r.plan.Binds() {
		born = r.plan.Bindings.born()
	}
	writes := changeWrites(*r.plan.Plan.TrustSequence, made.Fingerprint, born)
	if e := r.encryption(); e != nil && e.doc.Finishes == nil {
		writes = append([]string{jsonset.EscapeExact(e.path)}, writes...)
	}
	if r.plan.Renews() && made.set != nil {
		writes = writes[:0]
		for _, f := range made.set.Files {
			writes = append(writes, jsonset.EscapeExact(f.Path))
		}
	}
	r.console.Err("writes: %s", strings.Join(writes, ", "))
	tb, err := r.console.Transcript()
	if err != nil {
		return err
	}
	r.wrote.transcript = true
	return r.folder.WriteTranscript(tb)
}

// changeSet is the trust set that a change wrote: its folder in the bundle and the paths of its two files, in path order.
type changeSet struct {
	dir   string
	paths []string
}

// writeChangeSet writes the next trust set, whole or not at all, and judges it as it stands against the digest of the certificate that was made.
func (r *run) writeChangeSet(made *ChangeMade) (*changeSet, error) {
	if err := r.ctx.Err(); err != nil {
		return nil, err
	}
	seq := *r.plan.Plan.TrustSequence
	name, err := trustset.SetName(seq, made.CertificateSHA256)
	if err != nil {
		return nil, ownErr(err, "the trust set has no name that a trust set can have")
	}
	set := &changeSet{dir: trustDir + "/" + name}
	data := []fsx.NewFile{
		{Name: made.Fingerprint + personalset.CertificateExt, Data: bytes.Clone(made.Certificate), Perm: trustset.FileMode},
		{Name: made.Fingerprint + personalset.ArmouredExt, Data: bytes.Clone(made.Armoured), Perm: trustset.FileMode},
	}
	for _, f := range data {
		set.paths = append(set.paths, set.dir+"/"+f.Name)
	}
	slices.Sort(set.paths)
	r.wrote.set, r.wrote.setDir = true, set.dir
	if err := r.in.Writer.WriteSet(set.dir, data); err != nil {
		return nil, err
	}
	if err := CheckPersonalSet(r.in.Writer.FS, set.dir, seq, made.Fingerprint, made.CertificateSHA256); err != nil {
		return nil, err
	}
	return set, nil
}

// recordChange writes the ceremony record, last: it names the record before it, lists the two files of the new trust set and holds one entry for each
// request that was bound. The files of the requests are read once more by [Folder.Record], which refuses one that changed.
func (r *run) recordChange(set *changeSet, requests []files.RecordRequest) ([]byte, error) {
	if err := r.ctx.Err(); err != nil {
		return nil, err
	}
	in, err := r.changeRecordIn(set, requests)
	if err != nil {
		return nil, err
	}
	r.wrote.recordTried = true
	rb, err := r.folder.Record(in)
	if err != nil {
		return nil, err
	}
	r.wrote.recorded = true
	return rb, nil
}

// changeRecordIn is what the record of a change that wrote the set says.
func (r *run) changeRecordIn(set *changeSet, requests []files.RecordRequest) (RecordIn, error) {
	now, err := r.in.Env.now()
	if err != nil {
		return RecordIn{}, err
	}
	root := *r.plan.Plan.Root
	artifacts := slices.Clone(set.paths)
	if e := r.encryption(); e != nil {
		artifacts = append(artifacts, e.path)
	}
	var cloud *files.CloudSigningKey
	if r.change != nil && r.change.cloud != nil {
		cloud = r.change.cloud.read
	}
	return RecordIn{
		CloudSigningKey:  cloud,
		Command:          files.CommandApply,
		Outcome:          files.OutcomeCompleted,
		PrevRecordSHA256: r.plan.Plan.LastRecordSHA256,
		StartedAt:        r.started,
		FinishedAt:       timeText(now),
		Root:             &root,
		Confirmation:     &files.Confirmation{By: r.in.Confirm.by(), At: r.confirmed},
		RanOn:            RanOnWorkstation,
		LimitShown:       r.limitShown,
		Artifacts:        artifacts,
		Requests:         requests,
	}, nil
}

// changeSelfCheck reads the record again, runs the check of the history, which must be clean, one record longer and end at the new record, and reads the
// state of the key as the next ceremony reads it, which must be the certificate that was made. Then it prints the result.
func (r *run) changeSelfCheck(made *ChangeMade, rb []byte) (*Done, error) {
	fsys := r.in.Writer.FS
	recPath := historyDir + "/" + r.plan.Name + "/" + files.RecordFile
	disk, err := fsx.ReadFile(fsys, recPath)
	if err != nil {
		return nil, &checkFault{what: checkRecord, err: err}
	}
	if !bytes.Equal(disk, rb) {
		return nil, &checkFault{what: checkRecord, err: ownf("record.json on disk is not what was written")}
	}
	rec, err := files.ReadRecord(disk)
	if err != nil {
		return nil, &checkFault{what: checkRecord, err: err}
	}
	rep, err := history.Check(r.ctx, fsys)
	if err != nil {
		return nil, &checkFault{what: checkHistory, err: err}
	}
	if !rep.Clean() || rep.Records != r.recordsBefore+1 || len(rep.Ends) != 1 || rep.Ends[0] != files.Digest(rb) {
		return nil, &checkFault{what: checkHistory, err: errAdoptedBundleRefused}
	}
	st, err := personalstate.Read(r.ctx, fsys)
	if err != nil {
		return nil, &checkFault{what: checkTrustSet, err: err}
	}
	if r.plan.underEarlier() {
		st = st.EarlierState(made.Fingerprint) // the subkeys of an earlier key changed, and the published key stays the active one
	}
	held := st.CertificateSHA256 == made.CertificateSHA256 && st.Fingerprint == made.Fingerprint
	if r.plan.renewsStandby() {
		held = standbyMadeHeld(st, made)
	}
	if !held {
		return nil, &checkFault{what: checkTrustSet, err: ownf("the state of the key is not the certificate that was made")}
	}
	e := r.encryption()
	if e != nil {
		if err := r.currentBackup(e); err != nil {
			return nil, &checkFault{what: checkHistory, err: err}
		}
	}
	for _, f := range rep.Notices() {
		r.console.Err("check history notice: %s", f.Line())
	}
	k := r.plan.changeKey()
	if (e != nil || r.plan.Renews()) && k.end == "" && r.state.HasEnd {
		k.end = timeText(r.state.End) // a make or a renewal with no extension leaves the end of the key as it was
	}
	store := storeSoftware
	if r.underRoot() || r.plan.SignsNothing() && r.plan.Plan.Root.Store == files.StorePIV {
		store = files.StorePIV
	}
	done := &Done{
		Ceremony:      r.plan.Name,
		RecordPath:    recPath,
		RecordSHA256:  files.Digest(disk),
		Artifacts:     slices.Clone(rec.Artifacts),
		TrustSequence: rec.TrustSequence,
		TrustSet:      r.wrote.setDir,
		Roots:         []RootInfo{{Label: k.label, Store: store, OpenPGPFingerprint: k.fingerprint, NotAfter: notNever(k.end), Test: r.plan.testKey()}},
		End:           rep.Ends[0],
		Records:       rep.Records,
		EndLine:       rep.EndLine(),
	}
	r.changeSummary(done, made.Births)
	return done, nil
}

// notNever is the end of a key as a member of a result: "" for a key that does not end.
func notNever(end string) string {
	if end == endNever {
		return ""
	}
	return end
}

// changeSummary prints what the run did, after the record; these lines are not in the transcript. The last line, on standard output, is the end line of
// the history.
func (r *run) changeSummary(done *Done, births []MadeBirth) {
	r.console.Err("ceremony %s is recorded: %s, digest %s", done.Ceremony, done.RecordPath, done.RecordSHA256)
	holds := "the certificate of the key and its armoured form"
	if r.underRoot() {
		holds = "the certificates of the main keys, and only that of key " + done.Roots[0].Label + " has new subkeys"
	}
	if k := r.plan.revocations(); k != nil {
		by := "by the revocations"
		if len(k.Added) > 0 {
			by = "by the added keys"
			if len(k.Subkeys) > 0 {
				by += " and the revocations"
			}
		}
		holds = "the certificates of the main keys, and only that of key " + done.Roots[0].Label + " changed, " + by
	}
	if r.plan.Renews() && r.underRoot() {
		holds = "the certificates of the main keys with the new signatures of key " + done.Roots[0].Label + ", and the vouch files"
	}
	if r.plan.renewsStandby() {
		holds = "the certificates of the main keys, and only that of the standby key " + done.Roots[0].Label + " has new signatures; every other file is as it was"
	}
	r.console.Err("trust set %s, sequence %d: %s; the trust set before it stays", done.TrustSet, done.TrustSequence, holds)
	if r.plan.Renews() {
		r.renewalSummary()
	}
	if r.plan.ChangesSubkeys() {
		r.revocationSummary(done)
		return
	}
	if r.plan.Binds() {
		for _, s := range r.plan.Bindings.Subkeys {
			fingerprint := s.Fingerprint
			for _, b := range births {
				if b.Request == s.Request && s.Fingerprint == "" {
					fingerprint = b.Fingerprint
				}
			}
			r.console.Err("subkey %s, for the delegation %s: capability %s, ends %s", fingerprint, jsonset.EscapeExact(s.Delegation), s.Capability, s.Ends)
		}
	}
	e := r.encryption()
	if e != nil {
		for _, line := range e.summaryLines() {
			r.console.Err("%s", line)
		}
	}
	if a := r.state.Adopted(); r.underRoot() && (a != nil || r.state.NoEarlierKey) {
		if a != nil {
			r.console.Err("nothing was published and your own OpenPGP program was not touched; the certificate of the old key %s did not change", a.Label)
		} else {
			r.console.Err("nothing was published and your own OpenPGP program was not touched")
		}
		r.console.Err("compare the result with the plan on a second device before the certificate is published or handed over")
		done.NextSteps = rootNextSteps(done)
		if r.plan.renewsStandby() {
			done.NextSteps = standbyNextSteps(done)
		}
	} else {
		r.console.Err("nothing was published, the key directory was only read, and your own OpenPGP program was not touched")
		done.NextSteps = changeNextSteps(done)
	}
	if e != nil {
		done.NextSteps = e.nextSteps(done.NextSteps)
		if r.underRoot() {
			done.NextSteps = append([]NextStep{compareBeforePublishing()}, done.NextSteps...)
		}
	}
	r.console.Err("next steps:")
	for i, step := range done.NextSteps {
		r.console.Err("%d. %s", i+1, step.Text)
	}
	r.console.Out("%s", done.EndLine)
}

// changeStop is the stop of a step of the run of a change, in plain sentences that hold for every way of reaching it: the step and what failed, what stands
// in the bundle, that the key directory was only read, and how to go on. It is a [*StoppedError] whatever the cause is.
func (r *run) changeStop(step string, err error) error {
	var already *StoppedError
	if errors.As(err, &already) {
		return err
	}
	w := r.wrote
	if w == nil {
		w = &changeProgress{}
	}
	r.probeChange(w)
	cause := plainCause(err)
	var root *RootStopError
	if errors.As(err, &root) { // its words say what the root card did and what was signed
		cause = ": " + root.Msg
	}
	left := "ritueel wrote nothing to the key directory and deleted nothing"
	if !r.opensKeyFile() {
		left = "ritueel deleted nothing"
	}
	msg := fmt.Sprintf("the ceremony history/%s stopped at %s%s; %s; %s; %s",
		jsonset.EscapeExact(r.plan.Name), step, cause, r.changeStands(step, w)+r.encryption().stands(), left, r.changeGoOn(w))
	noKey := w.cloud != nil && w.cloud.arn == "" && !w.cloud.unknown
	return &StoppedError{Ceremony: r.plan.Name, Step: step, Attempt: w.attempt > 0 && !w.recorded, Msg: msg, NoCloudKey: noKey, err: err}
}

// probeChange looks at the folder for what a failed write leaves open: whether attempt.json, record.json and the trust set stand. What cannot be read stays
// not known.
func (r *run) probeChange(w *changeProgress) {
	if r.in.Writer == nil {
		return
	}
	fsys := r.in.Writer.FS
	dir := historyDir + "/" + r.plan.Name + "/"
	if w.attempt == 1 {
		if _, err := fsx.ReadFile(fsys, dir+files.AttemptFile); err == nil {
			w.attempt = 2
		} else if errors.Is(err, fs.ErrNotExist) {
			w.attempt = 0
		}
	}
	if w.recordTried && !w.recorded {
		if _, err := fsx.ReadFile(fsys, dir+files.RecordFile); err == nil {
			w.recorded = true
		} else if errors.Is(err, fs.ErrNotExist) {
			w.recordTried = false
		}
	}
	if w.set {
		if _, err := fsx.ReadDir(fsys, w.setDir); errors.Is(err, fs.ErrNotExist) {
			w.set = false
		}
	}
	if e := r.encryption(); e != nil && e.file == writeTried {
		if _, err := fsx.ReadFile(fsys, e.path); err == nil {
			e.file = written
		} else if errors.Is(err, fs.ErrNotExist) {
			e.file = notWritten
		}
	}
}

// requestWords says which requests of the new keys stand in requests/ after a stop.
func (r *run) requestWords(w *changeProgress) string {
	if len(w.requests) == 0 {
		return "no request of a new key was written"
	}
	var parts []string
	for _, name := range w.requests {
		dir := "requests/" + jsonset.EscapeExact(name) + "/"
		_, err := fsx.ReadDir(r.in.Writer.FS, "requests/"+name)
		switch {
		case err == nil:
			parts = append(parts, dir+" stands")
		case errors.Is(err, fs.ErrNotExist):
			parts = append(parts, dir+" does not stand")
		default:
			parts = append(parts, dir+" may or may not stand")
		}
	}
	return strings.Join(parts, ", ")
}

// cardWords says which slot of the card may hold a new key, and which requests stand.
func (r *run) cardWords(w *changeProgress) string {
	if len(w.slots) == 0 {
		return ""
	}
	var parts []string
	for i, left := range w.slots {
		_, _, slot := slotIndex(r.plan.CardBirths[i].Place)
		if left == "" {
			left = daycard.LeftUnchanged.String()
		}
		parts = append(parts, "in the "+slot+" slot of the card: "+left)
	}
	if w.unlisted != "" {
		parts = append(parts, "the new key in the "+w.unlisted+" slot may have made a signature that no line of the journal lists")
	}
	return "; " + strings.Join(parts, "; ") + "; " + r.requestWords(w)
}

// changeStands says what stands in the bundle after a stop.
func (r *run) changeStands(step string, w *changeProgress) string {
	name := "history/" + jsonset.EscapeExact(r.plan.Name)
	const none = "no trust set and no record was written"
	switch {
	case step == StepWritePlan:
		return "the plan folder " + name + " may hold some of its files, no attempt was written, and the key signed nothing"
	case step == StepLookAgain && !w.late:
		return lookStopWords(r.plan.Name, lookNothingChange)
	case w.attempt == 0:
		return "the plan folder " + name + " stands, no attempt was written, and the key signed nothing"
	case w.attempt == 1:
		return "the plan folder " + name + " stands, attempt.json may or may not stand in it, and the key signed nothing"
	case w.recorded:
		return name + " holds the whole ceremony, and its record closes the attempt; the trust set " + w.setDir + " stands"
	}
	if r.plan.SignsNothing() {
		return r.addingStands(name, w)
	}
	words := name + " holds an attempt that is open, and its journal of signatures lists " + plural(int64(w.lines), "signature", "signatures")
	if w.overtaken {
		words = name + " holds the attempt of this run and no record of it, the attempt may be closed by now, and its journal of signatures lists " +
			plural(int64(w.lines), "signature", "signatures")
	}
	// the back signatures of new keys are not signatures of the adopted key
	makes := r.plan.MakesKeys() || r.plan.MakesCloudKey()
	if !makes && r.underRoot() {
		words += " of " + r.rootKeyWords()
	} else if !makes {
		words += " of the adopted key"
	}
	if w.lineMaybe {
		words += ", and the line of one more may stand"
	}
	if w.transcript {
		words += "; transcript.txt may stand"
	}
	words += r.cardWords(w) + r.cloudKeyWords(w)
	if r.plan.Renews() {
		words += "; a renewal makes no key"
		if r.underRoot() {
			words += ", and nothing on the root card changed"
		}
	}
	switch {
	case w.recordTried:
		return words + "; the trust set " + w.setDir + " stands, and record.json may or may not stand"
	case w.set:
		return words + "; the trust set " + w.setDir + " stands, and no record lists it, so it is not trust"
	}
	// the binding of a make is inside its backup too, so those words do not hold for it
	if (w.lines > 0 || w.lineMaybe) && !makes && r.encryption() == nil {
		words += "; the signatures themselves are in no file of the bundle but, at most, a temporary folder in trust/ that nothing reads"
		if r.plan.ChangesSubkeys() {
			words += ", and a revocation that is not published revokes nothing: it could only take a subkey away, never the main key"
		}
	}
	return words + "; " + none
}

// changeGoOn says how to go on after a stop: an open attempt is closed with ritueel close, which lists a trust set that stands, and apply is then run again
// in this bundle with the same key directory.
func (r *run) changeGoOn(w *changeProgress) string {
	again := "run ritueel apply again in this bundle with the same key directory: it makes a new plan"
	if r.underRoot() {
		again = "run ritueel apply again in this bundle: it makes a new plan"
	}
	if r.plan.renewsStandby() {
		again = "run ritueel apply --with " + jsonset.EscapeExact(cardFileName(r.plan.Wanted)) + " again in this bundle: it makes a new plan"
	}
	if r.plan.ChangesSubkeys() {
		command := "ritueel revoke --card"
		if r.plan.NamesKeys() {
			command = r.plan.namedCommand() + ", with the same keys,"
		}
		again = "run " + command + " again in this bundle with the same key directory: it makes a new plan and signs again"
		if r.underRoot() {
			again = "run " + command + " again in this bundle: it makes a new plan and signs again"
		}
		if r.plan.SignsNothing() {
			again = "run " + command + " again in this bundle: it makes a new plan"
		}
	}
	name := jsonset.EscapeExact(r.plan.Name)
	closing := "close the attempt with ritueel close " + name + " --reason \"<why>\""
	if w.set {
		closing += ", which lists the trust set that stands and keeps its number out of use"
	}
	closing += "; the same plan is never run again, and once the attempt is closed, " + again
	if len(w.slots) > 0 {
		closing += "; a request that stands is bound with no new key; a key with no request that the journal of births lists is in its slot if nothing else was put " +
			"there: the next plan names it and a run destroys it, and a run refuses any other key in the slot"
	}
	closing += r.cloudKeyGoOn(w)
	if w.overtaken {
		keep := ""
		if e := r.encryption(); e != nil && e.file == written {
			keep = "; keep the backup and its passphrase"
		}
		return "another command may have changed the bundle during this run: run ritueel check history and read what it says" + keep +
			"; then run ritueel status, close the attempt of this run if it is still open, and " + again
	}
	if e := r.encryption(); e != nil && !w.recorded && !w.recordTried && w.attempt == 2 {
		return e.goOn(closing)
	}
	switch {
	case w.recorded:
		return "the ceremony has its record: run ritueel check history and read what it says before this bundle is used"
	case w.recordTried:
		return "if record.json stands, it closes the attempt, and ritueel check history says so; if not, " + closing
	case w.attempt == 1:
		return "if attempt.json stands, " + closing + "; if not, " + again
	case w.attempt == 0:
		return "no attempt was opened, so nothing needs closing; " + again
	}
	return closing
}
