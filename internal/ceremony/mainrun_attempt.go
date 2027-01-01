package ceremony

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/personalstate"
)

// This file is the run of a birth from the attempt on: the attempt and the journals, the keys and their signatures
// ([MakeMainKeys]), the revocation files first, then the files of the bundle, the record and what stands. Nothing is
// retried and nothing is deleted.
//
// The act that a stopped birth does not know is not written down: it is the plan minus the journals. Once attempt.json
// exists, a planned key without a line in births.jsonl may exist on its card.

// StepRevocationFiles is the writing of the revocation files of a birth.
const StepRevocationFiles = "revocation-files"

// revocationMode is the mode of a revocation file.
const revocationMode fs.FileMode = 0o600

// mainProgress is what the run of a birth knows it wrote, for the words of a stop.
type mainProgress struct {
	attempt    int // notWritten, writeTried or written
	files      bool
	transcript bool
	record     int
}

// attemptAndBear is the run from the attempt on.
func (s *mainRun) attemptAndBear() (*Done, error) {
	w := &s.wrote
	now, err := s.in.Env.now()
	if err == nil {
		err = s.ctx.Err()
	}
	if err != nil {
		return nil, s.stopMain(StepAttempt, err)
	}
	s.started = timeText(now)
	trace, err := s.folder.Start(files.Attempt{Version: files.FormatVersion, Ceremony: s.plan.Name, PlanSHA256: s.plan.SHA256, StartedAt: s.started})
	if err != nil {
		if errors.Is(err, ErrAttemptExists) {
			return nil, &RefusedError{
				Reasons: []string{ReasonPlanUsed},
				Msg: fmt.Sprintf("history/%s holds an attempt already, so another run of this plan was first; this run wrote no attempt and changed no card; look at the folder and at ritueel check history",
					jsonset.EscapeExact(s.plan.Name)),
			}
		}
		w.attempt = writeTried
		return nil, s.stopMain(StepAttempt, err)
	}
	w.attempt = written
	s.after = true
	if err := s.lookAgainSetup(); err != nil {
		return nil, s.stopMain(StepLookAgain, err)
	}
	s.made, err = MakeMainKeys(s.ctx, s.makeIn(trace))
	if err != nil {
		step := StepMainKeyInput
		var stop *MainKeyStopError
		if errors.As(err, &stop) {
			step, err = stop.Step, stop.Err
		}
		return nil, s.stopMain(step, err)
	}
	// The revocations exist in memory only, so their files come before anything else can fail, and before a line is
	// printed: a closed pipe ends the process at a print.
	if err := s.outside.write(s.made.RevocationFiles); err != nil {
		return nil, s.stopMain(StepRevocationFiles, err)
	}
	s.console.Err("wrote: the revocation files, into the revocation folder")
	if err := s.closeMainJournals(); err != nil {
		return nil, s.stopMain(StepJournals, err)
	}
	if s.certified() {
		if err := s.wholeSet(); err != nil {
			return nil, s.stopMain(StepArtifacts, err)
		}
	}
	if err := s.writeMainFiles(); err != nil {
		return nil, s.stopMain(StepArtifacts, err)
	}
	// the digests go into the transcript, so the record holds them too
	s.printDigests()
	tb, err := s.console.Transcript()
	if err == nil {
		w.transcript = true
		err = s.folder.WriteTranscript(tb)
	}
	if err != nil {
		return nil, s.stopMain(StepTranscript, err)
	}
	// No line is printed from here to the write of the record.
	if err := s.lookBeforeRecord(); err != nil {
		return nil, s.stopMain(StepLookAgain, err)
	}
	rb, err := s.recordMain()
	if err != nil {
		return nil, s.stopMain(StepRecord, err)
	}
	done, err := s.checkBirth(rb)
	if err != nil {
		return nil, s.stopMain(StepCheck, err)
	}
	return done, nil
}

// makeIn is the input of the make step.
func (s *mainRun) makeIn(trace Trace) MainKeyMakeIn {
	var cards []MainKeyCard
	var certifier *MainKeyCertifierIn
	var adopted []byte
	if s.birth.Adopted != nil {
		adopted = s.state.Certificate
	}
	if s.certified() {
		cards, certifier = s.certifiedIn()
	} else {
		cards = make([]MainKeyCard, len(s.cards))
		for i := range s.cards {
			cards[i] = MainKeyCard{Birth: s.cards[i], PIN: s.pins[i], ManagementKey: s.keys[i], Proven: true, Doomed: s.old.doomed[i], Named: s.old.named,
				Sign: func(ctx context.Context) (MainKeySignCard, error) { return s.signCard(ctx, i) }}
		}
	}
	return MainKeyMakeIn{Env: s.in.Env, Plan: s.plan, Cards: cards, Certifier: certifier, Adopted: s.issuer, AdoptedCertificate: adopted, Trace: trace,
		// The journals are flushed with each line; what is about to be done is the next act of the plan that has none.
		About: func(MainKeyAct) error {
			if err := s.ctx.Err(); err != nil {
				return err
			}
			return s.consoleStands()
		},
		Show:  s.showFingerprints,
		Touch: s.sayTouch,
		tell:  s.tell,
	}
}

// showFingerprints shows both fingerprints before the first signature; the prompt asks for the word yes.
func (s *mainRun) showFingerprints(shown []MainKeyShown) error {
	if s.standby() {
		s.console.Err("the new key exists on its card; this is its fingerprint:")
	} else {
		s.console.Err("both keys exist on their cards; these are their fingerprints:")
	}
	for _, k := range shown {
		s.console.Err("  key %s, on the card %s: %s", jsonset.EscapeExact(k.Label), jsonset.EscapeExact(k.Card), k.Fingerprint)
	}
	s.console.Err("nothing is signed yet")
	if err := s.consoleStands(); err != nil {
		return err
	}
	var typed []byte
	err := guardMake("question to the person", func() (e error) { typed, e = s.in.MainKeys.Prompts.Fingerprints(s.ctx, shown); return e })
	if err == nil {
		err = s.ctx.Err()
	}
	var own *adoptFault
	switch {
	case errors.As(err, &own):
		return err
	case err != nil:
		return ownErr(err, "the answer to the fingerprints was not read: the question was interrupted or it failed, so nothing was signed")
	case string(typed) != "yes":
		return ownf("the fingerprints were not confirmed with yes, so nothing was signed")
	}
	return nil
}

// consoleStands is [run.checkConsole] in the words of a run after its attempt.
func (s *mainRun) consoleStands() error {
	if _, err := s.console.Transcript(); err != nil {
		return ownErr(err, "a line could not be shown")
	}
	return nil
}

// sayTouch says which card waits for a touch, what for, and the number of the touch out of the number of the plan.
func (s *mainRun) sayTouch(t MainKeyTouch) {
	s.touches++
	what := "to check its management key"
	switch t.Step {
	case files.StepDeleteHalfBorn:
		what = "to delete the key of the stopped birth"
	case files.StepWritePlaceholder:
		what = "to write the certificate that marks the slot"
	case files.StepMakeKey:
		what = "to make the key " + jsonset.EscapeExact(t.Label)
	case "sign":
		kind := jsonset.EscapeExact(t.Kind)
		// the two revocations of a key differ only by their reason
		if i := t.N - 1; i >= 0 && i < int64(len(s.plan.MainKeySignatures)) && s.plan.MainKeySignatures[i].Reason != "" {
			kind += " (" + jsonset.EscapeExact(s.plan.MainKeySignatures[i].Reason) + ")"
		}
		what = fmt.Sprintf("for signature %d: %s of %s by the key %s", t.N, kind, jsonset.EscapeExact(t.Subject), jsonset.EscapeExact(t.Label))
	}
	s.console.Err("touch %d of %d: touch the card %s, serial %s, when it blinks, %s", s.touches, s.plan.Touches-int64(s.skipped),
		jsonset.EscapeExact(t.Card), jsonset.EscapeExact(t.Serial), what)
	s.tell.waits()
}

// closeMainJournals closes the two journals and holds what reads back to the lines that were written.
func (s *mainRun) closeMainJournals() error {
	if err := s.folder.End(); err != nil {
		return err
	}
	for name, want := range map[string][][]byte{files.BirthsFile: s.made.Births.Lines, files.SignaturesFile: s.made.SignatureLines.Lines} {
		lines, partial, err := fsx.ReadJournal(s.in.Writer.FS, historyDir+"/"+s.plan.Name+"/"+name)
		if err != nil {
			return err
		}
		if len(partial) != 0 || !slices.EqualFunc(lines, want, bytes.Equal) {
			return ownf("%s is not what was written", name)
		}
	}
	return nil
}

// writeMainFiles writes the files of the bundle and reads each one back. The trust set is written last.
func (s *mainRun) writeMainFiles() error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	switch {
	case s.standby():
		s.console.Err("writes: the root.json and the attestation files of the new key, and the trust set %s, with every file of the present set unchanged", s.made.SetDir)
	case s.certified():
		s.console.Err("writes: the root.json and the attestation files of both new keys, and the trust set %s, with every file of the present set unchanged", s.made.SetDir)
	default:
		s.console.Err("writes: the root.json and the attestation files of both keys, and the trust set %s", s.made.SetDir)
	}
	s.wrote.files = true
	for _, f := range s.made.Files { // in path order: roots/ before trust/
		elems := strings.Split(f.Path, "/")
		for i := 1; i < len(elems); i++ {
			if err := s.ensureDir(strings.Join(elems[:i], "/")); err != nil {
				return err
			}
		}
		if err := s.in.Writer.WriteFile(f.Path, f.Data, fileMode); err != nil {
			return err
		}
		if err := s.verify(f.Path, f.Data); err != nil {
			return err
		}
	}
	return nil
}

// printDigests prints the SHA-256 of each revocation file, as sha256sum prints it.
func (s *mainRun) printDigests() {
	s.console.Err("the SHA-256 of each revocation file, as sha256sum prints it:")
	for _, f := range s.made.RevocationFiles {
		s.console.Err("  %s  %s", digestHex(f.Data), f.Path)
	}
}

// recordMain writes the ceremony record, last.
func (s *mainRun) recordMain() ([]byte, error) {
	now, err := s.in.Env.now()
	if err != nil {
		return nil, err
	}
	paths := make([]string, len(s.made.Files))
	for i, f := range s.made.Files {
		paths[i] = f.Path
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
		Artifacts:        paths,
		Revocations:      s.made.Revocations,
	})
	if err != nil {
		return nil, err
	}
	s.wrote.record = written
	return rb, nil
}

// checkBirth reads the record again, runs the check of the history, which must be clean, one record longer and end at
// the new record, and reads the keys as the next ceremony finds them. Then it says what exists.
func (s *mainRun) checkBirth(rb []byte) (*Done, error) {
	ctx := context.WithoutCancel(s.ctx)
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
	rep, err := history.Check(ctx, fsys)
	if err != nil {
		return nil, ownErr(err, "the history check could not run on the bundle that was written")
	}
	if !rep.Clean() || rep.Records != s.recordsBefore+1 || len(rep.Ends) != 1 || rep.Ends[0] != files.Digest(rb) {
		return nil, ownf("the ceremony wrote a bundle that its own check refuses: run ritueel check history")
	}
	st, err := personalstate.Read(ctx, fsys)
	if err != nil {
		return nil, ownErr(err, "the keys of the bundle cannot be read again")
	}
	published := st.Published()
	if s.birth.NewPair() {
		old, standby := st.Replaced(), st.LiveStandby()
		if old == nil || old.Fingerprint != s.birth.Certifier.Fingerprint || standby == nil || standby.Fingerprint != s.made.Keys[1].Fingerprint {
			return nil, ownf("the bundle does not hold the new pair in the place of the key that it replaces")
		}
	}
	if s.standby() {
		made := s.made.Keys[0].Fingerprint
		standby := slices.ContainsFunc(st.MainKeys, func(k personalstate.MainKey) bool {
			return k.Fingerprint == made && k.Role == personalstate.RoleStandby && !k.Revoked
		})
		if published == nil || published.Fingerprint != s.birth.Certifier.Fingerprint || !standby || st.StandbyDue() {
			return nil, ownf("the bundle does not hold the new key as the standby of the published key")
		}
	} else if published == nil || published.Fingerprint != s.made.Keys[0].Fingerprint {
		return nil, ownf("the published key of the bundle is not the one that was made")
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
			{Code: "copy-revocations", Text: "make a second copy of the revocation files and compare the SHA-256 of both copies with the lines above (sha256sum)"},
		},
	}
	for i, k := range s.made.Keys {
		done.Roots = append(done.Roots, RootInfo{Label: k.Label, Store: files.StorePIV, OpenPGPFingerprint: k.Fingerprint,
			NotAfter: s.birth.Keys[i].Expires, Test: st.Test})
	}
	s.summary(done, rep)
	return done, nil
}

// summary says what exists now, what to do with the revocation files and what comes next.
func (s *mainRun) summary(done *Done, rep *history.Report) {
	esc := jsonset.EscapeExact
	for _, f := range rep.Notices() {
		s.console.Err("check history notice: %s", f.Line())
	}
	s.console.Err("ceremony %s is recorded: %s, digest %s", done.Ceremony, done.RecordPath, done.RecordSHA256)
	var next string
	if c := s.birth.Certifier; s.standby() {
		key := s.made.Keys[0]
		s.console.Err("new standby main key %s, on the card %s: %s", esc(key.Label), esc(key.Card), key.Fingerprint)
		too := ""
		if a := s.birth.Adopted; a != nil {
			too = ", and your key " + esc(a.Label) + " too"
		}
		s.console.Err("your published key %s certifies it%s; nothing was published; the trust set is %s", esc(c.Label), too, done.TrustSet)
		next = "next: " + keepBundleWords + "; then run ritueel status for what is due next"
	} else {
		published, standby := s.made.Keys[0], s.made.Keys[1]
		s.console.Err("new main key %s, to publish, on the card %s: %s", esc(published.Label), esc(published.Card), published.Fingerprint)
		s.console.Err("new main key %s, its standby, on the card %s: %s", esc(standby.Label), esc(standby.Card), standby.Fingerprint)
		if c != nil {
			old := esc(c.Label)
			s.console.Err("your key %s certifies both, and %s certifies %s; the trust set is %s", old, esc(published.Label), esc(standby.Label), done.TrustSet)
			s.console.Err("the key %s is ended only after %s, and only when signing, sign-in and encryption work under %s; nothing was published",
				old, esc(s.birth.OverlapUntil), esc(published.Label))
			s.console.Err("keep the root card %s until then: with it you revoke the daily keys of the key %s when their card is lost", esc(c.Card), old)
			next = fmt.Sprintf("next: %s; then publish the keys %s and %s together (ritueel keys publish), and make new daily keys and a new encryption key under %s, each in a ceremony of its own",
				keepBundleWords, old, esc(published.Label), esc(published.Label))
			if testKeyDone(done) {
				next = fmt.Sprintf("next: %s; these are TEST keys (TEST ONLY): publish nothing; make new daily keys and a new encryption key under %s, each in a ceremony of its own",
					keepBundleWords, esc(published.Label))
			}
		} else if a := s.birth.Adopted; a != nil {
			adopted := esc(a.Label)
			s.console.Err("your key %s certifies both, and %s certifies %s; the trust set is %s", adopted, esc(published.Label), esc(standby.Label), done.TrustSet)
			s.console.Err("the key %s is retired only after %s, and only when signing, sign-in and encryption work under %s; nothing was published",
				adopted, esc(s.birth.OverlapUntil), esc(published.Label))
			next = "next: " + keepBundleWords + "; new daily keys and a new encryption key under " + esc(published.Label) + " come in ceremonies of their own"
		} else if softwareBirth(s.birth) {
			s.console.Err("%s certifies %s; the trust set is %s, with the keyring file of both public keys; nothing was published", esc(published.Label), esc(standby.Label), done.TrustSet)
			next = "next: " + keepBundleWords + "; to sign releases, write a delegation in want/delegations/ for a day-to-day card, and run ritueel apply: it binds a signing key below " + esc(published.Label)
		} else {
			s.console.Err("%s certifies %s; the trust set is %s; nothing was published", esc(published.Label), esc(standby.Label), done.TrustSet)
			next = "next: " + keepBundleWords + "; your daily keys and your encryption key under " + esc(published.Label) + " come in ceremonies of their own"
		}
	}
	s.printDigests()
	s.deletedSummary()
	s.console.Err("make a second copy of the revocation files now, and keep the two copies apart, and apart from the cards")
	s.console.Err("check both copies with sha256sum against these lines, which transcript.txt of this ceremony holds too")
	s.console.Err("do not read them with gpg --import: that marks the key as revoked in your own keyring")
	s.console.Err("whoever has such a file can end the key, but cannot sign with it")
	s.console.Err("%s", next)
	s.console.Out("%s", done.EndLine)
}

// stopMain is the stop of a step of a birth: the step and what failed, which keys may exist, what stands, and how to
// go on. It is a [*StoppedError] whatever the cause is.
func (s *mainRun) stopMain(step string, err error) error {
	var already *StoppedError
	if errors.As(err, &already) {
		return err
	}
	w := &s.wrote
	s.probeMain()
	name := jsonset.EscapeExact(s.plan.Name)
	parts := []string{fmt.Sprintf("the ceremony history/%s stopped at %s: %s", name, step, causeText(err)), s.keysWords()}
	parts = append(parts, s.standsWords(), s.revocationWords(), "nothing is published")
	parts = append(parts, s.deletedWords())
	closing := "close the attempt with ritueel close " + name + " --reason \"<why>\""
	switch {
	case w.record == written:
		closing = "the ceremony has its record: run ritueel check history and read what it says"
	case w.record == writeTried:
		closing = "if record.json stands, it closes the attempt, and ritueel check history says so; if not, " + closing
	case w.attempt == writeTried:
		closing = "if attempt.json stands, " + closing + "; if not, run ritueel apply again"
	case w.attempt == notWritten:
		closing = "no attempt was opened, so nothing needs closing; run ritueel apply again"
	}
	parts = append(parts, closing)
	msg := strings.Join(slices.DeleteFunc(parts, func(p string) bool { return p == "" }), "; ")
	return &StoppedError{Ceremony: s.plan.Name, Step: step, Attempt: w.attempt != notWritten && w.record != written, Msg: jsonset.Escape(msg), err: err}
}

// probeMain looks at the disk for what a failed write leaves open.
func (s *mainRun) probeMain() {
	look := func(state *int, name string) {
		if *state != writeTried {
			return
		}
		switch _, err := fsx.ReadFile(s.in.Writer.FS, historyDir+"/"+s.plan.Name+"/"+name); {
		case err == nil:
			*state = written
		case errors.Is(err, fs.ErrNotExist):
			*state = notWritten
		}
	}
	look(&s.wrote.attempt, files.AttemptFile)
	look(&s.wrote.record, files.RecordFile)
}

// keysWords says which keys exist on the cards, or may exist.
func (s *mainRun) keysWords() string {
	m := s.made
	if m == nil || len(m.Keys) == 0 && m.Unknown == "" {
		return "no key was made"
	}
	var words []string
	for _, k := range m.Keys {
		public := "not read"
		if k.SPKI != nil {
			public = "SHA-256 " + digestHex(k.SPKI)
		}
		words = append(words, fmt.Sprintf("a key %s may exist on the card %s, slot %s, public key %s",
			jsonset.EscapeExact(k.Label), jsonset.EscapeExact(k.Card), jsonset.EscapeExact(k.Slot), public))
	}
	if m.Unknown != "" {
		words = append(words, "it is not known whether this happened: "+jsonset.EscapeExact(m.Unknown))
	}
	if len(m.Signatures) > 0 {
		words = append(words, plural(int64(len(m.Signatures)), "signature was made", "signatures were made"))
	}
	return strings.Join(words, ", ")
}

// standsWords says what stands in the bundle.
func (s *mainRun) standsWords() string {
	w, name := s.wrote, "history/"+jsonset.EscapeExact(s.plan.Name)
	var words []string
	switch {
	case w.record == written:
		return name + " holds the whole ceremony"
	case w.attempt == notWritten:
		return "the plan folder " + name + " may hold some or all of its files, and no attempt was written"
	case w.attempt == writeTried:
		return "the plan folder " + name + " stands, and attempt.json may or may not stand in it"
	}
	words = append(words, name+" holds an attempt that is open, and no record")
	if w.files {
		words = append(words, "files under roots/ and trust/ may stand, which no record lists, so they are not trust")
	}
	if w.transcript {
		words = append(words, "transcript.txt may stand")
	}
	if w.record == writeTried {
		words = append(words, "record.json may or may not stand")
	}
	return strings.Join(words, ", ")
}

// revocationWords says which revocation files of this run stand in the revocation folder.
func (s *mainRun) revocationWords() string {
	if s.made == nil {
		return ""
	}
	return s.outside.words(s.made.RevocationFiles, s.wrote.record == written)
}
