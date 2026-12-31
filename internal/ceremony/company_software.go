package ceremony

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"io/fs"
	"slices"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/recoverypair"
	"ritueel.id/ritueel/internal/rootcard"
)

// This file is the backup recovery pair in software of a company's birth (record 0015): the third pair, beside those of
// the two root cards. It is made, tested and closed with its passphrase in memory before the attempt. Its file goes to the
// folder outside the bundle, after the revocation files, and its public halves into the bundle.

// StepSoftwarePair is the step of the write of the file of the pair in software.
const StepSoftwarePair = "software-pair"

// What a stop and a close say of the file of the pair in software of a run that made its pair and did not finish. A
// person may hold a file of the same name of another pair, so the words name the one file that may be deleted: the one
// that this run wrote into the folder of --revocation-dir.
const (
	softwareOtherWords = "a pair that you made with ritueel new recovery-pair is another file: keep that one"
	softwareDeadWords  = "it opens nothing, and the next birth makes a new pair; " + softwareOtherWords
	// softwareDeleteWords are for a stop after the file was written.
	softwareDeleteWords = "delete only the " + files.SoftwarePairFile + " that this run wrote into the folder of --revocation-dir: " +
		softwareDeadWords
	// softwareMaybeWords are for a stop, and a close, that cannot know whether the run wrote the file.
	softwareMaybeWords = "if this run wrote " + files.SoftwarePairFile + " into the folder of --revocation-dir, delete that one file: " +
		softwareDeadWords
)

// softwarePair is what the run keeps of the pair: no private half.
type softwarePair struct {
	public recoverypair.Pair
	// record is the public halves as the bundle keeps them, and sealed the closed file, or nil for a pair that is taken
	// over: its file is the holder's and the run writes none.
	record, sealed []byte
}

// What a stop, a close and the end of a birth say of the file of a pair that was taken over. They never say to delete
// it: it is the only copy that the holder has of the private halves, as far as the run knows.
const (
	takenKeepWords = "your file of the backup recovery pair in software was not written and not changed, and it stays the pair: keep it and its passphrase"
	takenNextWords = takenKeepWords + "; the next birth takes it over again"
)

// takePair opens the file of the pair that is taken over, holds its pair to the label of ritueel.yaml and lets it open
// its own test file. It asks for the passphrase at most three times, writes nothing and keeps no private half.
func (s *companyPrep) takePair() error {
	in := s.input.Taken
	name := jsonset.EscapeExact(in.Name)
	// a refusal ends with its own "nothing was written"
	const nothing, untouched = "nothing was written and no card was touched", "no card was touched"
	// The passphrase of the file is one that exists, so it cannot be chosen anew here.
	for i := 1; ; i++ {
		var pass []byte
		err := guardPrompt(func() (e error) { pass, e = s.input.Prompts.TakenPassphrase(s.ctx); return e })
		if err != nil {
			clear(pass)
			if s.ctx.Err() != nil || classifyEntry(err) != entryRule {
				return s.answered(pairPassphrase, err)
			}
		} else if err := s.ctx.Err(); err != nil {
			clear(pass)
			return err
		}
		var pair *recoverypair.Software
		if err == nil {
			pair, err = openTaken(pass, in.File)
		}
		if err != nil {
			clear(pass)
			switch {
			case errors.Is(err, recoverypair.ErrOtherVersion):
				return refused(ReasonPairVersion, "%s is a file of another version, which this program does not read; %s", name, untouched)
			case errors.Is(err, software.ErrRecoveryFile):
				return refused(ReasonPairFile, "%s is damaged or is not the file of a recovery pair: give another copy of it; %s", name, untouched)
			}
			if i >= maxPassphraseTries {
				return &BackendError{Reasons: []string{ReasonWrongPassphrase},
					Msg: "that passphrase did not open " + name + ", or the file is damaged; " + nothing}
			}
			s.console.Err("that passphrase did not open %s; %s left", name, plural(int64(maxPassphraseTries-i), "try", "tries"))
			continue
		}
		if slices.ContainsFunc(s.handOver[:], func(h []byte) bool { return subtle.ConstantTimeCompare(pass, h) == 1 }) {
			clear(pass)
			pair.Wipe()
			return refused(ReasonPairPassphrase, "the passphrase of %s is the hand-over passphrase of an answer too, and it must be another; %s", name, untouched)
		}
		s.softPass = pass
		return s.holdTaken(pair, name, in.Label, nothing)
	}
}

// holdTaken holds the opened pair to the label and keeps its public halves. It wipes the private ones.
func (s *companyPrep) holdTaken(pair *recoverypair.Software, name, label, nothing string) error {
	defer pair.Wipe()
	public := pair.Pair()
	if got := public.Label(); got != label {
		return refused(ReasonPairOther, "%s holds the pair with the label %s, and software_recovery_pair of ritueel.yaml names %s: "+
			"give the file of that pair, or correct ritueel.yaml and make a new plan; no card was touched", name, got, jsonset.EscapeExact(label))
	}
	if err := pair.Test(); err != nil {
		return ownErr(err, "the pair of the file %s did not pass its test; %s", name, nothing)
	}
	record, err := public.Record()
	if err != nil {
		return ownErr(err, "the public halves of the pair in software cannot be written; %s", nothing)
	}
	s.taken = &softwarePair{public: public, record: record}
	s.console.Err("done: %s was opened and tested; it is the pair in software with the label %s, which this birth takes over", name, label)
	return nil
}

// openSoftware reads the closed file back, and openTaken the file of a pair that is taken over; a test replaces them.
var (
	openSoftware = recoverypair.OpenSoftware
	openTaken    = recoverypair.OpenSoftwareAlone
)

// softwarePassphrase asks for the passphrase of the file of the pair in software. It differs from each passphrase of the
// answers and of the sealed files of the run.
func (s *companyPrep) softwarePassphrase() error {
	others := slices.Concat(s.handOver[:], s.passphrases[:])
	pass, err := s.newPassphrase("the passphrase of the pair in software", "the pair in software", func(ctx context.Context) ([]byte, error) {
		pass, err := s.input.Prompts.SoftwarePassphrase(ctx)
		if err == nil && slices.ContainsFunc(others, func(o []byte) bool { return subtle.ConstantTimeCompare(pass, o) == 1 }) {
			clear(pass)
			return nil, software.RuleRefusal("it is another passphrase of this run")
		}
		return pass, err
	}, "so no sealed file was written and nothing was sent to a card")
	if err != nil {
		clear(pass)
		return err
	}
	s.softPass = pass
	return nil
}

// makeSoftwarePair makes the pair, lets it open its own test file, closes it with the passphrase and wipes both private
// halves.
func (s *companyRun) makeSoftwarePair() error {
	made, step, err := recoverypair.MakeSoftwareFile(s.prep.softPass)
	if err != nil {
		return ownErr(err, "%s", softwareFault(step))
	}
	s.soft = &softwarePair{public: made.Public, record: made.Record, sealed: made.Sealed}
	s.console.Err("done: the backup recovery pair in software is made and passed its test")
	return nil
}

// softwareFault are the words of the step of the making of a pair in software that failed.
func softwareFault(step recoverypair.SoftwareStep) string {
	switch step {
	case recoverypair.SoftwareTest:
		return "the backup recovery pair in software did not pass its test; nothing was written"
	case recoverypair.SoftwareSeal:
		return "the file of the backup recovery pair in software was not closed; nothing was written"
	case recoverypair.SoftwareRecord:
		return "the public halves of the pair in software cannot be written; nothing was written"
	}
	return "the backup recovery pair in software was not made; nothing was written"
}

// writeSoftwarePair writes the file into the folder outside the bundle, never over a file, then reads it back from the
// disk, opens it with the passphrase that is in memory and tests the pair that came out of it.
func (s *companyRun) writeSoftwarePair() error {
	// a pair that is taken over has its file already, and the run writes none
	if s.soft == nil || s.birth.TakesSoftwarePair() {
		return nil
	}
	s.softState = writeTried
	// a writer of its own over the judged folder: a writer stops at its first failure
	w := &fsx.Writer{FS: s.outside.writer.FS}
	err := w.WriteFile(files.SoftwarePairFile, s.soft.sealed, revocationMode)
	switch {
	case errors.Is(err, fs.ErrExist):
		s.softState = notWritten // the file that stands is not of this run
		return ownErr(err, "a file of the name %s stands in the revocation folder already, and it was not changed", files.SoftwarePairFile)
	case err != nil:
		return ownErr(err, "the file %s was not written", files.SoftwarePairFile)
	}
	back, err := fsx.ReadFile(s.outside.writer.FS, files.SoftwarePairFile)
	if err != nil || !bytes.Equal(back, s.soft.sealed) {
		return ownErr(err, "the file %s does not read back", files.SoftwarePairFile)
	}
	opened, err := openSoftware(s.prep.softPass, back, s.soft.public)
	if err != nil {
		return ownErr(err, "the file %s does not open as it was closed", files.SoftwarePairFile)
	}
	defer opened.Wipe()
	if err := opened.Test(); err != nil {
		return ownErr(err, "the pair of the file %s did not pass its test", files.SoftwarePairFile)
	}
	s.softState = written
	s.console.Err("wrote: %s, the backup recovery pair in software, into the folder outside the bundle; it was read back and opened",
		files.SoftwarePairFile)
	return nil
}

// softwareWords say what a stop leaves of the file of the pair.
func (s *companyRun) softwareWords() string {
	if s.birth.TakesSoftwarePair() {
		switch s.record {
		case written:
			return "your file of the backup recovery pair in software is the pair of this ceremony: keep it and its passphrase"
		case writeTried:
			return takenKeepWords
		}
		return takenNextWords
	}
	if s.softState == notWritten {
		return ""
	}
	switch s.record {
	case written:
		return files.SoftwarePairFile + " stands in the revocation folder and is the backup recovery pair in software of this ceremony: keep it"
	case writeTried:
		return "keep " + files.SoftwarePairFile + " until ritueel check history says whether record.json stands: without the record it opens nothing"
	}
	if s.softState != writeTried {
		return softwareDeleteWords
	}
	words := softwareMaybeWords
	if left, _ := s.outside.temporaries(); len(left) > 0 {
		words += "; delete the temporary files of the revocation folder that hold it too"
	}
	return words
}

// pairFits reports whether recovery-pair.json holds the P-384 key of recovery.pub.pem.
func pairFits(public, record []byte) bool {
	pair, err := recoverypair.ParsePair(record)
	if err != nil {
		return false
	}
	spki, err := rootcard.ReadRecoveryPublicKey(public)
	if err != nil {
		return false
	}
	point, err := recoveryPoint(spki)
	return err == nil && bytes.Equal(point.Bytes(), pair.P384)
}

// refuseOtherPair refuses a label whose two files of the recovery key both stand and do not hold one key. One of the two
// alone is what a stop between the two writes leaves, and it is listed as it is.
func refuseOtherPair(fsys fsx.FS, keys []files.CompanyKeyPlan, left []files.FileRef) error {
	stands := func(path string) bool {
		return slices.ContainsFunc(left, func(a files.FileRef) bool { return a.Path == path })
	}
	for _, k := range keys {
		public, record := recoveryPath(k.Label), files.RecoveryPairPath(k.Label)
		if !stands(public) || !stands(record) {
			continue
		}
		var data [2][]byte
		for i, path := range []string{public, record} {
			var err error
			if data[i], err = fsx.ReadFile(fsys, path); err != nil {
				return ownErr(err, "the file %s cannot be read, and nothing was written", jsonset.EscapeExact(path))
			}
		}
		if !pairFits(data[0], data[1]) {
			return refused(ReasonHistory, "%s and %s do not hold the same key, so one of them was changed or damaged, and close lists neither as it is: "+
				"move the changed file out of the bundle, keep it and close again", jsonset.EscapeExact(public), jsonset.EscapeExact(record))
		}
	}
	return nil
}
