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

// softwareDeleteWords are what a stop and a close say of the file of the pair in software of a run that did not finish.
const softwareDeleteWords = files.SoftwarePairFile + " opens nothing, delete it: the next birth makes a new pair"

// softwarePair is what the run keeps of the pair: no private half.
type softwarePair struct {
	public recoverypair.Pair
	// record is the public halves as the bundle keeps them, and sealed the closed file.
	record, sealed []byte
}

// openSoftware reads the closed file back; a test replaces it.
var openSoftware = recoverypair.OpenSoftware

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
	if s.soft == nil {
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
	if s.softState == notWritten {
		return ""
	}
	switch s.record {
	case written:
		return files.SoftwarePairFile + " stands in the revocation folder and is the backup recovery pair in software of this ceremony: keep it"
	case writeTried:
		return "keep " + files.SoftwarePairFile + " until ritueel check history says whether record.json stands: without the record it opens nothing"
	}
	words := softwareDeleteWords
	if left, _ := s.outside.temporaries(); s.softState == writeTried && len(left) > 0 {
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
func refuseOtherPair(fsys fsx.FS, b *files.CompanyBirthPlan, left []files.FileRef) error {
	stands := func(path string) bool {
		return slices.ContainsFunc(left, func(a files.FileRef) bool { return a.Path == path })
	}
	for _, k := range b.Keys {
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
