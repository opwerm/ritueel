package history

import (
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/wanted"
)

// The set-up of a card. Its completed record lists one file, the sealed secret of the card, and a
// closing record of a stopped set-up may list that file. Every file under sealed/cards/ is listed by
// a record, or is the file that an open attempt of a set-up may have written.

const sealedPrefix = files.SealedCardsDir + "/"

// setupRecord holds a record that was read to the shape of a set-up: only a set-up and the closing
// record of one list a file under sealed/cards/, and the closing record of a set-up lists no file of
// a trust set. The digests of the files are checked with every other listed file.
func (ck *checker) setupRecord(folder string, rec *files.Record) error {
	var sealed []files.FileRef
	for _, a := range rec.Artifacts {
		if strings.HasPrefix(a.Path, sealedPrefix) {
			sealed = append(sealed, a)
		}
	}
	var why string
	var err error
	card, isSetup := rec.SetupCard()
	switch {
	case rec.Command == files.CommandClose:
		if len(sealed) > 0 {
			why, err = ck.closedSetup(rec, sealed)
		}
		if why == "" && err == nil && slices.ContainsFunc(rec.Artifacts, func(a files.FileRef) bool { return strings.HasPrefix(a.Path, "trust/") }) {
			var cp closedPlan
			cp, err = ck.planOfClosed(rec.Closes.Ceremony, rec.Closes.AttemptSHA256)
			if err == nil && cp.setup != nil {
				why = "it lists a file of a trust set, and the ceremony it closed is a set-up, which writes none"
			}
			if err == nil && cp.adopts != nil {
				why = "it lists a file of a trust set, and the ceremony it closed is the adoption of a root card, which writes none"
			}
		}
	case isSetup && rec.Outcome == files.OutcomeCompleted:
		why, err = ck.completedSetup(folder, card, rec)
	case rec.CardAdoption != nil:
		why, err = ck.completedCardAdoption(folder, rec)
	case companyBirthRecord(rec): // its two sealed files are judged in company.go
	case rec.CardSecretsAnswer != nil:
		why, err = ck.completedCardAnswer(folder, rec)
	case len(sealed) > 0:
		why = "it lists a sealed file of a card, and it is not a completed set-up of one"
	}
	if why != "" {
		ck.col.add(RecordInvalid, "history/"+folder+"/"+files.RecordFile, why)
	}
	return err
}

// completedSetup says what is wrong with a completed set-up of the card, or "". An error is a read
// that failed.
func (ck *checker) completedSetup(folder, card string, rec *files.Record) (string, error) {
	if len(rec.Artifacts) != 1 || !files.SealedCardFits(rec.Artifacts[0], card) {
		return "a set-up lists one artifact, sealed/cards/<name>-<8 characters of its digest>.age of its card", nil
	}
	data, st, err := ck.rd.read("history/" + folder + "/" + files.PlanFile)
	if err != nil {
		return "", err
	}
	if st.kind != standOK || files.Digest(data) != rec.PlanSHA256 {
		return "", nil // the finding of the listed plan says it
	}
	p, perr := files.ReadPlan(data)
	switch {
	case perr != nil:
		return "the plan of the set-up cannot be read: " + perr.Error(), nil
	case p.Ceremony != folder || p.CardSetup == nil || p.CardSetup.Card != card:
		return "its plan is not the plan of this set-up of the card", nil
	case p.CardSetup.Finishes != nil && *p.CardSetup.Finishes != rec.Artifacts[0]:
		return "it lists another file than the one that its plan finishes", nil
	}
	ck.noteCardSealed(card, p.CardSetup.Serial, rec.Artifacts[0])
	return "", nil
}

// closedSetup says what is wrong with a closing record that lists sealed files, or "". An error is a
// read that failed.
func (ck *checker) closedSetup(rec *files.Record, sealed []files.FileRef) (string, error) {
	cp, err := ck.planOfClosed(rec.Closes.Ceremony, rec.Closes.AttemptSHA256)
	card, finishes, seals := cp.sealer()
	what, sealers := "set-up", "a set-up"
	if cp.adopts != nil {
		what = "adoption of a root card"
	}
	if wanted.CardBornKeys() {
		sealers = "a set-up or the adoption of a root card"
	}
	switch {
	case err != nil:
		return "", err
	case cp.why != "":
		return "it lists a sealed file of a card, and the plan of the ceremony it closed cannot be read (" + cp.why + ")", nil
	case cp.company != nil:
		var why string
		ck.companySealed(cp.company.Keys, sealed, false, func(format string, args ...any) { why = fmt.Sprintf(format, args...) })
		return why, nil
	case !seals:
		return "it lists a sealed file of a card, and the ceremony it closed is not " + sealers, nil
	case len(sealed) != 1 || !files.SealedCardFits(sealed[0], card):
		return "it lists another sealed file than one of the card of the " + what + " it closed", nil
	case finishes != nil && *finishes != sealed[0]:
		return "it lists another file than the one that the closed " + what + " finishes", nil
	}
	return "", nil
}

// sealedFiles finds each entry of sealed/cards/ and of sealed/encryption/ that no record lists. A file of the
// card of an open set-up, or the backup of an open make, whose name fits its digest, is the notice
// unfinished-ceremony, unless more such files fit than there are open ceremonies; every other is
// sealed-unlisted. So is a name that differs from sealed or one of its two folders only in letter case. No
// entry is followed, and no folder is entered.
func (ck *checker) sealedFiles() error {
	found, err := ck.sealedFolder(".", "sealed", "sealed")
	if err != nil || !found {
		return err
	}
	for _, f := range []struct {
		name, path, tooMany string
		openOf              func(string) (string, []string, error)
	}{
		{"cards", files.SealedCardsDir, "no record lists it, and more files of the card fit than its open set-ups can have written", ck.openSetupOf},
		{"encryption", files.SealedEncryptionDir, "no record lists it, and more backups fit than the open ceremonies can have written", ck.openMakeOf},
	} {
		found, err := ck.sealedFolder("sealed", f.name, f.path)
		if err != nil {
			return err
		}
		if !found {
			continue
		}
		if err := ck.unlistedSealed(f.path, f.tooMany, f.openOf); err != nil {
			return err
		}
	}
	return nil
}

// sealedFolder looks for the folder name, at the path at, in the list of its parent, so that a bundle without
// it opens nothing. A name that differs from it only in letter case is sealed-unlisted, and so is an entry of
// that name that is not a folder.
func (ck *checker) sealedFolder(parent, name, at string) (bool, error) {
	ents, err := fsx.ReadDir(ck.fsys, parent)
	if err != nil {
		return false, err
	}
	// A disk that ignores case would give such a folder for the one that is looked for.
	for _, e := range ents {
		if n := e.Name(); n != name && strings.EqualFold(n, name) {
			ck.col.add(SealedUnlisted, jsonset.EscapeExact(path.Join(parent, n)), "its name differs from "+at+" only in letter case")
		}
	}
	i := slices.IndexFunc(ents, func(e fs.DirEntry) bool { return e.Name() == name })
	if i < 0 {
		return false, nil
	}
	if !ents[i].IsDir() {
		ck.col.add(SealedUnlisted, at, "it is "+kindOf(ents[i])+", where a folder belongs")
		return false, nil
	}
	return true, nil
}

// unlistedSealed judges each entry of the folder dir of sealed secrets that no record lists. openOf gives the
// open ceremonies that may have written a file, and the group of files that they may have written.
func (ck *checker) unlistedSealed(dir, tooManyWords string, openOf func(string) (string, []string, error)) error {
	ents, _, err := ck.readDirOptional(dir)
	if err != nil {
		return err
	}
	// The files that an open ceremony may have written are judged when all of them are known.
	var groups []string
	fits, open := map[string][]string{}, map[string][]string{}
	for _, e := range ents {
		if err := ck.ctx.Err(); err != nil {
			return err
		}
		name := e.Name()
		if !ck.plainNameIn(dir, name, tempInWanted.code, tempInWanted.detail) {
			continue
		}
		file := dir + "/" + name
		if ck.rd.isListed(file) {
			continue
		}
		if !e.Type().IsRegular() {
			ck.col.add(SealedUnlisted, file, "no record lists it ("+kindOf(e)+")")
			continue
		}
		group, folders, err := openOf(file)
		if err != nil {
			return err
		}
		if len(folders) == 0 {
			ck.col.add(SealedUnlisted, file, "no record lists it")
			continue
		}
		if fits[group] == nil {
			groups = append(groups, group)
		}
		fits[group], open[group] = append(fits[group], file), folders
	}
	for _, group := range groups {
		folders := open[group]
		// An open ceremony writes one file, so more files than ceremonies cannot all be theirs, and which one is cannot be told.
		tooMany := len(fits[group]) > len(folders)
		if len(folders) > 3 {
			folders = append(folders[:3:3], "...")
		}
		for _, file := range fits[group] {
			if tooMany {
				ck.col.add(SealedUnlisted, file, tooManyWords)
				continue
			}
			ck.col.add(UnfinishedCeremony, file, "an attempt of "+strings.Join(folders, ", ")+" is open (record 0006, rule 34); the end of the history shown is the end before this ceremony")
		}
	}
	return nil
}

// openSetupOf returns the card of the file and the ceremony folders of the open set-ups that may have
// written it: those of its card that finish no earlier file, when the name of the file fits its digest.
func (ck *checker) openSetupOf(file string) (string, []string, error) {
	card, _, ok := files.ParseSealedCardPath(file)
	if !ok {
		return "", nil, nil
	}
	if _, _, err := ck.openAttempts(); err != nil {
		return "", nil, err
	}
	folders := ck.openSetups[card]
	if len(folders) == 0 {
		return "", nil, nil
	}
	data, st, err := ck.rd.read(file)
	if err != nil || st.kind != standOK || !files.SealedCardFits(files.FileRef{Path: file, SHA256: files.Digest(data)}, card) {
		return "", nil, err
	}
	return card, folders, nil
}
