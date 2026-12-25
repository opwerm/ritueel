package history

import (
	"io/fs"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
)

// The set-up of a card. Its completed record lists one file, the sealed secret of the card, and a
// closing record of a stopped set-up may list that file. Every file under sealed/cards/ is listed by
// a record, or is the file that an open attempt of a set-up may have written.

const sealedPrefix = files.SealedCardsDir + "/"

// setupRecord holds a record that was read to the shape of a set-up: only a set-up and the closing
// record of one list a file under sealed/cards/. The digests of the files are checked with every
// other listed file.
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
	case isSetup && rec.Outcome == files.OutcomeCompleted:
		why, err = ck.completedSetup(folder, card, rec)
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
	return "", nil
}

// closedSetup says what is wrong with a closing record that lists sealed files, or "". An error is a
// read that failed.
func (ck *checker) closedSetup(rec *files.Record, sealed []files.FileRef) (string, error) {
	cp, err := ck.planOfClosed(rec.Closes.Ceremony, rec.Closes.AttemptSHA256)
	switch {
	case err != nil:
		return "", err
	case cp.why != "":
		return "it lists a sealed file of a card, and the plan of the ceremony it closed cannot be read (" + cp.why + ")", nil
	case cp.setup == nil:
		return "it lists a sealed file of a card, and the ceremony it closed is not a set-up", nil
	case len(sealed) != 1 || !files.SealedCardFits(sealed[0], cp.setup.Card):
		return "it lists another sealed file than one of the card of the set-up it closed", nil
	case cp.setup.Finishes != nil && *cp.setup.Finishes != sealed[0]:
		return "it lists another file than the one that the closed set-up finishes", nil
	}
	return "", nil
}

// sealedFiles finds each entry of sealed/cards/ that no record lists. A file of the card of an open
// set-up, whose name fits its digest, is the notice unfinished-ceremony; every other is
// sealed-unlisted. No entry is followed, and no folder is entered.
func (ck *checker) sealedFiles() error {
	// Each folder is looked for in the list of its parent, so that a bundle without it opens nothing.
	for _, dir := range []struct{ parent, name, path string }{{".", "sealed", "sealed"}, {"sealed", "cards", files.SealedCardsDir}} {
		ents, err := fsx.ReadDir(ck.fsys, dir.parent)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(ents, func(e fs.DirEntry) bool { return e.Name() == dir.name })
		if i < 0 {
			return nil
		}
		if !ents[i].IsDir() {
			ck.col.add(SealedUnlisted, dir.path, "it is "+kindOf(ents[i])+", where a folder belongs")
			return nil
		}
	}
	ents, _, err := ck.readDirOptional(files.SealedCardsDir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if err := ck.ctx.Err(); err != nil {
			return err
		}
		name := e.Name()
		if !ck.plainNameIn(files.SealedCardsDir, name, tempInWanted.code, tempInWanted.detail) {
			continue
		}
		path := sealedPrefix + name
		if ck.rd.isListed(path) {
			continue
		}
		if !e.Type().IsRegular() {
			ck.col.add(SealedUnlisted, path, "no record lists it ("+kindOf(e)+")")
			continue
		}
		folders, err := ck.openSetupOf(path)
		if err != nil {
			return err
		}
		if len(folders) == 0 {
			ck.col.add(SealedUnlisted, path, "no record lists it")
			continue
		}
		if len(folders) > 3 {
			folders = append(folders[:3:3], "...")
		}
		ck.col.add(UnfinishedCeremony, path, "an attempt of "+strings.Join(folders, ", ")+" is open (record 0006, rule 34); the end of the history shown is the end before this ceremony")
	}
	return nil
}

// openSetupOf returns the ceremony folders of the open set-ups that may have written the file: those
// of its card that finish no earlier file, when the name of the file fits its digest.
func (ck *checker) openSetupOf(path string) ([]string, error) {
	card, _, ok := files.ParseSealedCardPath(path)
	if !ok {
		return nil, nil
	}
	if _, _, err := ck.openAttempts(); err != nil {
		return nil, err
	}
	folders := ck.openSetups[card]
	if len(folders) == 0 {
		return nil, nil
	}
	data, st, err := ck.rd.read(path)
	if err != nil || st.kind != standOK || !files.SealedCardFits(files.FileRef{Path: path, SHA256: files.Digest(data)}, card) {
		return nil, err
	}
	return folders, nil
}
