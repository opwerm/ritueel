package history

import (
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// The encryption key of a person. A completed make lists one backup of it beside its trust set, and a closing
// record of a stopped make may list that backup. A load lists no file. Every file under sealed/encryption/ is
// listed by a record, or is the file that an open attempt of a make may have written.
//
// The check does not hold the fingerprint in the name of a backup to the subkeys of the certificate: this walk
// reads no subkey of a certificate.

const encryptionPrefix = files.SealedEncryptionDir + "/"

// encryptionRecord holds a record that was read to the shapes of a make and of a load: only a completed make and
// the closing record of one list a file under sealed/encryption/, and the closing record of a load lists no file.
// The reader of records holds a record of a load to no artifact and no root.
func (ck *checker) encryptionRecord(folder string, rec *files.Record) error {
	var backups []files.FileRef
	other := false // a file that is in no folder of sealed secrets
	for _, a := range rec.Artifacts {
		switch {
		case strings.HasPrefix(a.Path, encryptionPrefix):
			backups = append(backups, a)
		case !strings.HasPrefix(a.Path, sealedPrefix):
			other = true
		}
	}
	var why string
	var err error
	_, isSetup := rec.SetupCard()
	card, isLoad := rec.LoadCard()
	completed := rec.Command == files.CommandApply && rec.Outcome == files.OutcomeCompleted
	switch {
	case rec.Command == files.CommandClose:
		if len(backups) > 0 {
			why, err = ck.closedMake(rec, backups)
		}
		if why == "" && err == nil {
			var cp closedPlan
			cp, err = ck.planOfClosed(rec.Closes.Ceremony, rec.Closes.AttemptSHA256)
			switch {
			case err != nil || cp.load == nil:
			case cp.why != "":
				why = "the ceremony it closed is a load of an encryption key, and " + cp.why
			case other:
				why = "it lists a file, and the ceremony it closed is a load of an encryption key, which writes none"
			}
		}
	case completed && rec.MakesEncryptionKey():
		why, err = ck.completedMake(folder, rec, backups)
	case completed && isLoad:
		why, err = ck.completedLoad(folder, card, rec)
	case len(backups) > 0 && !isSetup: // a set-up that lists one has its own finding
		why = "it lists a backup of an encryption key, and it is not a completed ceremony that makes one"
	}
	if why != "" {
		ck.col.add(RecordInvalid, "history/"+folder+"/"+files.RecordFile, why)
	}
	return err
}

// planOfRecord reads the plan of a completed record. It returns nil and no words when the plan is not the one
// that the record lists, which the finding of the listed plan says.
func (ck *checker) planOfRecord(folder string, rec *files.Record) (p *files.Plan, why string, err error) {
	data, st, err := ck.rd.read("history/" + folder + "/" + files.PlanFile)
	if err != nil {
		return nil, "", err
	}
	if st.kind != standOK || files.Digest(data) != rec.PlanSHA256 {
		return nil, "", nil
	}
	p, perr := files.ReadPlan(data)
	switch {
	case perr != nil:
		return nil, "the plan cannot be read: " + perr.Error(), nil
	case p.Ceremony != folder:
		return nil, "its plan is the plan of another ceremony", nil
	}
	return p, "", nil
}

// completedMake says what is wrong with a completed make, or "". An error is a read that failed.
func (ck *checker) completedMake(folder string, rec *files.Record, backups []files.FileRef) (string, error) {
	if len(backups) != 1 || !files.EncryptionKeyFits(backups[0]) {
		return "a ceremony that makes an encryption key lists one backup, sealed/encryption/<fingerprint>-<8 characters of its digest>.age", nil
	}
	p, why, err := ck.planOfRecord(folder, rec)
	switch {
	case p == nil:
		return why, err
	case p.EncryptionKey == nil:
		return "its plan is not the plan of a ceremony that makes an encryption key", nil
	case p.EncryptionKey.Finishes != nil && *p.EncryptionKey.Finishes != backups[0]:
		return "it lists another backup than the one that its plan finishes", nil
	}
	return "", nil
}

// completedLoad says what is wrong with a completed load on the card, or "". An error is a read that failed.
func (ck *checker) completedLoad(folder, card string, rec *files.Record) (string, error) {
	p, why, err := ck.planOfRecord(folder, rec)
	switch {
	case p == nil:
		return why, err
	case p.CardLoad == nil || p.CardLoad.Card != card:
		return "its plan is not the plan of this load on the card", nil
	}
	return "", nil
}

// closedMake says what is wrong with a closing record that lists backups, or "". An error is a read that failed.
func (ck *checker) closedMake(rec *files.Record, backups []files.FileRef) (string, error) {
	cp, err := ck.planOfClosed(rec.Closes.Ceremony, rec.Closes.AttemptSHA256)
	switch {
	case err != nil:
		return "", err
	case cp.why != "":
		return "it lists a backup of an encryption key, and the plan of the ceremony it closed cannot be read (" + cp.why + ")", nil
	case cp.made == nil:
		return "it lists a backup of an encryption key, and the ceremony it closed does not make one", nil
	case len(backups) != 1 || slices.ContainsFunc(backups, func(f files.FileRef) bool { return !files.EncryptionKeyFits(f) }):
		return "it lists other files than one backup whose name fits its digest", nil
	case cp.made.Finishes != nil && *cp.made.Finishes != backups[0]:
		return "it lists another backup than the one that the closed ceremony finishes", nil
	}
	return "", nil
}

// openMakeOf returns the ceremony folders of the open makes that may have written the backup, when the name of
// the file fits its digest. The plan of a make cannot name the file: the run makes the key.
func (ck *checker) openMakeOf(file string) (string, []string, error) {
	if _, _, ok := files.ParseEncryptionKeyPath(file); !ok {
		return "", nil, nil
	}
	if _, _, err := ck.openAttempts(); err != nil {
		return "", nil, err
	}
	if len(ck.openMakes) == 0 {
		return "", nil, nil
	}
	data, st, err := ck.rd.read(file)
	if err != nil || st.kind != standOK || !files.EncryptionKeyFits(files.FileRef{Path: file, SHA256: files.Digest(data)}) {
		return "", nil, err
	}
	return files.SealedEncryptionDir, ck.openMakes, nil
}
