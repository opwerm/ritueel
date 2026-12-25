package ceremony

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/software"
)

// What close does with the backup of a stopped make of an encryption key, beside its trust set (close_change.go). The closing record lists the backup
// that the stopped run wrote: the next run then finishes the make with it, so a candidate is never replaced by a new key on its own. A run that was
// finishing a backup wrote none, and its closing record lists none: an earlier record lists that file already. The state is that of a set-up: the file
// to list, and the files whose names do not fit their bytes.

// standingBackup looks for the backup that the stopped run of the make of plan wrote: the one file in sealed/encryption/ that no record lists and whose
// name fits its bytes. rep is the report of the history. More than one such file is a refusal that names them.
func standingBackup(fsys fsx.FS, rep *history.Report, plan *files.Plan) (*sealedState, error) {
	out := &sealedState{}
	if plan.EncryptionKey.Finishes != nil {
		return out, nil
	}
	if rep == nil {
		return nil, errors.New("the history gave no report, and nothing was written")
	}
	var fit []*closedSealed
	for _, finding := range rep.Findings {
		if finding.Code != history.UnfinishedCeremony && finding.Code != history.SealedUnlisted {
			continue
		}
		if _, _, ok := files.ParseEncryptionKeyPath(finding.Path); !ok {
			continue
		}
		b, err := fsx.ReadFile(fsys, finding.Path)
		switch {
		case errors.Is(err, fsx.ErrLink), errors.Is(err, fsx.ErrNotRegular), errors.Is(err, fsx.ErrTooLarge), errors.Is(err, fsx.ErrTooMany), errors.Is(err, fs.ErrNotExist):
			continue // the check of the history says what is wrong with it
		case err != nil:
			return nil, fmt.Errorf("the backup %s cannot be read, and nothing was written: %w", jsonset.EscapeExact(finding.Path), err)
		}
		ref := files.FileRef{Path: finding.Path, SHA256: files.Digest(b)}
		if !files.EncryptionKeyFits(ref) {
			out.unfit = append(out.unfit, ref.Path)
			continue
		}
		fit = append(fit, &closedSealed{ref: ref, damaged: software.CheckEncryptionKeyFile(b) != nil})
	}
	if len(fit) > 1 {
		var names []string
		for _, f := range fit {
			names = append(names, jsonset.EscapeExact(f.ref.Path))
		}
		return nil, refused(ReasonHistory, "no record lists %d backups of an encryption key: %s. Which one the stopped run wrote cannot be told, so close lists none. "+
			"Copy all of them to a place outside the bundle, leave only the one that the stopped run named, and close again", len(fit), strings.Join(names, ", "))
	}
	if len(fit) == 1 {
		out.file = fit[0]
	}
	return out, nil
}

// backupRefusal is the refusal of close for a history that does not hold while the attempt of a make is open, when a backup does not fit its name. It is
// nil when there is nothing more to say.
func backupRefusal(fsys fsx.FS, insp *history.Inspection, name string) error {
	if !slices.Contains(insp.Unfinished, name) {
		return nil
	}
	f, err := readCloseFacts(fsys, name)
	if err != nil || f.plan.EncryptionKey == nil {
		return nil
	}
	found, err := standingBackup(fsys, insp.Report, f.plan)
	if err != nil {
		return err
	}
	if len(found.unfit) == 0 {
		return nil
	}
	return refused(ReasonHistory, "the file %s does not fit its name: it is damaged or was changed, and no record can list it, so close does not settle the attempt. "+
		"Nothing public holds its key, and no card has it: delete that file and close again", jsonset.EscapeExact(found.unfit[0]))
}

// backupWords are the lines of close for the backup of the stopped run of a make.
func (f *closeFacts) backupWords() []string {
	const lost = "if the passphrase of that backup is lost, raise encryption_generation in the root file: nothing is lost, because no card has that key"
	if x := f.plan.EncryptionKey.Finishes; x != nil {
		return []string{
			"the stopped run was finishing the backup " + jsonset.EscapeExact(x.Path) + ", which an earlier record lists; this record lists no backup",
			lost,
		}
	}
	file := f.backup.file
	if file == nil {
		return []string{"no backup of this make stands in sealed/encryption/, so the closing record lists none"}
	}
	lines := []string{"the closing record lists the backup of the encryption key:",
		fmt.Sprintf("  %s, digest %s", jsonset.EscapeExact(file.ref.Path), file.ref.SHA256)}
	if file.damaged {
		return append(lines, "that file does not have the form of a backup: it is damaged, and ritueel cannot open it",
			"it is listed all the same, so that the history holds it")
	}
	return append(lines, "keep its passphrase: the next apply finishes the make with that file", lost)
}

// backupWayOn is what the way on after the close of a make says beside that of a change.
func (f *closeFacts) backupWayOn() []string {
	switch {
	case f.backup == nil:
		return nil
	case f.backup.file != nil && f.backup.file.damaged:
		return []string{"ritueel apply cannot finish the make with a damaged backup: raise encryption_generation in the root file"}
	case f.backup.file != nil || f.plan.EncryptionKey.Finishes != nil:
		return []string{"the next apply makes no new key: it finishes the backup, and asks for its passphrase"}
	}
	return nil
}
