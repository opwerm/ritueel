package ceremony

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/bundle"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keydir"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/recoverypair"
	"ritueel.id/ritueel/internal/strictjson"
)

// This file is the backup recovery pair in software that is made alone, with no bundle and no ceremony record
// (new recovery-pair), and the check of its file (check recovery-pair). The pair and both files are those of the birth of
// a company's root (company_software.go).

// ReasonPairPassphrase refuses a birth whose file of a pair to take over has a passphrase of another file of the run.
const ReasonPairPassphrase = "pair-passphrase"

// The reason codes of new recovery-pair and check recovery-pair.
const (
	ReasonOutDir          = "out-dir"
	ReasonPairExists      = "pair-exists"
	ReasonPassphraseWrong = "passphrase-wrong"
	ReasonPairFile        = "pair-file"
	ReasonPairPublic      = "pair-public"
	ReasonPairOther       = "pair-other"
	ReasonPairVersion     = "pair-version"
)

const (
	pairNothing    = "nothing was written"
	pairPublicMode = fs.FileMode(0o644)
	// pairPassphrase names the passphrase in the words of the tries.
	pairPassphrase = "the passphrase of the pair in software"
)

// PairFile is one of the two files of a pair: its name and the SHA-256 of its bytes.
type PairFile struct{ Name, SHA256 string }

func pairFile(name string, data []byte) PairFile {
	sum := sha256.Sum256(data)
	return PairFile{name, hex.EncodeToString(sum[:])}
}

// PairMade is what new recovery-pair wrote: the label of the pair, the closed file and the public file.
type PairMade struct {
	Label          string
	Closed, Public PairFile
}

// MakePairIn is what [MakeRecoveryPair] works with.
type MakePairIn struct {
	// Dir is the folder of --out.
	Dir string
	// Ask asks for the new passphrase, twice.
	Ask func(context.Context) ([]byte, error)
	// Say prints one line for the person.
	Say func(line string)
}

// MakeRecoveryPair makes a pair in software in memory and writes its two files into the folder, never over a file.
// The closed file is written first, read back, opened with the passphrase and tested; only then the public file is
// written, so that a public file never stands without a closed file that opens.
func MakeRecoveryPair(ctx context.Context, in MakePairIn) (*PairMade, error) {
	folder := outsideFolder{files: 2, noun: "folder of --out", nothing: pairNothing, nothingBundle: pairNothing}
	defer folder.close()
	if err := openPairFolder(&folder, in.Dir); err != nil {
		return nil, err
	}
	pass, said, err := tryNewPassphrase(ctx, in.Ask, in.Say)
	defer clear(pass)
	switch {
	case said != "":
		return nil, ownf("%s; no passphrase was taken for the pair in software, so %s", said, pairNothing)
	case err != nil && pass == nil:
		return nil, entryStop(pairPassphrase, classifyEntry(err), err)
	case err != nil:
		return nil, ownErr(err, "the run was stopped; %s", pairNothing)
	}
	made, step, err := recoverypair.MakeSoftwareFile(pass)
	if err != nil {
		return nil, ownErr(err, "%s", softwareFault(step))
	}
	if err := ctx.Err(); err != nil {
		return nil, ownErr(err, "the run was stopped; %s", pairNothing)
	}
	if err := writePairFiles(ctx, &folder, pass, made); err != nil {
		return nil, err
	}
	return &PairMade{
		Label:  made.Public.Label(),
		Closed: pairFile(files.SoftwarePairFile, made.Sealed),
		Public: pairFile(files.SoftwarePublicFile, made.Record),
	}, nil
}

// openPairFolder judges the folder of --out as the birth judges its folder of the revocation files, with no bundle of its
// own: it must not be a bundle folder or inside one. Then it refuses a folder that holds one of the two names.
func openPairFolder(folder *outsideFolder, dir string) error {
	refuse := func(reason, why string) error {
		return &RefusedError{Reasons: []string{reason}, Msg: why + "; " + pairNothing}
	}
	path, err := keydir.Resolve(dir)
	if err != nil {
		why := "the folder of --out cannot be resolved"
		if errors.Is(err, fs.ErrNotExist) {
			why = "the folder of --out does not exist: make it first"
		}
		return refuse(ReasonOutDir, why)
	}
	if fi, err := os.Stat(path); err != nil || !fi.IsDir() {
		return refuse(ReasonOutDir, "the folder of --out is not a folder")
	}
	above, err := bundle.Above(path)
	switch {
	case err != nil:
		return refuse(ReasonOutDir, "it cannot be ruled out that the folder of --out is inside a bundle")
	case above != "":
		return refuse(ReasonOutDir, "the folder of --out is a bundle folder or inside it")
	}
	if err := folder.use(path); err != nil {
		var backend *BackendError
		if errors.As(err, &backend) {
			return &RefusedError{Reasons: []string{ReasonOutDir}, Msg: backend.Msg}
		}
		return err
	}
	entries, err := folder.writer.FS.ReadDir()
	if err != nil {
		return refuse(ReasonOutDir, "the folder of --out cannot be listed")
	}
	for _, name := range []string{files.SoftwarePairFile, files.SoftwarePublicFile} {
		if slices.ContainsFunc(entries, func(e fs.DirEntry) bool { return strings.EqualFold(e.Name(), name) }) {
			return refuse(ReasonPairExists, "the folder of --out holds "+name+" already, and it is never written over: give another folder, "+
				"or, if a run that did not finish left it there, delete it")
		}
	}
	return nil
}

// writePairFiles writes the closed file, proves it from the disk, and only then writes the public file.
func writePairFiles(ctx context.Context, folder *outsideFolder, pass []byte, made *recoverypair.SoftwareFile) error {
	const (
		closed, public = files.SoftwarePairFile, files.SoftwarePublicFile
		deleteClosed   = "delete " + closed + " from the folder of --out if it stands there, and run again: the next run makes a new pair"
		deleteBoth     = "delete " + closed + " and " + public + " from the folder of --out, those that stand there, and run again: the next run makes a new pair"
	)
	// leftovers are the temporary files that a write that failed left.
	leftovers := func(words string) string {
		if left, _ := folder.temporaries(); len(left) > 0 {
			words += "; delete these temporary files of the folder too: " + jsonset.EscapeExact(strings.Join(left, " "))
		}
		return words
	}
	// write writes one file through a writer of its own over the judged folder and reads it back.
	write := func(name string, data []byte, mode fs.FileMode, after, remedy string) ([]byte, error) {
		w := &fsx.Writer{FS: folder.writer.FS}
		err := w.WriteFile(name, data, mode)
		switch {
		case errors.Is(err, fs.ErrExist):
			words := "a file of the name " + name + " stands in the folder of --out already, and it was not changed"
			if after != "" {
				words += "; " + after
			}
			return nil, ownErr(err, "%s", leftovers(words))
		case err != nil:
			return nil, ownErr(err, "%s", leftovers("the file "+name+" was not written; "+remedy))
		}
		back, err := fsx.ReadFile(folder.writer.FS, name)
		if err != nil || !bytes.Equal(back, data) {
			return nil, ownErr(err, "%s", leftovers("the file "+name+" does not read back; "+remedy))
		}
		return back, nil
	}
	back, err := write(closed, made.Sealed, revocationMode, "", deleteClosed)
	if err != nil {
		return err
	}
	opened, err := openSoftware(pass, back, made.Public)
	if err != nil {
		return ownErr(err, "the file %s does not open as it was closed; %s", closed, deleteClosed)
	}
	defer opened.Wipe()
	if err := opened.Test(); err != nil {
		return ownErr(err, "the pair of the file %s did not pass its test; %s", closed, deleteClosed)
	}
	if err := ctx.Err(); err != nil {
		return ownErr(err, "the run was stopped before %s was written; %s", public, deleteClosed)
	}
	_, err = write(public, made.Record, pairPublicMode, "delete "+closed+" from the folder of --out, and give an empty folder", deleteBoth)
	return err
}

// PairChecked is what check recovery-pair found: the label of the pair and the digests of both files.
type PairChecked struct {
	Label          string
	Closed, Public PairFile
}

// CheckPairIn is what [CheckRecoveryPair] works with: the bytes of the two files under their base names.
type CheckPairIn struct {
	ClosedName, PublicName string
	Closed, Public         []byte
	// Ask asks for the passphrase of the closed file, once.
	Ask func(context.Context) ([]byte, error)
}

// peekVersion reads the member "version" of a public file.
func peekVersion(data []byte) (int64, bool, error) {
	return strictjson.PeekInt(data, "version", len(data))
}

// CheckRecoveryPair opens the closed file with its passphrase, compares it with the public file and tests the pair. It
// writes nothing.
func CheckRecoveryPair(ctx context.Context, in CheckPairIn) (*PairChecked, error) {
	refuse := func(reason, why string) error { return &RefusedError{Reasons: []string{reason}, Msg: why} }
	closed, public := jsonset.EscapeExact(in.ClosedName), jsonset.EscapeExact(in.PublicName)
	// The public file is read first: a person is not asked for a passphrase when it cannot be compared.
	record, err := recoverypair.ParsePair(in.Public)
	if err != nil {
		if n, ok, perr := peekVersion(in.Public); perr == nil && ok && n != recoverypair.Version {
			return nil, refuse(ReasonPairVersion, public+" is a public file of another version, which this program does not read")
		}
		return nil, refuse(ReasonPairPublic, public+" is not a public file of a recovery pair: it is damaged or another file")
	}
	var pass []byte
	err = guardPrompt(func() (e error) { pass, e = in.Ask(ctx); return e })
	defer clear(pass)
	wrong := closed + " did not open with this passphrase: type it from the paper again; a changed file can say this too"
	if err != nil {
		if rule, ok := software.RuleWords(err); ok {
			return nil, refuse(ReasonPassphraseWrong, wrong+" (no file of a pair has such a passphrase: "+rule+")")
		}
		return nil, entryStop(pairPassphrase, classifyEntry(err), err)
	}
	if err := ctx.Err(); err != nil {
		return nil, ownErr(err, "the check was stopped; %s", pairNothing)
	}
	pair, err := recoverypair.OpenSoftware(pass, in.Closed, record)
	switch {
	case errors.Is(err, software.ErrWrongPassphrase):
		return nil, refuse(ReasonPassphraseWrong, wrong)
	case errors.Is(err, software.ErrPassphrase):
		return nil, refuse(ReasonPassphraseWrong, wrong+" (no file of a pair has such a passphrase)")
	case errors.Is(err, recoverypair.ErrOtherPair):
		return nil, refuse(ReasonPairOther, closed+" opens, and is not the pair of "+public+": one of the two belongs to another pair")
	case errors.Is(err, recoverypair.ErrOtherVersion):
		return nil, refuse(ReasonPairVersion, closed+" is a file of another version, which this program does not read")
	case errors.Is(err, software.ErrRecoveryFile):
		return nil, refuse(ReasonPairFile, closed+" is damaged or is not the file of a recovery pair: take another copy of it")
	case err != nil:
		return nil, ownErr(err, "%s could not be opened; %s", closed, pairNothing)
	}
	defer pair.Wipe()
	if err := pair.Test(); err != nil {
		return nil, refuse(ReasonPairFile, "the pair of "+closed+" did not open its own test file")
	}
	return &PairChecked{
		Label:  record.Label(),
		Closed: pairFile(in.ClosedName, in.Closed),
		Public: pairFile(in.PublicName, in.Public),
	}, nil
}
