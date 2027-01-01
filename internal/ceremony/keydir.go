package ceremony

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"ritueel.id/ritueel/internal/keydir"
)

// The reason codes of a refusal of the key store or of the key directory (exit code 4). The words are
// proposed: a script reads them.
const (
	// ReasonKeyDir is a key directory that is refused: missing, not a folder, inside the bundle or the
	// repository that holds it, or a folder of the key store that its driver refuses.
	ReasonKeyDir = "key-dir"
	// ReasonKeyExists is a key directory that was used already: it holds the folder test-only-keys, a removal
	// authorisation, or a key file of the older naming; or a key that exists in the store. A key is never
	// replaced and never adopted.
	ReasonKeyExists = "key-exists"
	// ReasonKeyFile is a file of the key directory that is not of its shape, or cannot be read back.
	ReasonKeyFile = "key-file"
)

// keyDirUsedText is the text of the refusal of a used key directory, without the words about what was
// written.
const keyDirUsedText = "the key directory already holds a folder " + keydir.TestOnlyFolder + " that is not empty or not fit, a removal authorisation, or a key file, and a key is never replaced; use an empty folder"

// keyDirUsedAdoptionText is the text of the refusal of a used key directory for an adoption, which a key directory holds a key file and revocation files
// of and never the folder test-only-keys of a bundle that is not personal; a folder of that name is said as the folder of another kind of ceremony.
const (
	keyDirUsedAdoptionFilesText  = "the key directory already holds a key file, a revocation file or a removal authorisation, and a key is never replaced; use an empty folder"
	keyDirUsedAdoptionFolderText = "the key directory already holds the folder of the key store of another kind of ceremony, and a key is never replaced; use an empty folder"
)

// CheckKeyDir is every refusal about the key directory of a software root that needs no key: the
// directory must exist and be a folder, must not be the bundle folder or inside it, must not be inside
// the work tree of a repository that holds the bundle, and must not already hold a removal authorisation, a
// key file of the older naming, or the name test-only-keys unless that is an empty folder fit for the key
// driver ([keydir.Dir.Used]) (docs/reference/cli.md,
// "--key-dir"). A refusal is a [*BackendError] (exit code 4) with the reason code key-dir or key-exists. Any
// other fault, such as a key directory that cannot be listed, is an ordinary error. It makes no key and
// writes nothing; it opens the folder to look and closes it. The text of an ordinary fault is one line: the
// fault is wrapped in the text of this function, and the two are never joined by a line feed.
func CheckKeyDir(keyDir, bundleDir string) error {
	d, err := keydir.Open(keyDir, bundleDir)
	if err != nil {
		return keyDirError(err)
	}
	used, err := d.Used()
	if cerr := d.Close(); cerr != nil && err == nil {
		err = cerr
	}
	if err != nil {
		return keyDirError(err)
	}
	if used {
		return &BackendError{Reasons: []string{ReasonKeyExists}, Msg: keyDirUsedText + "; nothing was written"}
	}
	return nil
}

// CheckAdoptionKeyDir is [CheckKeyDir] for the key directory of an adoption: the same refusals, and the same reason codes, and for a used directory the
// words name what the directory of an adoption can hold (a key file, a revocation file or a removal authorisation), and not the folder
// test-only-keys, which belongs to a bundle that is not personal.
func CheckAdoptionKeyDir(keyDir, bundleDir string) error {
	d, err := keydir.Open(keyDir, bundleDir)
	if err != nil {
		return keyDirError(err)
	}
	folder, files, err := d.UsedKinds()
	if cerr := d.Close(); cerr != nil && err == nil {
		err = cerr
	}
	if err != nil {
		return keyDirError(err)
	}
	switch {
	case files:
		return &BackendError{Reasons: []string{ReasonKeyExists}, Msg: keyDirUsedAdoptionFilesText + "; nothing was written"}
	case folder:
		return &BackendError{Reasons: []string{ReasonKeyExists}, Msg: keyDirUsedAdoptionFolderText + "; nothing was written"}
	}
	return nil
}

// CheckChangeKeyDir is every refusal about the key directory of a change of the adopted key that needs no passphrase: the same rules of the place as
// [CheckKeyDir], and the directory must hold the key file of the adopted key, label.openpgp.key.age, as a plain file. It is the key directory of the
// adoption, or a copy of it that passed the restore check; a change writes nothing in it. A refusal is a [*BackendError] (exit code 4) with the reason
// code key-dir or key-file. The file is not opened: whether it holds the key is found when the person gives its passphrase.
func CheckChangeKeyDir(keyDir, bundleDir, label string) error {
	return checkKeyDirFile(keyDir, bundleDir, "the key file "+adoptedKeyFile(label), adoptedKeyFile(label))
}

// noCopyLeft is what a person reads when the key directory of the adoption, or the revocation in it, is not found.
const noCopyLeft = "With no copy left, ritueel cannot end this key"

// CheckRevocationKeyDir is every refusal about the key directory of the end of an adopted key that needs no passphrase: the same rules of the place as
// [CheckChangeKeyDir], and the directory must hold the revocation of the key for the reason, as the adoption stored it. The key file itself may be
// missing. A refusal is a [*BackendError] (exit code 4) with the reason code key-dir or key-file.
func CheckRevocationKeyDir(keyDir, bundleDir, label, reason string) error {
	name := adoptedRevocationFile(label, reason)
	err := checkKeyDirFile(keyDir, bundleDir, "the revocation file "+name, name)
	var be *BackendError
	if errors.As(err, &be) {
		return &BackendError{Reasons: be.Reasons, Msg: be.Msg + ". " + noCopyLeft}
	}
	return err
}

// checkKeyDirFile judges the place of the key directory and looks for the file name in it, which what names for a person.
func checkKeyDirFile(keyDir, bundleDir, what, name string) error {
	d, err := keydir.Open(keyDir, bundleDir)
	if err != nil {
		return keyDirError(err)
	}
	fi, err := os.Lstat(filepath.Join(d.Path(), name))
	if cerr := d.Close(); cerr != nil && err == nil {
		err = cerr
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return &BackendError{Reasons: []string{ReasonKeyFile}, Msg: "the key directory does not hold " + what + ": give the key directory of the adoption, or a copy of it that passed the restore check; nothing was written"}
	case err != nil:
		return keyDirError(err)
	case !fi.Mode().IsRegular():
		return &BackendError{Reasons: []string{ReasonKeyFile}, Msg: what + " in the key directory is not a plain file; nothing was written"}
	}
	return nil
}

// keyDirError turns a fault of the key directory into the error the command maps: a refusal that has a
// reason code is a BackendError, and any other is an ordinary error. The text of a refusal holds fixed
// words and no path.
func keyDirError(err error) error {
	if code := keyDirCode(err); code != "" {
		return &BackendError{Reasons: []string{code}, Msg: err.Error() + "; nothing was written"}
	}
	return fmt.Errorf("the key directory cannot be checked, and nothing was written: %w", err)
}

// keyDirCode is the reason code of a refusal of internal/keydir, or "" for a fault that is not a refusal
// (a fault of the caller, a nil error).
func keyDirCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, keydir.ErrKeyDir):
		return ReasonKeyDir
	case errors.Is(err, keydir.ErrKeyExists):
		return ReasonKeyExists
	case errors.Is(err, keydir.ErrKeyFile):
		return ReasonKeyFile
	}
	return ""
}

// fileError turns a fault of a file of the key directory into the error the command maps, as
// [keyDirError] does, without the words about what was written: the caller says what was written.
func fileError(err error) error {
	if code := keyDirCode(err); code != "" {
		return &BackendError{Reasons: []string{code}, Msg: err.Error()}
	}
	return err
}
