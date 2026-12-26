package software

import (
	"errors"
	"fmt"
)

// The errors of the package. A call returns an error that wraps one of them, and [Code] gives the
// reason code of a refusal. The text of an error holds fixed words and numbers: no key, no
// passphrase, no path and no text that came from a caller or a file (record 0002, rule 3).
var (
	// ErrParams marks a parameter of the caller that is wrong: a label, a reason, a nil or closed
	// key, a mode that is zero, an empty BundleDir, a source that does not fit the mode, a nil
	// context, a store that is closed, or a certificate that is not the key's.
	ErrParams = errors.New("software: a parameter is refused")
	// ErrKeyDir marks a key directory that is refused: inside the bundle or the repository that
	// holds it, missing, a link that cannot be resolved, or not a folder.
	ErrKeyDir = errors.New("software: the key directory is refused")
	// ErrKeyExists marks a file of that name that stands already: a key file is never replaced.
	ErrKeyExists = errors.New("software: the key file exists already")
	// ErrKeyFile marks a key file that is not exactly of the shape of the page, that is too long,
	// that is missing, or that does not match what was asked.
	ErrKeyFile = errors.New("software: the key file is not of the shape of the page")
	// ErrWrongMode marks a file of the other mode: a plain file where the store holds a
	// passphrase root, or an age file where it holds a test root. The file is not parsed.
	ErrWrongMode = errors.New("software: a key file of the other mode stands there")
	// ErrPassphrase marks a passphrase that is not acceptable: too short, too long, not UTF-8, a
	// control or format character in it, or a source that gave none. It is returned by
	// [CheckPassphrase], by [ReaderSource] and by a store that was given such a passphrase.
	ErrPassphrase = errors.New("software: the passphrase is not acceptable")
	// ErrWrongPassphrase marks a passphrase file that did not open with the passphrase. The library
	// tells a wrong passphrase from a damaged file only where it can: a file whose stanza was
	// changed also says this.
	ErrWrongPassphrase = errors.New("software: the key file did not open with this passphrase")
	// ErrOpenBeforeChosen marks an opening that a session built with [ZeroIsChosen] was asked for before any
	// passphrase was chosen: the mode is for a ceremony that writes its files first, and an opening that comes first
	// would have a person "choose" a passphrase for a file that was written earlier under another.
	ErrOpenBeforeChosen = errors.New("software: an opening was asked before a passphrase was chosen")
	// ErrNotBuilt marks a way to open a key file that is not built: the passkey way and the
	// recovery key (not written before the proof on a card), a backend that is not `file`. This
	// package has no Mode for them and never returns it itself; a caller that has neither a test
	// root nor a source of passphrases returns it.
	ErrNotBuilt = errors.New("software: this way to open a key file is not built")
	// ErrSealedFile marks a sealed file of a card's secrets, or its name or content, that is not
	// exactly of the shape of the page, that is too long, or that is of another card.
	ErrSealedFile = errors.New("software: the sealed file of a card's secrets is refused")
	// ErrBackupFile marks a backup file of an encryption key, or its name or content, that is not
	// exactly of the shape of the page, that is too long, or that is of another key.
	ErrBackupFile = errors.New("software: the backup file of an encryption key is refused")
)

// ErrOtherKey marks a key file that opened and holds another key than the one that was expected (its fingerprint, creation
// time or public part differ). An error that wraps it also wraps [ErrKeyFile], with the same text as before, so its [Code] is
// key-file.
var ErrOtherKey = errors.New("software: the key file holds another key than the one expected")

// otherKey is the error of a key file of another key: it reads as an [ErrKeyFile], with that error's text, and is an
// [ErrOtherKey] too.
type otherKey struct{}

func (otherKey) Error() string { return ErrKeyFile.Error() }

func (otherKey) Is(target error) bool { return target == ErrKeyFile || target == ErrOtherKey }

// codes is the one table of the reason codes. The words are proposed: a script reads them.
var codes = []struct {
	err  error
	code string
}{
	{ErrKeyDir, "key-dir"},
	{ErrKeyExists, "key-exists"},
	{ErrKeyFile, "key-file"},
	{ErrWrongMode, "key-file-mode"},
	{ErrPassphrase, "passphrase"},
	{ErrWrongPassphrase, "passphrase-wrong"},
	{ErrNotBuilt, "not-built"},
	{ErrSealedFile, "sealed-secret-wrong"},
	{ErrBackupFile, "backup-wrong"},
	{ErrAnswerOtherCard, "answer-other-card"},
	{ErrAnswerOtherRequest, "answer-other-request"},
}

// Code is the reason code of a refusal of this package: key-dir, key-exists, key-file,
// key-file-mode, passphrase, passphrase-wrong, not-built, sealed-secret-wrong, backup-wrong, answer-other-card or
// answer-other-request. It is "" for an error that wraps none of the sentinels that have a code, ErrParams (a fault of the caller, not a refusal) among them.
func Code(err error) string {
	if err == nil {
		return ""
	}
	for _, c := range codes {
		if errors.Is(err, c.err) {
			return c.code
		}
	}
	return ""
}

// refuse returns an error that wraps kind and says why, in fixed words.
func refuse(kind error, format string, args ...any) error {
	return fmt.Errorf("%w: %s", kind, fmt.Sprintf(format, args...))
}
