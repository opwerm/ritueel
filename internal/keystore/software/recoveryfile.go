package software

import "errors"

// The file of a recovery pair in software is an age file as the other sealed files are. What its content means is the
// business of internal/recoverypair; here are only the age layer and the strict reading of the JSON.

// The limits of the file of a recovery pair.
const (
	// MaxRecoveryFileSize is the most bytes of the file. A longer one is refused before anything of it is read.
	MaxRecoveryFileSize = 8 << 10
	// maxRecoveryContent is the most bytes of the content inside it.
	maxRecoveryContent = 4 << 10
)

// ErrRecoveryFile marks a file of a recovery pair that is refused for another reason than its passphrase.
var ErrRecoveryFile = errors.New("software: not a file of a recovery pair")

// SealRecoveryFile returns an age file, binary, with one scrypt stanza, around the content. The passphrase is held to
// [CheckPassphrase].
func SealRecoveryFile(pass, content []byte) ([]byte, error) {
	if err := CheckPassphrase(pass); err != nil {
		return nil, err
	}
	if len(content) == 0 || len(content) > maxRecoveryContent {
		return nil, refuse(ErrRecoveryFile, "the content is empty or longer than %d bytes", maxRecoveryContent)
	}
	file, err := sealScrypt(pass, content)
	if err != nil {
		return nil, asSealed(ErrRecoveryFile, err)
	}
	return file, nil
}

// OpenRecoveryFile returns the content of a file of [SealRecoveryFile]. The header is looked at before any work. A
// passphrase that does not open the file is an [ErrWrongPassphrase]. The caller clears the slice up to its capacity.
func OpenRecoveryFile(pass, file []byte) ([]byte, error) {
	if err := checkSealedFile(ErrRecoveryFile, file, MaxRecoveryFileSize); err != nil {
		return nil, err
	}
	return openSealed(ErrRecoveryFile, pass, file, maxRecoveryContent)
}

// ReadRecoveryContent reads the content into v, as the content of the other sealed files is read: canonical JSON of the
// version, with no unknown and no repeated member.
func ReadRecoveryContent(data []byte, version int64, v any) error {
	return parseSealed(ErrRecoveryFile, data, version, maxRecoveryContent, v)
}
