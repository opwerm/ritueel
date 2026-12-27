package prompt

import (
	"context"
	"crypto/subtle"
	"fmt"

	"ritueel.id/ritueel/internal/keystore/software"
)

// This file asks for the passphrase of the backup of an encryption key.

// The first question of [Source.NewBackupPassphrase]. A run of the adopted key compares the new passphrase with that of the key file, and with no other.
// A run of the published key has no key file and compares it with none.
const (
	newBackupQuestion = "A new passphrase for the backup of the encryption key (at least %d characters).\n" +
		"Choose one of its own: not one that opens another file. The one of your key file is refused. Write it down apart from the bundle: "
	newBackupQuestionPublished = "A new passphrase for the backup of the encryption key (at least %d characters).\n" +
		"Choose one of its own: not one that opens another file. ritueel does not compare it with another. Write it down apart from the bundle: "
)

// NewBackupPassphrase asks for the passphrase of a new backup, twice, with the echo off. underPublished is true for a key of the published key. The
// rules, the errors and the clearing are those of [Source.Passphrase] for a new passphrase: two entries that differ are an [ErrMismatch].
func (s *Source) NewBackupPassphrase(ctx context.Context, underPublished bool) ([]byte, error) {
	question := newBackupQuestion
	if underPublished {
		question = newBackupQuestionPublished
	}
	return s.ask(ctx, func(h Hidden) ([]byte, error) {
		if err := s.t.Write(notice + "\n"); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrWrite, err)
		}
		first, err := s.entry(h, software.Choose, fmt.Sprintf(question, software.MinPassphraseChars))
		if err != nil {
			return nil, err
		}
		second, err := s.entry(h, software.Choose, "Again: ")
		if err != nil {
			clear(first)
			return nil, err
		}
		defer clear(second)
		if subtle.ConstantTimeCompare(first, second) != 1 {
			clear(first)
			return nil, ErrMismatch
		}
		return first, nil
	})
}

// BackupPassphrase asks for the passphrase of a backup that exists, once, with the echo off. name is the path of the file, fit to print. The entry
// is not held to the rules of a new passphrase: a wrong one does not open the file, and the caller asks again.
func (s *Source) BackupPassphrase(ctx context.Context, name string) ([]byte, error) {
	return s.ask(ctx, func(h Hidden) ([]byte, error) {
		return s.entry(h, software.Import, "Passphrase of the backup "+name+" (the one that you typed when it was made): ")
	})
}
