package ceremony

import (
	"context"
	"errors"
	"fmt"
	"io/fs"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/smartcard/apdu"
)

// This file reads and opens the sealed file of a card, for the set-up of a card and for a run in which a card makes keys. It asks no key file for
// anything: a caller may give a passphrase that it has already, and a way to ask for one.

// The reasons of a run that refuses a sealed file (docs/reference/cards.md, "Refusals").
const (
	ReasonSealedMissing = "sealed-secret-missing"
	ReasonSealedWrong   = "sealed-secret-wrong"
)

// sealedPassphraseSource is where the passphrase of a sealed file comes from. A member that is nil is not there.
type sealedPassphraseSource struct {
	// known hands try the passphrase that the run has already, and does nothing when it has none. It is tried first, without a question.
	known func(try func(pass []byte))
	// ask asks the person for the passphrase of the file at the path; again is true after one that did not open it. It is nil when nobody can be asked.
	ask func(ctx context.Context, path string, again bool) ([]byte, error)
}

// readSealed reads a sealed file that a record lists: it must be there, hold the bytes of the digest and have the form of a sealed file.
func (r *run) readSealed(path, digest string) ([]byte, error) {
	name := jsonset.EscapeExact(path)
	data, err := fsx.ReadFile(r.in.Writer.FS, path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, refused(ReasonSealedMissing, "the sealed file %s is not in the bundle: take it from your backup or an earlier commit", name)
	case err != nil:
		return nil, fmt.Errorf("the sealed file %s cannot be read, and nothing was written: %w", name, err)
	case files.Digest(data) != digest:
		return nil, refused(ReasonSealedWrong, "the sealed file %s does not hold the bytes that its record lists", name)
	}
	if err := software.CheckCardSecretsFile(data); err != nil {
		return nil, refused(ReasonSealedWrong, "the file %s is not of the form of a sealed file", name)
	}
	return data, nil
}

// answered judges what a question came back with: its error, and then the context, which a person may have cancelled meanwhile.
func (r *run) answered(what string, err error) error {
	if err == nil {
		return r.ctx.Err()
	}
	var refusal *RefusedError
	var backend *BackendError
	var usage *UsageError
	var own *adoptFault
	if errors.As(err, &refusal) || errors.As(err, &backend) || errors.As(err, &usage) || errors.As(err, &own) || errors.Is(err, context.Canceled) {
		return err
	}
	return entryStop(what, classifyEntry(err), err)
}

// openSealedPIN opens the sealed file at the path, whose bytes are data, and returns its Admin PIN, which the caller wipes. The content is held to
// check. The known passphrase is tried first; then the person is asked, three times at most. Opening a file spends no try of a card.
func (r *run) openSealedPIN(path string, data []byte, check func(*software.CardSecrets) error, from sealedPassphraseSource) (apdu.Secret, error) {
	name := jsonset.EscapeExact(path)
	var pin apdu.Secret
	// open tries one passphrase. wrong is true when it did not open the file; every other fault is in err.
	err := r.askSealed(path, from, func(pass []byte) (wrong bool, err error) {
		content, err := software.OpenCardSecrets(pass, data, check)
		switch {
		case errors.Is(err, software.ErrWrongPassphrase), errors.Is(err, software.ErrPassphrase):
			return true, nil
		case err != nil:
			return false, refused(ReasonSealedWrong, "the file %s does not open as the sealed file of this card, of this generation", name)
		}
		defer content.Wipe()
		value, ok := content.Secret(software.ApplicationOpenPGP, software.SecretAdminPIN)
		if !ok {
			return false, refused(ReasonSealedWrong, "the sealed file %s holds no Admin PIN", name)
		}
		pin = apdu.NewSecret(value)
		return false, nil
	})
	if err != nil {
		pin.Wipe()
		return apdu.Secret{}, err
	}
	return pin, nil
}

// askSealed finds the passphrase of the sealed file at the path, which open tries: wrong is true when the passphrase did not open the file, and
// every other fault of open ends the search.
func (r *run) askSealed(path string, from sealedPassphraseSource, open func([]byte) (wrong bool, err error)) error {
	const what = "the passphrase of the sealed file"
	name := jsonset.EscapeExact(path)
	if from.known != nil {
		var err error
		opened := false
		from.known(func(pass []byte) {
			var wrong bool
			wrong, err = open(pass)
			opened = !wrong
		})
		if err := r.ctx.Err(); err != nil {
			return err
		}
		if opened {
			return err
		}
	}
	if from.ask == nil {
		return &BackendError{Reasons: []string{ReasonWrongPassphrase},
			Msg: "the passphrase that was given does not open the sealed file " + name + ", and there is no terminal to ask for its passphrase: " +
				"run apply at a terminal; nothing was written and no PIN was sent"}
	}
	for i := 1; ; i++ {
		var pass []byte
		if err := guardPrompt(func() (e error) { pass, e = from.ask(r.ctx, path, i > 1); return e }); err != nil {
			clear(pass)
			// An entry that the rules refuse, as an empty line, is one of the tries.
			if r.ctx.Err() != nil || classifyEntry(err) != entryRule {
				return r.answered(what, err)
			}
			if i >= maxPassphraseTries {
				return &BackendError{Reasons: []string{ReasonWrongPassphrase},
					Msg: "no passphrase was typed for the sealed file " + name + ", so it was not opened; nothing was written and no PIN was sent"}
			}
			r.console.Err("that entry is empty or too long to be a passphrase; %s left", plural(int64(maxPassphraseTries-i), "try", "tries"))
			continue
		}
		if err := r.ctx.Err(); err != nil {
			clear(pass)
			return err
		}
		wrong, err := func() (bool, error) {
			defer clear(pass) // also when the opening panics
			return open(pass)
		}()
		if !wrong {
			return err
		}
		if i >= maxPassphraseTries {
			return &BackendError{Reasons: []string{ReasonWrongPassphrase},
				Msg: "that passphrase did not open the sealed file " + name + ", or the file is damaged; nothing was written and no PIN was sent"}
		}
		r.console.Err("that passphrase did not open the sealed file %s; %s left", name, plural(int64(maxPassphraseTries-i), "try", "tries"))
	}
}
