package cli

import (
	"context"
	"errors"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/prompt"
)

// The usage errors of apply of the make and of the load of an encryption key.
const (
	makeNoDescriptor = "this apply makes an encryption key, and the passphrase of its backup is typed twice at a terminal: leave --passphrase-fd out"
	makeNoTerminal   = "this apply makes an encryption key, and the passphrase of its backup is typed at a terminal only, and standard input is not a terminal: run it at a terminal"
	loadNoDescriptor = "this apply loads an encryption key, and the passphrase of its backup is typed at a terminal: leave --passphrase-fd out"
	loadNoTerminal   = "this apply loads an encryption key, and the passphrase of its backup is typed at a terminal only, and standard input is not a terminal: run it at a terminal"
)

// loadRunIn gives the RunIn of the load of an encryption key the way to open the card and to ask the person. It judges, before anything is written or
// asked, the command line, that this program can reach a card and that there is a terminal. No key file is opened, so --key-dir is not read.
func loadRunIn(c *Call, in *ceremony.RunIn) error {
	if c.FlagSet(flagPassphraseFD) {
		return UsageError{Msg: loadNoDescriptor}
	}
	if c.Env.CardPorts == nil || c.Env.CardOpener == nil {
		return errors.New("this program cannot reach a smart card, and this apply loads a key onto one; nothing was written")
	}
	terminal := terminalOf(c)
	if !terminal.IsTerminal() {
		return UsageError{Msg: loadNoTerminal}
	}
	src, err := prompt.NewSource(terminal)
	if err != nil {
		return err
	}
	in.OpenCard = cardOpening(c.FlagString(flagCardPort), c.Env.CardPorts, c.Env.CardOpener, plannedCard(in))
	in.Load = ceremony.LoadIn{Prompts: backupPrompts{src: src}}
	in.PassphrasesAgain = true
	return nil
}

// backupPrompts is [ceremony.EncryptionPrompts] and [ceremony.LoadPrompts] at a terminal.
type backupPrompts struct {
	src *prompt.Source
	// underPublished is true for a run of the published key, which has no key file.
	underPublished bool
}

func (p backupPrompts) NewBackupPassphrase(ctx context.Context) ([]byte, error) {
	return p.src.NewBackupPassphrase(ctx, p.underPublished)
}

func (p backupPrompts) BackupPassphrase(ctx context.Context, path string, _ bool) ([]byte, error) {
	return p.src.BackupPassphrase(ctx, jsonset.EscapeExact(path))
}

func (p backupPrompts) SealedPassphrase(ctx context.Context, path string, _ bool) ([]byte, error) {
	return p.src.SealedPassphrase(ctx, jsonset.EscapeExact(path))
}
