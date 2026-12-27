package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	ucli "github.com/urfave/cli/v3"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
)

// flagMaterial is the name of the flag of revoke that gives the revocation file.
const flagMaterial = "material"

// revokeSpec is the word revoke, for a main key that was born on a root card. It is a word of the program only with
// the switch [wanted.CardBornKeys] on: see newRoot. It reads the bundle and the one file of --material, opens no card
// and no key file, asks for no passphrase, and asks the person at a terminal.
var revokeSpec = spec{
	name:      "revoke",
	usage:     "revoke a main key that was born on a root card, with the revocation file made at its birth; the standby takes over from the published key",
	argsUsage: "KEY --reason compromised|superseded --material FILE",
	flags:     revokeFlags,
	run:       runRevoke,
	secrets:   opensNothing,
}

func revokeFlags() []ucli.Flag {
	return []ucli.Flag{
		&ucli.StringFlag{Name: flagReason, Usage: "compromised or superseded, the reason that the revocation file holds; for a key on a card that is lost, broken or stolen use compromised; needed"},
		&ucli.StringFlag{Name: flagMaterial, Usage: "the revocation `FILE` of the key for that reason, as its birth wrote it; its name and place are neither recorded nor printed; needed"},
	}
}

// runRevoke is revoke. The usage errors come first and read nothing. No text holds an argument or a path: a person
// may give the file where the label belongs.
func runRevoke(ctx context.Context, c *Call) (*Result, error) {
	for _, name := range []string{flagReason, flagMaterial} {
		if c.FlagCount(name) > 1 {
			return nil, UsageError{Msg: "--" + name + " is given once"}
		}
	}
	if len(c.Args) != 1 {
		return nil, UsageError{Msg: "revoke takes the label of one key, as ritueel status shows it"}
	}
	var reason openpgp.Reason
	switch c.FlagString(flagReason) {
	case openpgp.Compromised.Text:
		reason = openpgp.Compromised
	case openpgp.Superseded.Text:
		reason = openpgp.Superseded
	default:
		return nil, UsageError{Msg: "revoke needs --reason compromised or --reason superseded"}
	}
	if c.FlagString(flagMaterial) == "" {
		return nil, UsageError{Msg: "revoke needs --material FILE, the revocation file of the key"}
	}
	dir, err := bundleDir(c)
	if err != nil {
		return nil, err
	}
	file, err := readMaterial(c.FlagString(flagMaterial))
	if err != nil {
		return nil, Refusal{Reasons: []string{ceremony.ReasonRevocationFile}, Msg: err.Error() + "; nothing was written"}
	}
	w, err := fsx.Open(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = w.Close() }()
	stdout := c.Env.Stdout
	if c.Global.Output == OutputJSON {
		// With --output json standard output holds the object only.
		stdout = io.Discard
	}
	done, err := ceremony.Revoke(ctx, ceremony.RevokeIn{
		Writer: w,
		Env:    ceremony.Env{Now: c.Env.Now, In: c.Env.Stdin, InIsTerminal: c.Env.StdinIsTerminal, Out: ceremony.NewConsole(c.Env.Stderr, stdout)},
		Label:  c.Args[0],
		Reason: reason,
		File:   file,
	})
	if err != nil {
		if done != nil {
			return nil, fmt.Errorf("the record history/%s is written: %w", done.Ceremony, applyError(err))
		}
		return nil, applyError(err)
	}
	res := &Result{ExitCode: ExitOK, Ceremony: done.Ceremony, Record: &RecordRef{Path: done.RecordPath, SHA256: done.RecordSHA256}}
	for _, a := range done.Artifacts {
		res.Artifacts = append(res.Artifacts, ArtifactRef{Path: a.Path, SHA256: a.SHA256})
	}
	return res, nil
}

// readMaterial reads the file of --material: a regular file, and at most one byte more than a signature file may
// have, so that a longer one is refused by its reader. Its errors hold no name of the file.
func readMaterial(path string) ([]byte, error) {
	unread := errors.New("the file of --material cannot be read: give the revocation file, a regular file")
	// looked at before it is opened: opening a FIFO would wait for a writer
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
		return nil, unread
	}
	f, err := os.Open(path) //nolint:gosec // the person names the file
	if err != nil {
		return nil, unread
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, openpgp.MaxSignatureFileBytes+1))
	if err != nil {
		return nil, unread
	}
	return data, nil
}
