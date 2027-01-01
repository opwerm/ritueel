package cli

import (
	"context"
	"errors"
	"fmt"
	"io"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/prompt"
)

// flagRemoval is the name of the flag of revoke that gives the removal authorisation of a company's root key.
const flagRemoval = "removal"

// The words of the usage errors of revoke KEY in a company's bundle, and of --removal where it does not belong.
const (
	revokeNoRemoval = "--removal is for a root key of a company: leave it out"
	revokeRemoval   = "the root key of a company is revoked with two stored files: give --removal FILE too, the removal authorisation of the key, " +
		"whose name ends in .removal.jws"
	revokeNoMaterial          = "revoke needs --material FILE, the revocation file of the key; the main key that you brought along takes --key-dir DIR in its place, the key directory of its adoption; only a key of a certificate root of a company has none, and it needs --removal FILE alone"
	revokeCertificateMaterial = "the root of this company is a certificate root: its keys have no OpenPGP half and no revocation file, so leave --material out and give --removal FILE, the removal authorisation of the key"
	revokeCompanyNoTerminal   = "the other root card signs the new root list, so revoke asks for its PIN at a terminal, and standard input is not a terminal: run it at a terminal"
	removalUnread             = "the file of --removal cannot be read: give the removal authorisation of the key, a regular file"
)

// revokeCompanyKey is revoke KEY for a root key of a company. Each other root card signs, so the process is protected and
// the PINs are asked at a terminal. revocation is empty for a certificate root.
func revokeCompanyKey(ctx context.Context, c *Call, w *fsx.Writer, reason openpgp.Reason, revocation []byte) (*Result, error) {
	if c.FlagString(flagRemoval) == "" {
		return nil, UsageError{Msg: revokeRemoval}
	}
	terminal := terminalOf(c)
	if !terminal.IsTerminal() {
		return nil, UsageError{Msg: revokeCompanyNoTerminal}
	}
	removal, err := readStored(c.FlagString(flagRemoval), removalUnread)
	if err != nil {
		return nil, Refusal{Reasons: []string{ceremony.ReasonRevocationInvalid}, Msg: err.Error() + "; nothing was written"}
	}
	if ctx, err = c.protect(ctx); err != nil {
		return nil, err
	}
	src, err := prompt.NewSource(terminal)
	if err != nil {
		return nil, err
	}
	stdout := c.Env.Stdout
	if c.Global.Output == OutputJSON {
		stdout = io.Discard
	}
	console := ceremony.NewConsole(c.Env.Stderr, stdout)
	done, err := ceremony.RevokeCompany(ctx, ceremony.CompanyRevokeIn{
		Writer:     w,
		Env:        ceremony.Env{Now: c.Env.Now, In: c.Env.Stdin, InIsTerminal: c.Env.StdinIsTerminal, Out: console},
		Label:      c.Args[0],
		Reason:     reason,
		Revocation: revocation,
		Removal:    removal,
		Prompts:    rootSignPrompts{src: src},
		Open:       c.Env.CompanyRenewOpener,
		Swap:       companyPrompts{src: src}.SwapCard,
	})
	if err != nil {
		if done != nil {
			return nil, fmt.Errorf("the record history/%s is written: %w", done.Ceremony, applyError(err))
		}
		return nil, applyError(err)
	}
	if _, err := console.Transcript(); errors.Is(err, ceremony.ErrPrintFailed) {
		return nil, fmt.Errorf("the ceremony %s is recorded, but a line of it could not be shown: %w", jsonset.EscapeExact(done.Ceremony), err)
	}
	res := &Result{ExitCode: ExitOK, Ceremony: done.Ceremony, Record: &RecordRef{Path: done.RecordPath, SHA256: done.RecordSHA256}, TrustSequence: done.TrustSequence}
	for _, a := range done.Artifacts {
		res.Artifacts = append(res.Artifacts, ArtifactRef{Path: a.Path, SHA256: a.SHA256})
	}
	return res, nil
}
