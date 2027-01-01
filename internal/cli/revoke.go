package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"

	ucli "github.com/urfave/cli/v3"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/prompt"
)

// flagMaterial is the name of the flag of revoke that gives the revocation file.
const flagMaterial = "material"

// flagCard is the name of the flag of revoke that names a lost card.
const flagCard = "card"

// revokeSpec is the word revoke, for a main key of a person, born on a root card or brought along, for a key of a company's root on a root
// card, and for the subkeys of a lost day card.
//
// revoke KEY reads the bundle and the one file of --material, opens no card and no key file, asks for no passphrase,
// and asks the person at a terminal. For the main key that the person brought along it takes --key-dir in place of
// --material, and asks for the passphrase of the adoption: it opens the stored revocation and no key. For a
// company's root key it reads the file of --removal too, and the other root card signs with its PIN (revoke_company.go).
// revoke --card signs: it opens a root card with its PIN, or the key file of the adopted key with its passphrase.
// revoke --lost and --unused do the same for keys that the person names, and revoke --mine adds keys that only a
// server has, which signs nothing (revoke_keys.go).
var revokeSpec = spec{
	name: "revoke",
	usage: "revoke a main key that was born on a root card, with the revocation file made at its birth (the standby takes over from the published key); " +
		"or end the main key that you brought along, with --key-dir and the passphrase of its adoption; " +
		"or a root key of a company, with its stored files and the other root card; or, with --card, revoke the signing and authentication subkeys of a lost day card; " +
		"or, with --lost and --unused, end day-to-day keys that you name; or, with --mine, add day-to-day keys that you made and that only a server has",
	argsUsage: "KEY --reason compromised|superseded [--material FILE | --key-dir DIR] [--removal FILE] | --card CARD --reason compromised|superseded [--key-dir DIR] | " +
		"[--mine FINGERPRINT... --found FILE] [--lost FINGERPRINT...] [--unused FINGERPRINT...] [--key-dir DIR]",
	flags:   revokeFlags,
	run:     runRevoke,
	secrets: opensSecrets,
}

func revokeFlags() []ucli.Flag {
	return []ucli.Flag{
		&ucli.StringFlag{Name: flagReason, Usage: "compromised or superseded; for revoke KEY it is the reason that the revocation file holds; for a card or a key that is lost, broken or stolen use compromised; needed"},
		&ucli.StringFlag{Name: flagMaterial, Usage: "for revoke KEY: the revocation `FILE` of the key for that reason, as its birth wrote it; needed, but a certificate root of a company has none, and the main key that you brought along takes --key-dir; its name and place are neither recorded nor printed"},
		&ucli.StringFlag{Name: flagRemoval, Usage: "for revoke KEY of a company's root, needed there: the removal authorisation `FILE` of the key (its name ends in .removal.jws), as its birth wrote it"},
		&ucli.StringFlag{Name: flagCard, Usage: "the lost day card: the name of its `CARD` file (want/cards/CARD.yaml) or its serial; its signing and authentication subkeys are revoked"},
		&ucli.StringSliceFlag{Name: flagLost, Usage: "end the day-to-day key with this `FINGERPRINT` as lost or stolen (compromised); can be given again"},
		&ucli.StringSliceFlag{Name: flagUnused, Usage: "end the day-to-day key with this `FINGERPRINT`, which you do not use any more (superseded); can be given again"},
		&ucli.StringSliceFlag{Name: flagMine, Usage: "you made the day-to-day key with this `FINGERPRINT`, and only a server has it: add it to your public key; needs --found; can be given again, and the same key can be named with --lost or --unused too"},
		&ucli.StringFlag{Name: flagFound, Usage: "for --mine: the `FILE` with the found keys that ritueel keys publish --find-older --save wrote; it holds public keys only"},
		&ucli.StringFlag{Name: flagKeyDir, Usage: "for the main key that you brought along (the adopted key), and for a card or for day-to-day keys of it: the folder `DIR` of the key files of the adoption, which is only read"},
	}
}

// reasonOfFlag is the reason that --reason gives.
func reasonOfFlag(c *Call) (openpgp.Reason, error) {
	switch c.FlagString(flagReason) {
	case openpgp.Compromised.Text:
		return openpgp.Compromised, nil
	case openpgp.Superseded.Text:
		return openpgp.Superseded, nil
	}
	return openpgp.Reason{}, UsageError{Msg: "revoke needs --reason compromised or --reason superseded"}
}

// runRevoke is revoke. The usage errors come first and read nothing. No text holds an argument or a path: a person
// may give the file where the label belongs.
func runRevoke(ctx context.Context, c *Call) (*Result, error) {
	for _, name := range []string{flagReason, flagMaterial, flagRemoval, flagCard, flagKeyDir} {
		if c.FlagCount(name) > 1 {
			return nil, UsageError{Msg: "--" + name + " is given once"}
		}
	}
	if slices.ContainsFunc(namedKeyFlags, c.FlagSet) {
		return runRevokeKeys(ctx, c)
	}
	if c.FlagSet(flagCard) {
		return runRevokeCard(ctx, c)
	}
	if len(c.Args) != 1 {
		return nil, UsageError{Msg: "revoke takes the label of one key, as ritueel status shows it, or --card CARD"}
	}
	reason, err := reasonOfFlag(c)
	if err != nil {
		return nil, err
	}
	// The main key that the person brought along has its revocations in the key directory of its adoption.
	keyDir := c.FlagSet(flagKeyDir)
	switch {
	case !keyDir:
	case c.FlagSet(flagMaterial):
		return nil, UsageError{Msg: revokeKeyDirMaterial}
	case c.FlagSet(flagRemoval):
		return nil, UsageError{Msg: revokeNoRemoval}
	case c.FlagString(flagKeyDir) == "":
		return nil, UsageError{Msg: revokeKeyDirEmpty}
	case !terminalOf(c).IsTerminal():
		return nil, UsageError{Msg: revokeKeyNoTerminal}
	}
	// The key of a certificate root has no revocation file. Only the bundle says that a key is one, so with --removal alone it is asked below.
	noMaterial := c.FlagString(flagMaterial) == ""
	if noMaterial && !keyDir && c.FlagString(flagRemoval) == "" {
		return nil, UsageError{Msg: revokeNoMaterial}
	}
	dir, err := bundleDir(c)
	if err != nil {
		return nil, err
	}
	var file []byte
	if !noMaterial {
		if file, err = readMaterial(c.FlagString(flagMaterial)); err != nil {
			return nil, Refusal{Reasons: []string{ceremony.ReasonRevocationFile}, Msg: err.Error() + "; nothing was written"}
		}
	}
	w, err := next.OpenToWrite(dir)
	if err != nil {
		return nil, applyError(err)
	}
	defer func() { _ = w.Close() }()
	if err := ceremony.RefuseCloudRevoke(ctx, w, ceremony.NewConsole(c.Env.Stderr, io.Discard), c.Args[0]); err != nil {
		return nil, applyError(err)
	}
	switch company, certificateOnly, err := ceremony.IsCompanyRoot(w.FS); {
	case err != nil:
		return nil, err
	case company && keyDir:
		return nil, UsageError{Msg: revokeKeyDirCompany}
	case certificateOnly && c.FlagSet(flagMaterial):
		return nil, UsageError{Msg: revokeCertificateMaterial}
	case noMaterial && !keyDir && !certificateOnly:
		return nil, UsageError{Msg: revokeNoMaterial}
	case company:
		return revokeCompanyKey(ctx, c, w, reason, file)
	case c.FlagSet(flagRemoval):
		return nil, UsageError{Msg: revokeNoRemoval}
	}
	stdout := c.Env.Stdout
	if c.Global.Output == OutputJSON {
		// With --output json standard output holds the object only.
		stdout = io.Discard
	}
	in := ceremony.RevokeIn{
		Writer: w,
		Env:    ceremony.Env{Now: c.Env.Now, In: c.Env.Stdin, InIsTerminal: c.Env.StdinIsTerminal, Out: ceremony.NewConsole(c.Env.Stderr, stdout)},
		Label:  c.Args[0],
		Reason: reason,
		File:   file,
	}
	if keyDir { // a passphrase is asked for, so the process is protected first
		if ctx, err = c.protect(ctx); err != nil {
			return nil, err
		}
		src, err := prompt.NewSource(terminalOf(c))
		if err != nil {
			return nil, err
		}
		in.KeyDir, in.BundleDir, in.Passphrases, in.PassphrasesAgain = c.FlagString(flagKeyDir), dir, storedRevocationSource{src}, true
	}
	done, err := ceremony.Revoke(ctx, in)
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

// storedRevocationSource asks for the passphrase of revoke KEY --key-dir, which opens the stored revocation and not the key file.
type storedRevocationSource struct{ src *prompt.Source }

// Passphrase asks the person for what p names.
func (s storedRevocationSource) Passphrase(ctx context.Context, p software.Purpose) ([]byte, error) {
	return s.src.StoredRevocationPassphrase(ctx, p, p.Label)
}

// The words of the usage errors of revoke KEY --key-dir, for the main key that the person brought along.
const (
	revokeKeyDirMaterial = "give --key-dir DIR for the main key that you brought along, or --material FILE for a key that was born on a card, and not both"
	revokeKeyDirEmpty    = "--key-dir needs the key directory of the adoption, or a copy of it"
	revokeKeyDirCompany  = "--key-dir is for the main key that a person brought along: leave it out for a root key of a company"
	revokeKeyNoTerminal  = "revoke KEY --key-dir asks for the passphrase of the adoption at a terminal, and standard input is not a terminal: run it at a terminal"
)

// The words of the usage errors of revoke --card.
const (
	revokeBoth         = "revoke takes the label of one key or --card CARD, not both"
	revokeCardMaterial = "--material is for revoke KEY: revoke --card signs the revocation itself and takes no file"
	revokeCardEmpty    = "--card needs the name of a card file or the serial of the card"
	revokeNoTerminal   = "revoke --card shows a plan to confirm and asks for a PIN or a passphrase at a terminal, and standard input is not a terminal: run it at a terminal"
	revokeNeedsKeyDir  = "the subkeys of this card are of the adopted key, which signs with its key file: give --key-dir DIR, the key directory of the adoption"
	revokeNoKeyDir     = "the subkeys of this card are of the published key, which signs on its root card and opens no key file: leave --key-dir out"
)

// runRevokeCard is revoke --card: it judges the card, protects the process, and runs the ceremony, which shows its plan
// and asks for the confirmation.
func runRevokeCard(ctx context.Context, c *Call) (*Result, error) {
	switch {
	case len(c.Args) > 0:
		return nil, UsageError{Msg: revokeBoth}
	case c.FlagSet(flagMaterial):
		return nil, UsageError{Msg: revokeCardMaterial}
	case c.FlagSet(flagRemoval):
		return nil, UsageError{Msg: revokeNoRemoval}
	case c.FlagString(flagCard) == "":
		return nil, UsageError{Msg: revokeCardEmpty}
	}
	reason, err := reasonOfFlag(c)
	if err != nil {
		return nil, err
	}
	terminal := terminalOf(c)
	if !terminal.IsTerminal() {
		return nil, UsageError{Msg: revokeNoTerminal}
	}
	dir, err := bundleDir(c)
	if err != nil {
		return nil, err
	}
	w, err := next.OpenToWrite(dir)
	if err != nil {
		return nil, applyError(err)
	}
	released := false
	defer func() {
		if !released {
			_ = w.Close()
		}
	}()
	// Judged before anything is asked: whether the card can be revoked, and which key signs.
	judged, err := ceremony.JudgeCardRevocation(ctx, w.FS, c.FlagString(flagCard), reason, c.Env.Now())
	if err != nil {
		return nil, applyError(err)
	}
	released = true
	return runSubkeyRevocation(ctx, c, subkeyRevocation{
		writer: w, dir: dir, terminal: terminal, judged: judged,
		in:        ceremony.RunIn{RevokeCard: ceremony.RevokeCardIn{Card: c.FlagString(flagCard), Reason: reason}},
		needsKeys: revokeNeedsKeyDir, noKeys: revokeNoKeyDir,
	})
}

// subkeyRevocation is a judged revocation of day-to-day keys, of a lost card or named one by one, that is ready to run.
type subkeyRevocation struct {
	writer   *fsx.Writer
	dir      string
	terminal prompt.Terminal
	judged   *ceremony.CardRevocation
	// in says what is revoked; the rest of it is filled in here.
	in ceremony.RunIn
	// needsKeys and noKeys are the usage errors of a missing and of a needless --key-dir.
	needsKeys, noKeys string
}

// runSubkeyRevocation protects the process and runs the ceremony, which shows its plan and asks for the confirmation. It
// releases the bundle folder.
func runSubkeyRevocation(ctx context.Context, c *Call, s subkeyRevocation) (*Result, error) {
	w, judged, terminal, dir := s.writer, s.judged, s.terminal, s.dir
	released := false
	defer func() {
		if !released {
			_ = w.Close()
		}
	}()
	keyDir := c.FlagString(flagKeyDir)
	switch {
	case judged.SignsNothing() && c.FlagSet(flagKeyDir):
		return nil, UsageError{Msg: revokeKeysNoSigning}
	case judged.SignsNothing():
	case judged.UnderAdopted() && keyDir == "":
		return nil, UsageError{Msg: s.needsKeys}
	case !judged.UnderAdopted() && c.FlagSet(flagKeyDir):
		return nil, UsageError{Msg: s.noKeys}
	}
	var err error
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
	in := s.in
	in.Writer = w
	in.Env = ceremony.Env{Now: c.Env.Now, In: c.Env.Stdin, InIsTerminal: c.Env.StdinIsTerminal, Out: console}
	switch {
	case judged.SignsNothing(): // nobody is asked for a PIN or a passphrase, and no key is opened
	case judged.UnderAdopted():
		in.KeyDir, in.BundleDir = keyDir, dir
		in.Passphrases, in.PassphrasesAgain = src, true
	default:
		in.RootSign = ceremony.RootSignIn{Prompts: rootSignPrompts{src: src}, Open: c.Env.RootSignOpener}
	}
	done, err := ceremony.Run(ctx, in)
	released = true
	if cerr := w.Close(); cerr != nil && err == nil {
		err = fmt.Errorf("the bundle folder could not be released: %w", cerr)
		if done != nil {
			err = fmt.Errorf("the ceremony %s is recorded, but the bundle folder could not be released: %w", jsonset.EscapeExact(done.Ceremony), cerr)
		}
	}
	if err != nil {
		return nil, applyError(err)
	}
	if _, err := console.Transcript(); errors.Is(err, ceremony.ErrPrintFailed) {
		return nil, fmt.Errorf("the ceremony %s is recorded, but a line of it could not be shown: %w", jsonset.EscapeExact(done.Ceremony), err)
	}
	res := &Result{ExitCode: ExitOK, Ceremony: done.Ceremony, Record: &RecordRef{Path: done.RecordPath, SHA256: done.RecordSHA256}, TrustSequence: done.TrustSequence}
	for _, a := range done.Artifacts {
		res.Artifacts = append(res.Artifacts, ArtifactRef{Path: a.Path, SHA256: a.SHA256})
	}
	for _, step := range done.NextSteps {
		res.NextSteps = append(res.NextSteps, step.Code)
	}
	return res, nil
}

// readMaterial reads the file of --material.
func readMaterial(path string) ([]byte, error) {
	return readStored(path, "the file of --material cannot be read: give the revocation file, a regular file")
}

// readStored reads a file that the birth of a key left with the holder: a regular file, and at most one byte more than a
// signature file may have, so that a longer one is refused by its reader. Its error is words, and holds no name of the
// file.
func readStored(path, words string) ([]byte, error) {
	return readStoredUpTo(path, words, openpgp.MaxSignatureFileBytes)
}

// readStoredUpTo is readStored for a file of another size: it reads at most one byte more than most.
func readStoredUpTo(path, words string, most int64) ([]byte, error) {
	unread := errors.New(words)
	// looked at before it is opened: opening a FIFO would wait for a writer
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
		return nil, unread
	}
	f, err := os.Open(path) //nolint:gosec // the person names the file
	if err != nil {
		return nil, unread
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, most+1))
	if err != nil {
		return nil, unread
	}
	return data, nil
}
