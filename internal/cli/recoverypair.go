package cli

import (
	"context"
	"fmt"
	"path/filepath"

	ucli "github.com/urfave/cli/v3"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/prompt"
)

// The backup recovery pair in software that is made alone (new recovery-pair --out DIR) and the check of its file
// (check recovery-pair FILE --public PUBLIC). Neither uses a bundle.

const (
	// recoveryPairWord is the argument of new and the second word of check that names a pair in software.
	recoveryPairWord = "recovery-pair"
	flagOut          = "out"
	flagPublic       = "public"
)

const (
	pairNoTerminalNew   = "new recovery-pair asks for a new passphrase at a terminal only, and standard input is not a terminal: run it at a terminal"
	pairNoTerminalCheck = "check recovery-pair asks for the passphrase at a terminal only, and standard input is not a terminal: run it at a terminal"
)

var checkRecoveryPairSpec = spec{
	name:      recoveryPairWord,
	usage:     "check that the file of a recovery pair in software opens and is the pair of its public file, and write nothing",
	argsUsage: "FILE --public PUBLIC",
	flags: func() []ucli.Flag {
		return []ucli.Flag{
			&ucli.StringFlag{Name: flagPublic, Usage: "the public file `PUBLIC` of the pair, " + files.SoftwarePublicFile + "; needed"},
		}
	},
	run:     runCheckRecoveryPair,
	secrets: opensSecrets,
}

// pairTerminal is the source of the passphrase of a pair: a terminal, and nothing else.
func pairTerminal(c *Call, noTerminal string) (*prompt.Source, error) {
	terminal := terminalOf(c)
	if !terminal.IsTerminal() {
		return nil, UsageError{Msg: noTerminal}
	}
	return prompt.NewSource(terminal)
}

// runNewRecoveryPair is new recovery-pair. [runNew] calls it when --out is given.
func runNewRecoveryPair(ctx context.Context, c *Call) (*Result, error) {
	switch {
	case c.FlagCount(flagOut) > 1:
		return nil, UsageError{Msg: "--" + flagOut + " is given once"}
	case len(c.Args) != 1 || c.Args[0] != recoveryPairWord:
		return nil, UsageError{Msg: "--" + flagOut + " belongs to new " + recoveryPairWord + " --" + flagOut + " DIR, which takes no other argument"}
	case c.FlagSet(flagTemplate) || c.FlagSet(flagTestRoot) || c.FlagSet(flagCertificateOnly):
		return nil, UsageError{Msg: "new " + recoveryPairWord + " makes no bundle: leave --" + flagTemplate + ", --" + flagTestRoot + " and --" + flagCertificateOnly + " out"}
	case c.FlagSet("dir"):
		return nil, UsageError{Msg: "new " + recoveryPairWord + " uses no bundle: leave --dir out"}
	case c.FlagString(flagOut) == "":
		return nil, UsageError{Msg: "--" + flagOut + " needs a folder"}
	}
	ctx, err := c.protect(ctx)
	if err != nil {
		return nil, err
	}
	src, err := pairTerminal(c, pairNoTerminalNew)
	if err != nil {
		return nil, err
	}
	dir := c.FlagString(flagOut)
	made, err := ceremony.MakeRecoveryPair(ctx, ceremony.MakePairIn{
		Dir: dir,
		Ask: src.PairNewPassphrase,
		Say: func(line string) { _, _ = fmt.Fprintln(c.Env.Stderr, line) },
	})
	if err != nil {
		return nil, applyError(err)
	}
	closed, public := made.Closed.Name, made.Public.Name
	text := fmt.Sprintf("made a backup recovery pair in software and wrote two files into %s\n"+
		"label: %s\n%s  %s\n%s  %s\n"+
		"%s is the closed file: keep it, for example in a password manager. Its passphrase stays on paper, never beside the file.\n"+
		"%s holds the public halves only: it is for the program that closes the backups. Compare the label with the one that program shows.\n"+
		"Check the copy that you keep: ritueel check %s FILE --%s %s\n",
		jsonset.EscapeExact(dir), made.Label, made.Closed.SHA256, closed, made.Public.SHA256, public,
		closed, public, recoveryPairWord, flagPublic, public)
	return pairResult(made.Label, made.Closed, made.Public, text), nil
}

func pairResult(label string, closed, public ceremony.PairFile, text string) *Result {
	return &Result{
		ExitCode:  ExitOK,
		PairLabel: label,
		Checked:   []CheckedFile{{Name: closed.Name, SHA256: closed.SHA256}, {Name: public.Name, SHA256: public.SHA256}},
		Text:      text,
	}
}

func runCheckRecoveryPair(ctx context.Context, c *Call) (*Result, error) {
	switch {
	case c.FlagCount(flagPublic) > 1:
		return nil, UsageError{Msg: "--" + flagPublic + " is given once"}
	case len(c.Args) != 1:
		return nil, UsageError{Msg: "check " + recoveryPairWord + " takes exactly one FILE, the closed file of the pair"}
	case c.FlagString(flagPublic) == "":
		return nil, UsageError{Msg: "check " + recoveryPairWord + " needs --" + flagPublic + " PUBLIC, the public file of the pair"}
	}
	ctx, err := c.protect(ctx)
	if err != nil {
		return nil, err
	}
	src, err := pairTerminal(c, pairNoTerminalCheck)
	if err != nil {
		return nil, err
	}
	in := ceremony.CheckPairIn{Ask: src.PairPassphrase}
	for _, f := range []struct {
		path, reason string
		data         *[]byte
		name         *string
	}{
		{c.FlagString(flagPublic), ceremony.ReasonPairPublic, &in.Public, &in.PublicName},
		{c.Args[0], ceremony.ReasonPairFile, &in.Closed, &in.ClosedName},
	} {
		data, wrong, err := readInput(f.path)
		switch {
		case wrong != "":
			return nil, Refusal{Reasons: []string{f.reason}, Msg: wrong}
		case err != nil:
			return nil, fmt.Errorf("a file of the pair cannot be read: %w", err)
		}
		*f.data, *f.name = data, filepath.Base(f.path)
	}
	got, err := ceremony.CheckRecoveryPair(ctx, in)
	if err != nil {
		return nil, applyError(err)
	}
	closed, public := jsonset.EscapeExact(got.Closed.Name), jsonset.EscapeExact(got.Public.Name)
	text := fmt.Sprintf("%s opens, and is the pair of %s\nlabel: %s\n%s  %s\n%s  %s\n",
		closed, public, got.Label, got.Closed.SHA256, closed, got.Public.SHA256, public)
	return pairResult(got.Label, got.Closed, got.Public, text), nil
}
