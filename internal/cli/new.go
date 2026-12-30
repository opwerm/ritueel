package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	ucli "github.com/urfave/cli/v3"

	"ritueel.id/ritueel/internal/bundle"
	"ritueel.id/ritueel/internal/jsonset"
)

// The flags of new.
const (
	// flagTestRoot marks the roots of the new bundle as test roots.
	flagTestRoot = "test-root"
	// flagTemplate names the family of starter files.
	flagTemplate = "template"
	// flagNoEarlierKey is for a person who has no OpenPGP key yet.
	flagNoEarlierKey = "no-earlier-key"
	// flagCertificateOnly is for a company whose root is a certificate root only.
	flagCertificateOnly = "certificate-only"
)

// proposedTemplates are the names of templates that the page proposes and that are not built.
var proposedTemplates = []string{"two-cards", "cloud", "file"}

// newSpec is the word new: it makes the folder of a bundle and the starter wanted files, and touches no card
// and no key (record 0005, rule 20). With --out it makes a recovery pair in software instead (recoverypair.go).
var newSpec = spec{
	name:      "new",
	usage:     "make a bundle folder with starter wanted files, with no key and no card; or make a recovery pair in software",
	argsUsage: "[--template personal [--no-earlier-key] | --template software | --certificate-only] [--test-root] DIR | recovery-pair --out DIR",
	flags:     newFlags,
	run:       runNew,
	secrets:   opensSecrets, // for a recovery pair only; a bundle is made with no secret
}

func newFlags() []ucli.Flag {
	return []ucli.Flag{
		&ucli.StringFlag{Name: flagTemplate, Usage: "make the starter files of a `NAME`: personal is a bundle of a person, who adopts their own OpenPGP key; software is the bundle of a GPG key that signs the releases of a project or a company; without it the starter is a company bundle"},
		&ucli.BoolFlag{Name: flagTestRoot, Usage: "mark the roots of the new bundle as test roots (TEST ONLY) and let the policy allow the software store; with --template personal it makes a bundle for a test key, set at birth"},
		&ucli.BoolFlag{Name: flagNoEarlierKey, Usage: "with --template personal, for a person who has no OpenPGP key yet: the starter asks for two new main keys on two root cards"},
		&ucli.BoolFlag{Name: flagCertificateOnly, Usage: "for a company whose root is a certificate root, with no GPG release key: the starter has no release address and no OpenPGP root"},
		&ucli.StringFlag{Name: flagOut, Usage: "with the argument " + recoveryPairWord + ": make a backup recovery pair in software and write its two files into the folder `DIR`, which must exist outside a bundle"},
	}
}

// runNew makes the folder DIR, which must not exist, and the starter wanted files in it (bundle.Create). DIR is
// the argument; the global --dir is not also given. It makes no key, reads no card and writes nowhere but
// into the new folder. A fault is exit code 1 and never a refusal: a bad DIR is a failure of the command and
// not a verdict of a check; so is a DIR that has a folder above it with a ritueel.yaml, because a bundle is not
// made inside a bundle (exit code 1, nothing written). After the first error nothing more is written, nothing is deleted, and the
// person is told which folder to remove.
func runNew(ctx context.Context, c *Call) (*Result, error) {
	if c.FlagSet(flagOut) {
		return runNewRecoveryPair(ctx, c)
	}
	if len(c.Args) == 1 && c.Args[0] == recoveryPairWord {
		return nil, UsageError{Msg: "new " + recoveryPairWord + " needs --" + flagOut + " DIR, the folder for the two files; for a bundle folder of that name, write ./" + recoveryPairWord}
	}
	// A flag that is given twice is a usage error and nothing is read: the library keeps the last value, so the
	// first would be dropped without a word (apply does the same).
	for _, name := range []string{flagTemplate, flagTestRoot, flagNoEarlierKey, flagCertificateOnly} {
		if c.FlagCount(name) > 1 {
			return nil, UsageError{Msg: "--" + name + " is given once"}
		}
	}
	if len(c.Args) != 1 {
		return nil, UsageError{Msg: "new takes exactly one argument, the folder DIR of the new bundle"}
	}
	if c.FlagSet("dir") {
		return nil, UsageError{Msg: "the folder is the argument of new; do not also give --dir"}
	}
	opt := bundle.StarterOptions{TestRoot: c.FlagBool(flagTestRoot), NoEarlierKey: c.FlagBool(flagNoEarlierKey), CertificateOnly: c.FlagBool(flagCertificateOnly)}
	if opt.CertificateOnly && c.FlagSet(flagTemplate) {
		return nil, UsageError{Msg: "--" + flagCertificateOnly + " is for the bundle of a company: leave --" + flagTemplate + " out"}
	}
	if opt.NoEarlierKey && c.FlagString(flagTemplate) != bundle.TemplatePersonal {
		return nil, UsageError{Msg: "--" + flagNoEarlierKey + " is for the bundle of a person: give --" + flagTemplate + " " + bundle.TemplatePersonal + " with it"}
	}
	if c.FlagSet(flagTemplate) {
		switch name := c.FlagString(flagTemplate); {
		case name == bundle.TemplatePersonal:
			opt.Template, opt.Now = name, c.Env.Now()
		case name == bundle.TemplateSoftware:
			opt.Template = name
		case slices.Contains(proposedTemplates, name):
			return nil, UsageError{Msg: "the template " + name + " is proposed and not built; the templates built are " + bundle.TemplatePersonal + " and " + bundle.TemplateSoftware}
		default:
			return nil, UsageError{Msg: "the template is " + bundle.TemplatePersonal + " or " + bundle.TemplateSoftware + "; no other template is built"}
		}
	}
	dir := c.Args[0]
	files, err := bundle.Create(dir, opt)
	if err != nil {
		var ce *bundle.CreateError
		if errors.As(err, &ce) && ce.Made {
			return nil, fmt.Errorf("%w; the folder %s is left as it is; remove it and run new again", err, jsonset.EscapeExact(dir))
		}
		return nil, err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "made the bundle %s\n", jsonset.EscapeExact(dir))
	for _, f := range files {
		fmt.Fprintf(&b, "%s  %s\n", f.SHA256, jsonset.EscapeExact(f.Path))
	}
	switch {
	case opt.Template == bundle.TemplateSoftware:
		b.WriteString("no key was made and no card was touched; before apply, edit name and release_address in ritueel.yaml, write that address in want/roots/openpgp.yaml, and write a card file for each of your two root cards, as the comments there say\n")
	case opt.NoEarlierKey:
		b.WriteString("no key was made and no card was touched; before apply, edit person in ritueel.yaml, write your address in want/roots/openpgp.yaml, and write a card file for each of your two root cards, as the comments there say\n")
	case opt.Template == bundle.TemplatePersonal:
		b.WriteString("no key was made and no card was touched; edit person in ritueel.yaml, and write the fingerprint of your key and the day it expires in want/roots/openpgp.yaml, before apply: apply refuses the placeholder fingerprint\n")
	case opt.CertificateOnly:
		b.WriteString("no key was made and no card was touched; edit name in ritueel.yaml, and write the card files want/cards/root-a.yaml and want/cards/root-b.yaml, as the comment there says\n")
	default:
		b.WriteString("no key was made and no card was touched; edit name and release_address in ritueel.yaml before the first apply\n")
	}
	switch {
	case opt.TestRoot && opt.Template == bundle.TemplateSoftware:
		b.WriteString("this is a test bundle: its keys are marked TEST ONLY, and they go on rehearsal cards only\n")
	case opt.TestRoot && opt.NoEarlierKey:
		b.WriteString("this is a test bundle: its keys are marked TEST ONLY, and they and their subkeys go on rehearsal cards only\n")
	case opt.TestRoot && opt.Template == bundle.TemplatePersonal:
		b.WriteString("this is a test bundle: its key is marked TEST ONLY, and its subkeys go on a rehearsal card only\n")
	case opt.TestRoot:
		b.WriteString("this is a test bundle: its roots are marked TEST ONLY\n")
	}
	return &Result{ExitCode: ExitOK, Text: b.String()}, nil
}
