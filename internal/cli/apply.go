package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	ucli "github.com/urfave/cli/v3"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/passfd"
	"ritueel.id/ritueel/internal/prompt"
)

// The flags of apply.
const (
	flagPlanOnly = "plan-only"
	flagKeyDir   = "key-dir"
	flagConfirm  = "confirm"
	flagImport   = "import"
	flagCardPort = "card-port"

	flagRevocationDir    = "revocation-dir"
	flagRecoverySoftware = "recovery-software"
	// flagWith names the card file of the root card that renews a company's root in place of the card of the year; it takes --reason.
	flagWith = "with"
	// flagAllowMissing names a delegation whose intermediate is due and has no new request, which a renewal of a company's
	// root goes on without (record 0007, rule 19). It can be given more than once.
	flagAllowMissing = "allow-missing"
)

// allowMissingNotSaved is the usage error of --allow-missing with a saved plan.
const allowMissingNotSaved = "--allow-missing says which requests the plan that is made goes on without: a saved plan names them already, so leave it out"

// The usage errors of --with and --reason.
const (
	withNotSaved = "--with and --reason say which root card signs the plan that is made: a saved plan names its card already, so leave them out"
	withNeeds    = "--reason says why another card than the card of the year signs: give it with --with"
)

// historyDir is the folder of the ceremony folders in the bundle.
const historyDir = "history"

// nothingToApply is the text of an apply that found no wanted root file: it writes no file and makes
// no plan (Proposed: no page says what apply does with nothing to apply).
const nothingToApply = "nothing to apply\n"

// applySpec is the word apply. This version makes the first apply of a software test root, and the adoption of the key of a
// person (--import FILE, with the passphrases typed at a terminal or given with --passphrase-fd N), and a later ceremony of
// that person's bundle, which binds subkeys under the adopted key (the passphrase of the key file the same way): apply
// --plan-only finds what is wanted and not applied, writes the plan folder (plan.json and the exact
// copies of the wanted files it used) and stops; the plan of the set-up of a card is run at a terminal, with no key directory;
// apply runs the whole ceremony after the confirmation of
// the person (the first eight characters of the plan digest, typed at a terminal) or of a script
// (--confirm and the whole digest); apply PLAN runs a plan that --plan-only made. A later ceremony whose plan has a card
// make a key opens the card (--card-port names its USB port when several are connected), reads its Admin PIN from its sealed file and asks for its
// user PIN at a terminal. The make of an encryption key opens the key file, asks for the passphrase of the backup at a terminal and opens no card.
// The load of an encryption key opens a card and the backup, with no key directory, and asks for the passphrases at a terminal.
// The birth of a company's root is run at a terminal with --revocation-dir and no
// other flag of those above but --confirm: see [companyRunIn]. That of a root in AWS KMS takes --revocation-dir too, and the
// profiles of its two sessions: see [cloudRunIn].
var applySpec = spec{
	name:      "apply",
	usage:     "make the plan of the first apply of a test root, of the adoption of a person's own key, of the subkeys that a later ceremony binds under it, of the set-up of a card, of the making of an encryption key or its load onto a card, of the adoption of a root card, of the making of main keys or a company's root on root cards, or of a company's root in AWS KMS, and stop, or run it (PLAN is a saved plan); a run that uses a card or a backup asks for its secrets at a terminal",
	argsUsage: "--plan-only [--import FILE] [--key-dir DIR] | [--key-dir DIR] [--import FILE] [--confirm DIGEST] [--passphrase-fd N] [--card-port PORT] [--revocation-dir DIR] [--admin-profile NAME] [--ceremony-profile NAME] [PLAN]",
	flags:     applyFlags,
	run:       runApply,
	secrets:   opensSecrets,
}

// applyFlags are the flags of apply.
func applyFlags() []ucli.Flag {
	return []ucli.Flag{
		&ucli.BoolFlag{Name: flagPlanOnly, Usage: "write the plan (history/CEREMONY/plan.json) and stop"},
		&ucli.StringFlag{Name: flagKeyDir, Usage: "the folder `DIR` for the key files, outside the bundle and its work tree; it must exist and not have been used: no folder test-only-keys, no removal authorisation and no key file; for a later ceremony of a personal bundle it is the key directory of the adoption, or a copy of it, and it is only read; a run needs it, except the set-up of a card and the load of an encryption key, which open no key file"},
		&ucli.StringFlag{Name: flagImport, Usage: "the exported secret key `FILE` of the person's own OpenPGP key, for a personal bundle, in the plan and in the run: the plan reads its public facts only and asks for no passphrase; the run reads it again, asks for its passphrase if it is protected, keeps the key in a new encrypted key file, and never changes the file; its name and place are recorded nowhere"},
		&ucli.StringFlag{Name: flagPassphraseFD, Usage: "the descriptor number `N` that gives the passphrases to a script: for an adoption two lines, the passphrase of the exported file (empty when it is not protected) and the new passphrase of the key file, and for a later ceremony one line, the passphrase of the key file, which is also tried on the sealed file of a card that makes a key; it is read once and cannot be asked again; 0 is standard input and needs --confirm; without it the passphrases are typed at a terminal; a run that sets up a card, or makes or loads an encryption key, does not take it"},
		&ucli.StringFlag{Name: flagConfirm, Usage: "confirm the plan from a script: the whole plan `DIGEST`, 64 lower-case hexadecimal digits; without it the person types the first eight characters at a terminal"},
		&ucli.StringFlag{Name: flagCardPort, Usage: "the USB `PORT` of the card, for a run that makes a key on a card, sets one up or loads a key onto it; leave it out when one card is connected; a run that makes a key reads the Admin PIN from the sealed file of the card and asks for the user PIN at a terminal"},
		&ucli.StringFlag{Name: flagRevocationDir, Usage: "the folder `DIR` for the revocation files of new main keys, outside the bundle and its work tree; it must exist and hold no revocation file"},
		&ucli.StringFlag{Name: flagRecoverySoftware, Usage: "the closed `FILE` of a recovery pair in software that the birth of a company's root takes over, when software_recovery_pair of ritueel.yaml names it; its passphrase is asked at the terminal, and the file is only read"},
		&ucli.StringFlag{Name: flagWith, Usage: "the `CARD`, by the name of its card file: for a person's bundle and for a key for software the card of the standby key, whose one visit extends that key; for the yearly renewal of a company's root the card that signs in place of the card of the year, with --reason"},
		&ucli.StringFlag{Name: flagReason, Usage: "for --with a card that is not the card of the year: why, as a few words (at most 200 bytes), which the ceremony record stores; put no secret and no private detail in it"},
		&ucli.StringFlag{Name: flagAdminProfile, Usage: "for the birth of a company's root in AWS KMS, and for a signing key there: the profile `NAME` of your AWS configuration whose session is one of the admin role, which makes the keys; for a signing key the standard places of AWS give the session without it"},
		&ucli.StringFlag{Name: flagCeremonyProfile, Usage: "for the birth and the renewal of a company's root in AWS KMS: the profile `NAME` of your AWS configuration whose session is one of the ceremony role, which checks the keys and signs; without it the standard places of AWS give the session"},
		&ucli.StringSliceFlag{Name: flagAllowMissing, Usage: "go on with a renewal of a company's root without the new request of the service `NAME`, whose intermediate is due; the plan and the ceremony record name it; it can be given more than once"},
	}
}

// runApply is apply. With --plan-only it finds what is wanted, shows the plan in words on standard
// error, writes the plan folder and ends with the name of the ceremony and the
// plan's path and digest. Without it the command runs the ceremony: it makes the plan (or reads PLAN,
// the path of a saved plan inside the bundle), shows it, asks for the confirmation and runs it: package next
// chooses the ceremony. The usage errors come first, in the order of the page: a flag given twice, more than one argument, --plan-only
// with a PLAN, --confirm, --passphrase-fd, --card-port or --revocation-dir with --plan-only, a PLAN that is
// not history/CEREMONY/plan.json. Only the plan says whether --card-port has a place, so an empty one is judged with it. A run with no --key-dir is one too: the set-up of a card and the load of an encryption key need none, so in a
// personal bundle it is judged once the plan is known.
// Every line a person reads goes through one ceremony.Console.
func runApply(ctx context.Context, c *Call) (*Result, error) {
	// A flag that is given twice is a usage error and nothing is read: the library keeps the last value,
	// so the first would be dropped without a word (check request does the same for --delegation).
	names := []string{flagConfirm, flagImport, flagKeyDir, flagPlanOnly, flagPassphraseFD, flagCardPort, flagRevocationDir, flagRecoverySoftware, flagWith, flagReason,
		flagAdminProfile, flagCeremonyProfile}
	for _, name := range names {
		if c.FlagCount(name) > 1 {
			return nil, UsageError{Msg: "--" + name + " is given once"}
		}
	}
	if len(c.Args) > 1 {
		return nil, UsageError{Msg: "apply takes at most one argument, the path of a saved plan"}
	}
	planOnly := c.FlagBool(flagPlanOnly)
	saved := len(c.Args) == 1
	if planOnly && saved {
		return nil, UsageError{Msg: "--plan-only makes a plan; it does not take a saved plan as an argument"}
	}
	if planOnly && c.FlagSet(flagConfirm) {
		return nil, UsageError{Msg: "--plan-only makes a plan and asks for nothing; it does not take --confirm"}
	}
	if planOnly && c.FlagSet(flagPassphraseFD) {
		return nil, UsageError{Msg: "--plan-only makes a plan and asks for no passphrase; it does not take --passphrase-fd"}
	}
	if planOnly && c.FlagSet(flagCardPort) {
		return nil, UsageError{Msg: "--plan-only makes a plan and opens no card; it does not take --card-port"}
	}
	if planOnly && c.FlagSet(flagRevocationDir) {
		return nil, UsageError{Msg: "--plan-only makes a plan and writes no revocation file; it does not take --revocation-dir"}
	}
	if planOnly && c.FlagSet(flagRecoverySoftware) {
		return nil, UsageError{Msg: "--plan-only makes a plan and opens no file of a recovery pair; it does not take --recovery-software"}
	}
	switch {
	case saved && (c.FlagSet(flagWith) || c.FlagSet(flagReason)):
		return nil, UsageError{Msg: withNotSaved}
	case c.FlagSet(flagReason) && !c.FlagSet(flagWith):
		return nil, UsageError{Msg: withNeeds}
	case saved && c.FlagSet(flagAllowMissing):
		return nil, UsageError{Msg: allowMissingNotSaved}
	}
	if saved {
		if _, err := ceremony.CheckPlanPath(c.Args[0]); err != nil {
			return nil, applyError(err)
		}
	}
	dir, err := bundleDir(c)
	if err != nil {
		return nil, err
	}
	if planOnly {
		// A plan reads no secret, but for the exported secret key of --import: protect before the file is read.
		if c.FlagSet(flagImport) {
			if ctx, err = c.protect(ctx); err != nil {
				return nil, err
			}
		}
		return planOnlyIn(ctx, c, dir)
	}
	return runIn(ctx, c, dir)
}

// emptyCardPort is the usage error of --card-port with no port.
const emptyCardPort = "--card-port needs a USB port, as in --card-port 1-2; leave the flag out when one card is connected"

// needsKeyDir is the usage error of a run with no --key-dir that needs one.
const needsKeyDir = "apply needs --key-dir DIR, the folder for the key files; make it first, outside the bundle and its work tree"

// passphraseNotPersonal is the usage error of --passphrase-fd for a plan that adopts no key.
const passphraseNotPersonal = "--passphrase-fd is for an adoption, which asks for passphrases: this plan adopts no key"

// importAlreadyAdopted is the usage error of --import with a personal bundle that holds its adoption: a change signs with the key file that the adoption made.
const importAlreadyAdopted = "--import is for the adoption of a key, and this bundle holds its adopted key already: a later apply opens the key file in --key-dir and takes no exported file"

// importNoEarlierKey is the usage error of --import with the bundle of a person who had no key before (record 0027).
const importNoEarlierKey = "--import is for the adoption of a key, and this bundle adopts none: its main keys are made on the root cards, so leave the flag out"

// importNotHere is the usage error of --import with a personal bundle that adopts no key now.
func importNotHere(k *next.Ceremony) error {
	if k.NoEarlierKey() {
		return UsageError{Msg: importNoEarlierKey}
	}
	return UsageError{Msg: importAlreadyAdopted}
}

// importNotPersonal is the usage error of --import with a bundle that is not personal.
const importNotPersonal = "--import is for a personal bundle, whose key is adopted: this bundle adopts no key"

// nothingText is the text of an apply that found nothing to do in a personal bundle that holds its adoption: the fixed line, and what the wanted files
// ask for that no ceremony was planned for, each with its reason.
func nothingText(found *ceremony.Found) string {
	text := nothingToApply
	for _, l := range found.LeavesOut {
		text += "left out " + jsonset.EscapeExact(l.Object) + ": " + jsonset.Escape(l.Reason) + "\n"
	}
	for _, n := range found.NoKey {
		text += n + "\n"
	}
	for _, n := range found.Notes {
		text += jsonset.Escape(n) + "\n"
	}
	return text
}

// cardSecretsText is the text of an apply that waits for card secrets: the requests and what to do next.
func cardSecretsText(asks []ceremony.CardSecretsAsk, written bool) string {
	var text strings.Builder
	for _, line := range ceremony.CardSecretsWords(asks, written) {
		text.WriteString(line + "\n")
	}
	return text.String()
}

// sayNotes prints what Find says beside a plan, such as the root cards that wait while other work is due. A saved plan is run without Find, so
// found is nil then.
func sayNotes(console *ceremony.Console, found *ceremony.Found) {
	if found == nil {
		return
	}
	for _, n := range found.Notes {
		console.Err("%s", jsonset.Escape(n))
	}
}

// nothingWithNotes is the text of an apply that found nothing to do in a bundle that is not personal: the fixed line, and the notes.
func nothingWithNotes(found *ceremony.Found) string {
	text := nothingToApply
	for _, n := range found.Notes {
		text += jsonset.Escape(n) + "\n"
	}
	return text
}

// terminalOf is the terminal that a person of this run types at.
func terminalOf(c *Call) prompt.Terminal {
	if c.Env.Terminal != nil {
		return c.Env.Terminal
	}
	return prompt.NewTerminal(c.Env.Stdin, c.Env.Stderr)
}

// changeInputs is what the plan of a change needs beside the bundle: the verifiers of the key stores, the same as check request uses.
func changeInputs(c *Call) ceremony.ChangeInputs {
	return ceremony.ChangeInputs{Evidence: evidenceVerifiers(c, nil)}
}

// passphraseInput is where a run that asks for passphrases reads them, judged before anything else is read: the descriptor of --passphrase-fd, which is not
// 0 unless --confirm is given because standard input cannot then be typed at, or a terminal. Each fault is a usage error. One of the two is returned.
func passphraseInput(c *Call) (passfd.Input, prompt.Terminal, error) {
	if c.FlagSet(flagPassphraseFD) {
		value := c.FlagString(flagPassphraseFD)
		if value == "0" && !c.FlagSet(flagConfirm) {
			return nil, nil, UsageError{Msg: "--passphrase-fd 0 reads the passphrases from standard input, which then cannot be typed at: give the confirmation with --confirm DIGEST"}
		}
		input, err := ParsePassphraseFD(c.FlagCount(flagPassphraseFD), value, c.Env)
		if err != nil {
			return nil, nil, err
		}
		return input, nil, nil
	}
	terminal := terminalOf(c)
	if !terminal.IsTerminal() {
		return nil, nil, UsageError{Msg: "this apply asks for passphrases, and standard input is not a terminal: run it at a terminal, or give the passphrases with --passphrase-fd N"}
	}
	return nil, terminal, nil
}

// resultOf is the Result of a ceremony that ended well: the members ceremony, plan, record, artifacts,
// trust_sequence and roots of docs/reference/cli.md, "Machine-readable output". The text of the end line was
// printed by the run, on standard output.
func resultOf(plan *ceremony.PlanOut, done *ceremony.Done) *Result {
	res := &Result{
		ExitCode:      ExitOK,
		Ceremony:      done.Ceremony,
		Plan:          &PlanRef{Path: historyDir + "/" + plan.Name + "/" + files.PlanFile, SHA256: plan.SHA256, Prefix: plan.Prefix},
		Record:        &RecordRef{Path: done.RecordPath, SHA256: done.RecordSHA256},
		TrustSequence: done.TrustSequence,
	}
	for _, a := range done.Artifacts {
		res.Artifacts = append(res.Artifacts, ArtifactRef{Path: a.Path, SHA256: a.SHA256})
	}
	for _, step := range done.NextSteps {
		res.NextSteps = append(res.NextSteps, step.Code)
	}
	for _, r := range done.Roots {
		res.Roots = append(res.Roots, RootRef{Label: r.Label, Store: r.Store, Test: r.Test, X509SPKISHA256: r.X509SPKISHA256, OpenPGPFingerprint: r.OpenPGPFingerprint, NotAfter: r.NotAfter})
	}
	return res
}

// showPlan prints a plan that was written, and returns the result of apply --plan-only.
func showPlan(console *ceremony.Console, plan *ceremony.PlanOut, found *ceremony.Found) (*Result, error) {
	path := historyDir + "/" + plan.Name + "/" + files.PlanFile
	for _, line := range plan.Words() {
		console.Err("%s", line)
	}
	sayNotes(console, found)
	console.Out("plan %s", path)
	console.Out("digest %s", plan.SHA256)
	if _, err := console.Transcript(); err != nil {
		return nil, fmt.Errorf("the plan was written as %s (digest %s), but it could not be shown: %w", jsonset.EscapeExact(path), plan.SHA256, err)
	}
	return &Result{
		ExitCode: ExitOK,
		Ceremony: plan.Name,
		Plan:     &PlanRef{Path: path, SHA256: plan.SHA256, Prefix: plan.Prefix},
	}, nil
}

// applyError is the one place that turns the errors of package ceremony into the errors of this
// package that carry an exit code. It returns exactly one of them, or the error itself for a failure.
func applyError(err error) error {
	var usage *ceremony.UsageError
	var refused *ceremony.RefusedError
	var backend *ceremony.BackendError
	var stopped *ceremony.StoppedError
	switch {
	case errors.As(err, &stopped):
		// A fault after the first write is a failure (exit code 1) whatever its cause is: the cause may
		// be a refusal of the key store, and the line says what is on disk. The cause stays reachable.
		return err
	case errors.As(err, &usage):
		return UsageError{Msg: usage.Msg}
	case errors.As(err, &refused):
		return Refusal{Reasons: refused.Reasons, Msg: refused.Msg}
	case errors.As(err, &backend) && len(backend.Reasons) == 0:
		// A touch that nobody gave and a card with OTP on have no code. As a refusal without one they would end in the
		// words of an internal error, so the person reads the message, and the exit code is that of a failure.
		return err
	case errors.As(err, &backend):
		return BackendRefusal{Reasons: backend.Reasons, Msg: backend.Msg}
	case errors.Is(err, ceremony.ErrNotConfirmed):
		return NotConfirmed{}
	}
	return err
}
