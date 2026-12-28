package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"

	ucli "github.com/urfave/cli/v3"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/passfd"
	"ritueel.id/ritueel/internal/prompt"
	"ritueel.id/ritueel/internal/wanted"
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
)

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
// other flag of those above but --confirm: see [companyRunIn].
var applySpec = spec{
	name:      "apply",
	usage:     "make the plan of the first apply of a test root, of the adoption of a person's own key, of the subkeys that a later ceremony binds under it, of the set-up of a card, of the making of an encryption key or its load onto a card, of the adoption of a root card, or of the making of main keys or a company's root on root cards, and stop, or run it (PLAN is a saved plan); a run that uses a card or a backup asks for its secrets at a terminal",
	argsUsage: "--plan-only [--import FILE] [--key-dir DIR] | [--key-dir DIR] [--import FILE] [--confirm DIGEST] [--passphrase-fd N] [--card-port PORT] [--revocation-dir DIR] [PLAN]",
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
		&ucli.StringFlag{Name: flagWith, Usage: "the `CARD`, by the name of its card file: for a person's bundle the card of the standby key, whose one visit extends that key; for the yearly renewal of a company's root the card that signs in place of the card of the year, with --reason"},
		&ucli.StringFlag{Name: flagReason, Usage: "for --with a card that is not the card of the year: why, as a few words (at most 200 bytes), which the ceremony record stores; put no secret and no private detail in it"},
	}
}

// runApply is apply. With --plan-only it finds what is wanted, shows the plan in words on standard
// error, writes the plan folder through ceremony.Folder and ends with the name of the ceremony and the
// plan's path and digest. Without it the command runs the ceremony: it makes the plan (or reads PLAN,
// the path of a saved plan inside the bundle), shows it, asks for the confirmation and calls
// ceremony.Run. The usage errors come first, in the order of the page: a flag given twice, more than one argument, --plan-only
// with a PLAN, --confirm, --passphrase-fd, --card-port or --revocation-dir with --plan-only, a PLAN that is
// not history/CEREMONY/plan.json. Only the plan says whether --card-port has a place, so an empty one is judged with it. A run with no --key-dir is one too: the set-up of a card and the load of an encryption key need none, so in a
// personal bundle it is judged once the plan is known.
// Every line a person reads goes through one ceremony.Console.
func runApply(ctx context.Context, c *Call) (*Result, error) {
	// A flag that is given twice is a usage error and nothing is read: the library keeps the last value,
	// so the first would be dropped without a word (check request does the same for --delegation).
	names := []string{flagConfirm, flagImport, flagKeyDir, flagPlanOnly, flagPassphraseFD, flagCardPort, flagRevocationDir, flagRecoverySoftware, flagWith, flagReason}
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
	return runIn(ctx, c, dir, saved)
}

// runIn is apply and apply PLAN on the bundle folder dir. The folder is opened once, with one writer:
// its FS is what Find and the saved plan are read from, and the writer writes the ceremony into it, so
// that what was judged and what is written are one folder. The key directory is judged against the path
// text of the bundle, not the opened folder; holding it to the folder by identity is a later change. The
// writer is released after the run, and on every path out.
func runIn(ctx context.Context, c *Call, dir string, saved bool) (*Result, error) {
	noKeyDir := c.FlagString(flagKeyDir) == ""
	w, err := fsx.Open(dir)
	if err != nil {
		if noKeyDir && errors.Is(err, fs.ErrNotExist) {
			return nil, UsageError{Msg: needsKeyDir}
		}
		return nil, err
	}
	released := false
	defer func() {
		if !released {
			// The error path: the run's own error is the one to report, and a stopped writer says the same.
			_ = w.Close()
		}
	}()
	stdout := c.Env.Stdout
	if c.Global.Output == OutputJSON {
		// With --output json standard output holds the object only.
		stdout = io.Discard
	}
	console := ceremony.NewConsole(c.Env.Stderr, stdout)
	env := ceremony.Env{Now: c.Env.Now, In: c.Env.Stdin, InIsTerminal: c.Env.StdinIsTerminal, Out: console}
	in := ceremony.RunIn{Writer: w, Env: env, Saved: saved, KeyDir: c.FlagString(flagKeyDir), BundleDir: dir}
	if c.FlagSet(flagConfirm) {
		in.Confirm = ceremony.Confirm{Flag: true, Digest: c.FlagString(flagConfirm)}
	}
	// A card is set up or loaded in a personal bundle only. A folder that is no bundle, or a bundle that is not personal, lacks the flag before anything else is
	// judged. A ritueel.yaml that cannot be read or is refused is said as what it is.
	if noKeyDir {
		settings, err := wanted.LoadSettings(w.FS)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return nil, UsageError{Msg: needsKeyDir}
		case err != nil:
			return nil, fmt.Errorf("a wanted file is refused, and nothing was written: %w", err)
		case !settings.Personal && len(settings.RootKeys()) == 0: // root_keys: the keys are born on cards
			return nil, UsageError{Msg: needsKeyDir}
		}
	}
	var found *ceremony.Found
	if saved {
		if in.Plan, err = ceremony.ReadSavedPlan(w.FS, c.Args[0]); err != nil {
			return nil, applyError(err)
		}
	} else if found, err = ceremony.Find(ctx, findInput(c, w)); err != nil {
		return nil, applyError(err)
	}
	// A company's birth on root cards: first the requests for card secrets are written.
	if asks := found.CardSecretsAsks(); len(asks) > 0 {
		if err := ceremony.WriteCardSecretsRequests(w, asks); err != nil {
			return nil, err
		}
		return &Result{ExitCode: ExitOK, Text: cardSecretsText(asks, true)}, nil
	}
	company := (saved && in.Plan.BearsCompanyBirth()) || (!saved && found.BearsCompanyBirth())
	renewsCompany := (saved && in.Plan.RenewsCompany()) || (!saved && found.RenewsCompany())
	bears := (saved && in.Plan.BearsMainKeys()) || (!saved && found.BearsMainKeys())
	// a company's birth judges its flags itself: [companyRunIn]
	if !bears && !company && c.FlagSet(flagCardPort) && c.FlagString(flagCardPort) == "" {
		return nil, UsageError{Msg: emptyCardPort}
	}
	adopts := (saved && in.Plan.Adopts()) || (!saved && found.Adopts())
	changes := (saved && in.Plan.ChangesKey()) || (!saved && found.Adopted())
	makes := (saved && in.Plan.MakesKeys()) || (!saved && found.MakesKeys())
	setsUp := (saved && in.Plan.SetsUp()) || (!saved && found.SetsUp())
	loads := (saved && in.Plan.Loads()) || (!saved && found.LoadsCard())
	adoptsCard := (saved && in.Plan.AdoptsCard()) || (!saved && found.AdoptsCard())
	answers := (saved && in.Plan.AnswersCardSecrets()) || (!saved && found.AnswersCardSecrets())
	// Only the set-up of a card, the load of an encryption key, the adoption of a root card and an answer for its secrets open no key file, so
	// only the plan says whether the folder is needed.
	// The published key is on a root card: no plan that it signs opens a key file.
	onCard := (saved && in.Plan.SignsOnRootCard()) || (!saved && found.UnderPublished())
	// whether a birth reads a key file only its plan says: [birthRunIn] judges that
	// a company whose root is made has nothing to apply, and that needs no folder
	if !setsUp && !loads && !adoptsCard && !answers && !onCard && !bears && !company && !renewsCompany && !found.CompanyRootMade() && noKeyDir {
		return nil, UsageError{Msg: needsKeyDir}
	}
	if !makes && !setsUp && !loads && !adoptsCard && !bears && !company && c.FlagSet(flagCardPort) {
		return nil, UsageError{Msg: "--card-port names the port of a card that makes a key, and this apply makes no key on a card: leave the flag out"}
	}
	if !bears && !company && c.FlagSet(flagRevocationDir) {
		return nil, UsageError{Msg: notABirthRevoke}
	}
	if !company && c.FlagSet(flagRecoverySoftware) {
		return nil, UsageError{Msg: noRecoveryFileHere}
	}
	// Every run from here on can ask for a passphrase or a PIN, open a card or read an exported key: protect first.
	// The one that does not is a run that finds nothing to apply.
	if saved || !found.Nothing() || bears || company || renewsCompany || answers || adoptsCard || loads || setsUp || adopts {
		if ctx, err = c.protect(ctx); err != nil {
			return nil, err
		}
	}
	switch {
	case renewsCompany:
		if err := companyRenewRunIn(c, &in); err != nil {
			return nil, err
		}
		if !saved {
			if in.Plan, err = ceremony.MakeCompanyRenewalPlan(found, env); err != nil {
				return nil, applyError(err)
			}
			in.Wanted = found.Wanted
		}
	case company:
		if !saved {
			if in.Plan, err = ceremony.MakeCompanyPlan(found, env); err != nil {
				return nil, applyError(err)
			}
			in.Wanted = found.Wanted
		}
		if err := companyRunIn(c, &in, in.Plan.CompanyBirth); err != nil {
			return nil, err
		}
	case bears:
		plan := in.Plan
		if !saved {
			if plan, err = ceremony.MakeMainKeyPlan(found, env); err != nil {
				return nil, applyError(err)
			}
			in.Plan, in.Wanted = plan, found.Wanted
		}
		if err := birthRunIn(c, &in, plan.MainKeyBirth, dir); err != nil {
			return nil, err
		}
	case answers && c.FlagSet(flagImport):
		return nil, UsageError{Msg: importAlreadyAdopted}
	case answers:
		in.KeyDir, in.BundleDir = "", ""
		if err := cardAnswerRunIn(c, &in); err != nil {
			return nil, err
		}
		if !saved {
			if in.Plan, err = ceremony.MakeCardAnswerPlan(found, env); err != nil {
				return nil, applyError(err)
			}
			in.Wanted = found.Wanted
		}
	case adoptsCard && c.FlagSet(flagImport):
		return nil, UsageError{Msg: importAlreadyAdopted}
	case adoptsCard:
		in.KeyDir, in.BundleDir = "", ""
		if err := rootCardRunIn(c, &in); err != nil {
			return nil, err
		}
		if !saved {
			if in.Plan, err = ceremony.MakeRootCardPlan(found, env); err != nil {
				return nil, applyError(err)
			}
			in.Wanted = found.Wanted
		}
	case loads && c.FlagSet(flagImport):
		return nil, UsageError{Msg: importAlreadyAdopted}
	case loads:
		in.KeyDir, in.BundleDir = "", ""
		if err := loadRunIn(c, &in); err != nil {
			return nil, err
		}
		if !saved {
			if in.Plan, err = ceremony.MakeLoadPlan(found, env); err != nil {
				return nil, applyError(err)
			}
			in.Wanted = found.Wanted
		}
	case setsUp && c.FlagSet(flagImport):
		return nil, UsageError{Msg: importAlreadyAdopted}
	case setsUp:
		in.KeyDir, in.BundleDir = "", ""
		if err := setupRunIn(c, &in, console); err != nil {
			return nil, err
		}
		if !saved {
			if in.Plan, err = ceremony.MakeSetupPlan(found, env); err != nil {
				return nil, applyError(err)
			}
			in.Wanted = found.Wanted
		}
		// the plan says whether the card is one of the published key, and so which passphrase to advise
		if in.Plan != nil && in.Plan.CardSetup != nil {
			in.Setup.Prompts = setupPromptsFor(in.Setup.Prompts, in.Plan.CardSetup)
		}
	case adopts:
		clean, err := adoptionRunIn(c, dir, found, &in, env)
		if err != nil {
			return nil, applyError(err)
		}
		defer clean()
	case changes && c.FlagSet(flagImport):
		return nil, UsageError{Msg: importAlreadyAdopted}
	case changes && !saved && found.Nothing():
		return &Result{ExitCode: ExitOK, Text: nothingText(found)}, nil
	case changes && onCard:
		// no key file and no passphrase of one: the root card signs, and the bundle is the folder of w
		in.KeyDir, in.BundleDir = "", ""
		in.Change = changeInputs(c)
		if !saved {
			if in.Plan, err = changePlan(ctx, found, in.Change, env); err != nil {
				return nil, applyError(err)
			}
			if in.Wanted = found.Wanted; found.Renews() {
				in.Wanted = found.RenewalWanted()
			}
		}
		// any other such plan is refused by the run before anything is asked
		if in.Plan.Binds() || in.Plan.MakesEncryptionKey() || in.Plan.Renews() {
			if err := rootChangeRunIn(c, &in, console, makes); err != nil {
				return nil, applyError(err)
			}
		}
	case changes:
		clean, err := changeRunIn(ctx, c, found, &in, env, makes)
		if err != nil {
			return nil, applyError(err)
		}
		defer clean()
	default:
		if c.FlagSet(flagImport) {
			return nil, UsageError{Msg: importNotPersonal}
		}
		if c.FlagSet(flagPassphraseFD) {
			return nil, UsageError{Msg: passphraseNotPersonal}
		}
		if !saved {
			if found.Nothing() {
				return &Result{ExitCode: ExitOK, Text: nothingWithNotes(found)}, nil
			}
			if in.Plan, err = ceremony.MakePlan(found, env); err != nil {
				return nil, applyError(err)
			}
			in.Wanted = found.Wanted
		}
	}
	// before Run, which shows the plan and asks for its confirmation
	sayNotes(console, found)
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
	return resultOf(in.Plan, done), nil
}

// emptyCardPort is the usage error of --card-port with no port.
const emptyCardPort = "--card-port needs a USB port, as in --card-port 1-2; leave the flag out when one card is connected"

// needsKeyDir is the usage error of a run with no --key-dir that needs one.
const needsKeyDir = "apply needs --key-dir DIR, the folder for the key files; make it first, outside the bundle and its work tree"

// passphraseNotPersonal is the usage error of --passphrase-fd for a plan that adopts no key.
const passphraseNotPersonal = "--passphrase-fd is for an adoption, which asks for passphrases: this plan adopts no key"

// importAlreadyAdopted is the usage error of --import with a personal bundle that holds its adoption: a change signs with the key file that the adoption made.
const importAlreadyAdopted = "--import is for the adoption of a key, and this bundle holds its adopted key already: a later apply opens the key file in --key-dir and takes no exported file"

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

// changeRunIn fills the RunIn of a change of the adopted key: the verifiers of the key stores, the plan of a direct apply, and the source of the one
// passphrase that the run asks for, the one of the key file of the adopted key. For a plan with births (makes) it gives the run the way to open the card and to
// ask for its user PIN ([cardInputs]). The function that it returns closes the descriptor of --passphrase-fd; the caller calls it on every path out.
func changeRunIn(ctx context.Context, c *Call, found *ceremony.Found, in *ceremony.RunIn, env ceremony.Env, makes bool) (func(), error) {
	// The make of an encryption key asks for the passphrase of its backup at a terminal, so it is judged before anything is read.
	encrypts := (found == nil && in.Plan.MakesEncryptionKey()) || found.MakesEncryptionKey()
	switch {
	case encrypts && c.FlagSet(flagPassphraseFD):
		return nil, UsageError{Msg: makeNoDescriptor}
	case encrypts && !terminalOf(c).IsTerminal():
		return nil, UsageError{Msg: makeNoTerminal}
	}
	var pins *prompt.Source
	if makes {
		var err error
		if pins, err = cardInputs(c, in, env.Out); err != nil {
			return nil, err
		}
	}
	input, terminal, err := passphraseInput(c)
	if err != nil {
		return nil, err
	}
	clean := func() {
		if input != nil {
			_ = input.Close()
		}
	}
	in.Change = changeInputs(c)
	if found != nil {
		plan, err := changePlan(ctx, found, in.Change, env)
		if err != nil {
			clean()
			return nil, err
		}
		in.Plan, in.Wanted = plan, found.Wanted
	}
	if input != nil {
		in.Passphrases, in.PassphrasesAgain = passfd.ForOpening(input), false
		return clean, nil
	}
	src := pins
	if src == nil {
		if src, err = prompt.NewSource(terminal); err != nil {
			return nil, err
		}
	}
	in.Passphrases, in.PassphrasesAgain = src, true
	if encrypts {
		in.Encryption = ceremony.EncryptionIn{Prompts: backupPrompts{src: src}}
	}
	return clean, nil
}

// changePlan is the plan of a change of the adopted key: of the make of an encryption key, or of the subkeys that are bound.
func changePlan(ctx context.Context, found *ceremony.Found, in ceremony.ChangeInputs, env ceremony.Env) (*ceremony.PlanOut, error) {
	if found.Renews() {
		return ceremony.MakeRenewalPlan(found, env)
	}
	if found.MakesEncryptionKey() {
		return ceremony.MakeEncryptionPlan(found, env)
	}
	return ceremony.MakeBindingPlan(ctx, found, in, env)
}

// cardInputs gives the RunIn of a run that makes keys on a card the way to open the card, to ask for its user PIN and to ask for the passphrase of its
// sealed file, and returns the source at the terminal that asks. It judges, before anything is asked, that this program can reach a card (a failure),
// and that the user PIN can be typed at a terminal: standard input is not taken by --passphrase-fd 0 and is a terminal (usage errors).
func cardInputs(c *Call, in *ceremony.RunIn, console *ceremony.Console) (*prompt.Source, error) {
	if c.Env.CardPorts == nil || c.Env.CardOpener == nil {
		return nil, errors.New("this program cannot reach a smart card, and this apply makes a key on a card; nothing was written")
	}
	if c.FlagSet(flagPassphraseFD) && c.FlagString(flagPassphraseFD) == "0" {
		return nil, UsageError{Msg: "this apply makes a key on a card, whose user PIN is typed at a terminal, and --passphrase-fd 0 takes standard input: give the passphrase with another descriptor N"}
	}
	terminal := terminalOf(c)
	if !terminal.IsTerminal() {
		return nil, UsageError{Msg: "this apply makes a key on a card, whose user PIN is only typed at a terminal, and standard input is not a terminal: run it at a terminal"}
	}
	src, err := prompt.NewSource(terminal)
	if err != nil {
		return nil, err
	}
	in.OpenCard = cardOpening(c.FlagString(flagCardPort), c.Env.CardPorts, c.Env.CardOpener, plannedCard(in))
	in.CardUserPIN = cardUserPIN(src, console)
	in.SealedPassphrase = setupPrompts{src: src, console: console}.SealedPassphrase
	return src, nil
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

// adoptionRunIn fills the RunIn of an adoption and judges, before anything of the exported file is read, everything about the
// command line and the input that can be judged: --import is given (the file is read again for the run, as it was for the plan),
// the passphrases have a source (the descriptor of --passphrase-fd, which is not 0 unless --confirm is given because standard
// input cannot then be typed at, or a terminal), and each is a usage error. Then it reads the exported file once, whole, into
// the buffer of the RunIn; for a direct apply it makes the plan from it. The clean function that it returns clears the buffer
// and closes the descriptor; the caller calls it on every path out.
func adoptionRunIn(c *Call, dir string, found *ceremony.Found, in *ceremony.RunIn, env ceremony.Env) (func(), error) {
	if !c.FlagSet(flagImport) {
		return nil, UsageError{Msg: "this plan adopts a key: apply needs --import FILE, the secret key that your own OpenPGP program exported, the same file that the plan was made from"}
	}
	input, terminal, err := passphraseInput(c)
	if err != nil {
		return nil, err
	}
	clean := func() {
		clear(in.Export)
		if input != nil {
			_ = input.Close()
		}
	}
	data, err := ceremony.ReadExportFile(c.FlagString(flagImport), dir)
	if err != nil {
		clean()
		var refused *ceremony.RefusedError
		if errors.As(err, &refused) {
			return nil, applyError(err)
		}
		return nil, fmt.Errorf("--import: %w", err)
	}
	in.Export = data
	if found != nil {
		plan, err := ceremony.MakeAdoptionPlan(found, data, env)
		if err != nil {
			clean()
			return nil, applyError(err)
		}
		in.Plan, in.Wanted = plan, found.Wanted
	}
	if input != nil {
		in.Passphrases, in.PassphrasesAgain = passfd.ForAdoption(input, in.Plan.Adoption.SecretProtected), false
		return clean, nil
	}
	src, err := prompt.NewSource(terminal)
	if err != nil {
		clean()
		return nil, applyError(err)
	}
	in.Passphrases, in.PassphrasesAgain = src, true
	return clean, nil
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

// planOnlyIn is apply --plan-only on the bundle folder dir. The folder is opened once, with one
// writer: its FS is what Find reads, and the writer writes the plan folder into it, so that what was
// judged and what is written are one folder even when a parent of dir is swapped between two opens.
// The key directory is checked against the same path of the folder that this open used. The writer is
// released before the plan is shown, and on every path out.
func planOnlyIn(ctx context.Context, c *Call, dir string) (*Result, error) {
	w, err := fsx.Open(dir)
	if err != nil {
		return nil, err
	}
	released := false
	defer func() {
		if !released {
			// Nothing was written on a path that gets here, so a failed close loses nothing.
			_ = w.Close()
		}
	}()
	found, err := ceremony.Find(ctx, findInput(c, w))
	if err != nil {
		return nil, applyError(err)
	}
	if found.RenewsCompany() {
		switch {
		case c.FlagSet(flagKeyDir):
			return nil, UsageError{Msg: renewKeyDir}
		case c.FlagSet(flagImport):
			return nil, UsageError{Msg: companyImport}
		}
		res, err := companyRenewPlanOnly(c, w, found)
		released = true
		if cerr := w.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("the bundle folder could not be released: %w", cerr)
		}
		return res, err
	}
	if found.Renews() && !c.FlagSet(flagImport) {
		res, err := renewalPlanOnly(c, w, found)
		released = true
		if cerr := w.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("the bundle folder could not be released: %w", cerr)
		}
		return res, err
	}
	if asks := found.CardSecretsAsks(); len(asks) > 0 {
		return &Result{ExitCode: ExitOK, Text: cardSecretsText(asks, false)}, nil // --plan-only writes nothing here
	}
	switch {
	case found.Adopts() && !c.FlagSet(flagImport):
		return nil, UsageError{Msg: "this bundle adopts a key: apply --plan-only needs --import FILE, the secret key that your own OpenPGP program exported (the plan reads its public facts only and asks for no passphrase)"}
	case found.Adopted() && c.FlagSet(flagImport):
		return nil, UsageError{Msg: importAlreadyAdopted}
	case !found.Adopts() && c.FlagSet(flagImport):
		return nil, UsageError{Msg: importNotPersonal}
	case found.Adopted() && found.Nothing():
		return &Result{ExitCode: ExitOK, Text: nothingText(found)}, nil
	case found.Nothing():
		return &Result{ExitCode: ExitOK, Text: nothingWithNotes(found)}, nil
	}
	// the plan of a company's birth is refused a key directory as its run is
	if c.FlagSet(flagKeyDir) && found.BearsCompanyBirth() {
		return nil, UsageError{Msg: companyKeyDir}
	}
	if c.FlagSet(flagKeyDir) && !found.BearsCompanyBirth() && !found.SetsUp() && !found.LoadsCard() && !found.AdoptsCard() && !found.AnswersCardSecrets() && !found.UnderPublished() {
		// The key directory is judged against the path text of the bundle, not the opened folder; holding it to the folder by identity comes with the part that makes keys.
		check := ceremony.CheckKeyDir
		switch {
		case found.Adopts():
			check = ceremony.CheckAdoptionKeyDir
		case found.Adopted():
			// a change opens the key file that stands there, and makes none
			check = func(keyDir, bundleDir string) error {
				return ceremony.CheckChangeKeyDir(keyDir, bundleDir, found.Key.Label)
			}
		}
		if err := check(c.FlagString(flagKeyDir), dir); err != nil {
			return nil, applyError(err)
		}
	}
	stdout := c.Env.Stdout
	if c.Global.Output == OutputJSON {
		// With --output json standard output holds the object only.
		stdout = io.Discard
	}
	console := ceremony.NewConsole(c.Env.Stderr, stdout)
	env := ceremony.Env{Now: c.Env.Now, In: c.Env.Stdin, Out: console}
	var plan *ceremony.PlanOut
	switch {
	case found.Adopts():
		plan, err = makeAdoptionPlan(found, c.FlagString(flagImport), dir, env)
	case found.SetsUp():
		plan, err = ceremony.MakeSetupPlan(found, env)
	case found.LoadsCard():
		plan, err = ceremony.MakeLoadPlan(found, env)
	case found.AdoptsCard():
		plan, err = ceremony.MakeRootCardPlan(found, env)
	case found.AnswersCardSecrets():
		plan, err = ceremony.MakeCardAnswerPlan(found, env)
	case found.BearsMainKeys():
		plan, err = ceremony.MakeMainKeyPlan(found, env)
	case found.BearsCompanyBirth():
		plan, err = ceremony.MakeCompanyPlan(found, env)
	case found.Adopted():
		plan, err = changePlan(ctx, found, changeInputs(c), env)
	default:
		plan, err = ceremony.MakePlan(found, env)
	}
	if err != nil {
		return nil, applyError(err)
	}
	err = writePlan(w, plan, found.Wanted)
	released = true
	if cerr := w.Close(); cerr != nil && err == nil {
		err = fmt.Errorf("the bundle folder could not be released: %w", cerr)
	}
	if err != nil {
		return nil, err
	}
	return showPlan(console, plan, found)
}

// renewalPlanOnly is apply --plan-only of a bundle whose only due change is a renewal.
func renewalPlanOnly(c *Call, w *fsx.Writer, found *ceremony.Found) (*Result, error) {
	stdout := c.Env.Stdout
	if c.Global.Output == OutputJSON {
		stdout = io.Discard
	}
	console := ceremony.NewConsole(c.Env.Stderr, stdout)
	plan, err := ceremony.MakeRenewalPlan(found, ceremony.Env{Now: c.Env.Now, In: c.Env.Stdin, Out: console})
	if err != nil {
		return nil, applyError(err)
	}
	if err := writePlan(w, plan, found.RenewalWanted()); err != nil {
		return nil, err
	}
	return showPlan(console, plan, found)
}

// findInput is what Find reads: the bundle, the clock, and the card and the reason of --with.
func findInput(c *Call, w *fsx.Writer) ceremony.FindInput {
	return ceremony.FindInput{FS: w.FS, Now: c.Env.Now, With: c.FlagString(flagWith), Reason: c.FlagString(flagReason)}
}

// companyRenewPlanOnly is apply --plan-only of a renewal of a company's root.
func companyRenewPlanOnly(c *Call, w *fsx.Writer, found *ceremony.Found) (*Result, error) {
	stdout := c.Env.Stdout
	if c.Global.Output == OutputJSON {
		stdout = io.Discard
	}
	console := ceremony.NewConsole(c.Env.Stderr, stdout)
	plan, err := ceremony.MakeCompanyRenewalPlan(found, ceremony.Env{Now: c.Env.Now, In: c.Env.Stdin, Out: console})
	if err != nil {
		return nil, applyError(err)
	}
	if err := writePlan(w, plan, found.Wanted); err != nil {
		return nil, err
	}
	return showPlan(console, plan, found)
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

// importNotPersonal is the usage error of --import with a bundle that is not personal.
const importNotPersonal = "--import is for a personal bundle, whose key is adopted: this bundle adopts no key"

// makeAdoptionPlan reads the exported key file named by --import once, whole and at most the size that the reader
// of a key takes, into one buffer, makes the plan of the adoption from its public facts and clears the bytes
// again. The file must lie outside the bundle. It is not copied, not kept and not named in the plan or in any text.
func makeAdoptionPlan(found *ceremony.Found, path, bundleDir string, env ceremony.Env) (*ceremony.PlanOut, error) {
	data, err := ceremony.ReadExportFile(path, bundleDir)
	if err != nil {
		var refused *ceremony.RefusedError
		if errors.As(err, &refused) {
			return nil, err
		}
		return nil, fmt.Errorf("--import: %w", err)
	}
	defer clear(data)
	return ceremony.MakeAdoptionPlan(found, data, env)
}

// writePlan writes the plan folder with ceremony.Folder.WritePlan, the only writer of this command,
// into the folder that w holds; the caller releases w. A name that is taken, which is a plan made in
// the same second, is a failure that says so, and the folder that exists is untouched.
func writePlan(w *fsx.Writer, plan *ceremony.PlanOut, used []wanted.File) error {
	folder, err := ceremony.NewFolder(w, plan.Name)
	if err != nil {
		return err
	}
	if err := folder.WritePlan(plan.JSON, used); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("a plan was made in the same second, and the folder history/%s exists already; run apply --plan-only again a second later; nothing was written: %w", jsonset.EscapeExact(plan.Name), err)
		}
		return err
	}
	return nil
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
	case errors.As(err, &backend):
		return BackendRefusal{Reasons: backend.Reasons, Msg: backend.Msg}
	case errors.Is(err, ceremony.ErrNotConfirmed):
		return NotConfirmed{}
	}
	return err
}
