package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/prompt"
)

// This file turns the flags and the prompts of apply into the inputs of package next, which chooses the ceremony and
// runs it. Every text that names a flag or the terminal is said here.

// applyConsole is the console that every line of apply goes through.
func applyConsole(c *Call) *ceremony.Console {
	stdout := c.Env.Stdout
	if c.Global.Output == OutputJSON {
		// With --output json standard output holds the object only.
		stdout = io.Discard
	}
	return ceremony.NewConsole(c.Env.Stderr, stdout)
}

// applyOptions are what the command line chooses beside the wanted files.
func applyOptions(c *Call) next.Options {
	if len(c.Args) == 1 {
		return next.Options{SavedPlan: c.Args[0]}
	}
	return next.Options{With: c.FlagString(flagWith), Reason: c.FlagString(flagReason), WithoutRequest: c.FlagStrings(flagAllowMissing)}
}

// runIn is apply and apply PLAN on the bundle folder dir. The folder is opened once and held alone, with one writer:
// what was judged and what is written are one folder. The key directory is judged against the path
// text of the bundle, not the opened folder; holding it to the folder by identity is a later change. The
// bundle is released after the run, and on every path out.
func runIn(ctx context.Context, c *Call, dir string) (*Result, error) {
	noKeyDir := c.FlagString(flagKeyDir) == ""
	b, err := next.Open(dir)
	if err != nil {
		if noKeyDir && errors.Is(err, fs.ErrNotExist) {
			return nil, UsageError{Msg: needsKeyDir}
		}
		return nil, applyError(err)
	}
	released := false
	defer func() {
		if !released {
			// The error path: the run's own error is the one to report, and a stopped writer says the same.
			_ = b.Close()
		}
	}()
	// A folder that is no bundle, or a bundle that is not personal, lacks the flag before anything else is judged. A
	// ritueel.yaml that cannot be read or is refused is said as what it is.
	if noKeyDir {
		always, err := b.AlwaysNeedsKeyDir()
		if err != nil {
			return nil, err
		}
		if always {
			return nil, UsageError{Msg: needsKeyDir}
		}
	}
	k, err := b.Next(ctx, c.Env.Now, applyOptions(c))
	if err != nil {
		return nil, applyError(err)
	}
	// A company's birth on root cards: first the requests for card secrets are written.
	if asks := k.CardRequests(); len(asks) > 0 {
		if err := k.WriteCardRequests(); err != nil {
			return nil, err
		}
		return &Result{ExitCode: ExitOK, Text: cardSecretsText(asks, true)}, nil
	}
	if err := judgeRunFlags(c, k); err != nil {
		return nil, err
	}
	if k.Kind() == next.Nothing {
		return nothingResult(c, k)
	}
	// a renewal that a key file signs goes before other steps: a key directory without that file is said at once
	if k.Kind() == next.Renewal && c.FlagString(flagKeyDir) != "" {
		if err := k.CheckKeyDir(c.FlagString(flagKeyDir)); err != nil {
			return nil, applyError(err)
		}
	}
	// Every run from here on can ask for a passphrase or a PIN, open a card or read an exported key: protect first.
	if ctx, err = c.protect(ctx); err != nil {
		return nil, err
	}
	r := newApplyRun(c, k, dir)
	defer r.clean()
	if err := r.prepare(ctx); err != nil {
		return nil, applyError(err)
	}
	console := r.ask.console
	// before Run, which shows the plan and asks for its confirmation
	sayNotes(console, k.Found())
	done, err := k.Run(ctx, r.in)
	released = true
	if cerr := b.Close(); cerr != nil && err == nil {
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
	return resultOf(k.Plan(), done), nil
}

// judgeRunFlags holds the flags that only some ceremonies take against the one that is next.
func judgeRunFlags(c *Call, k *next.Ceremony) error {
	company := k.Kind() == next.CompanyBirth || k.Kind() == next.CompanyAdd
	// a birth, and the adding of a root key, judge their flags themselves: [birthRunIn], [companyRunIn], [cloudRunIn]
	birth := company || k.Kind() == next.MainKeys || k.Kind() == next.CloudRoot
	if err := judgeCloudFlags(c, k, false); err != nil {
		return err
	}
	dayCard := k.CardMakesKeys()
	switch k.Kind() {
	case next.CardSetup, next.EncryptionLoad, next.RootCardAdoption:
		dayCard = true
	}
	switch {
	case !birth && c.FlagSet(flagCardPort) && c.FlagString(flagCardPort) == "":
		return UsageError{Msg: emptyCardPort}
	case k.NeedsKeyDir() && c.FlagString(flagKeyDir) == "":
		if advice := k.Found().KeyFileAdvice(); advice != "" {
			return UsageError{Msg: needsKeyDir + ". " + advice}
		}
		return UsageError{Msg: needsKeyDir}
	case !birth && !dayCard && c.FlagSet(flagCardPort):
		return UsageError{Msg: "--card-port names the port of a card that makes a key, and this apply makes no key on a card: leave the flag out"}
	case !birth && c.FlagSet(flagRevocationDir):
		return UsageError{Msg: notABirthRevoke}
	case !company && c.FlagSet(flagRecoverySoftware):
		return UsageError{Msg: noRecoveryFileHere}
	}
	return nil
}

// nothingResult is the end of an apply that found nothing to do, once the flags that it does not take are refused.
func nothingResult(c *Call, k *next.Ceremony) (*Result, error) {
	switch {
	case k.HoldsKey() && c.FlagSet(flagImport):
		return nil, importNotHere(k)
	case k.HoldsKey():
		return &Result{ExitCode: ExitOK, Text: nothingText(k.Found())}, nil
	case c.FlagSet(flagImport):
		return nil, UsageError{Msg: importNotPersonal}
	case c.FlagSet(flagPassphraseFD):
		return nil, UsageError{Msg: passphraseNotPersonal}
	}
	return &Result{ExitCode: ExitOK, Text: nothingWithNotes(k.Found())}, nil
}

// applyRun is one run of apply: the ceremony, and the inputs that the flags and the prompts give it.
type applyRun struct {
	c   *Call
	dir string
	k   *next.Ceremony
	in  next.Inputs
	ask *applyAsker
}

func newApplyRun(c *Call, k *next.Ceremony, dir string) *applyRun {
	console := applyConsole(c)
	r := &applyRun{c: c, dir: dir, k: k, ask: &applyAsker{c: c, console: console}}
	r.in = next.Inputs{
		Env:    ceremony.Env{Now: c.Env.Now, In: c.Env.Stdin, InIsTerminal: c.Env.StdinIsTerminal, Out: console},
		KeyDir: c.FlagString(flagKeyDir),
		Ask:    r.ask,
	}
	if c.FlagSet(flagConfirm) {
		r.in.Confirm = ceremony.Confirm{Flag: true, Digest: c.FlagString(flagConfirm)}
	}
	return r
}

// clean clears the bytes of the exported file and closes the descriptor of --passphrase-fd.
func (r *applyRun) clean() {
	clear(r.in.Export)
	if r.ask.input != nil {
		_ = r.ask.input.Close()
	}
}

// askAt has the person asked at the terminal.
func (r *applyRun) askAt(terminal prompt.Terminal) error {
	src, err := prompt.NewSource(terminal)
	if err != nil {
		return err
	}
	r.ask.src = src
	return nil
}

// makePlan makes the plan of a direct apply; a saved one is there already.
func (r *applyRun) makePlan(ctx context.Context) error {
	return r.k.MakePlan(ctx, next.PlanInputs{Env: r.in.Env, Export: r.in.Export, Change: r.in.Change})
}

// flagsThenPlan judges the command line of a ceremony whose flags do not depend on its plan, and then makes the plan.
func (r *applyRun) flagsThenPlan(ctx context.Context, judge func(*applyRun) error) error {
	if err := judge(r); err != nil {
		return err
	}
	return r.makePlan(ctx)
}

// planThenFlags makes the plan first, since only the plan says which flags the ceremony takes.
func (r *applyRun) planThenFlags(ctx context.Context, judge func(*applyRun) error) error {
	if err := r.makePlan(ctx); err != nil {
		return err
	}
	return judge(r)
}

// prepare makes the plan and fills the inputs of the run. Nothing is asked and no card is opened.
func (r *applyRun) prepare(ctx context.Context) error {
	imports := r.c.FlagSet(flagImport)
	if r.k.InCloud() {
		if r.k.Kind() == next.CompanyIntermediate {
			r.in.Change = changeInputs(r.c)
		}
		return r.flagsThenPlan(ctx, cloudRunIn)
	}
	switch r.k.Kind() {
	case next.CompanyRenewal:
		return r.flagsThenPlan(ctx, companyRenewRunIn)
	case next.CompanyRetire:
		return r.flagsThenPlan(ctx, companyRetireRunIn)
	case next.CompanyIntermediate:
		r.in.Change = changeInputs(r.c)
		return r.flagsThenPlan(ctx, companyRenewRunIn)
	case next.CompanyBirth, next.CompanyAdd:
		return r.planThenFlags(ctx, companyRunIn)
	case next.MainKeys:
		return r.planThenFlags(ctx, birthRunIn)
	case next.KeyAdoption:
		return adoptionRunIn(ctx, r)
	case next.TestRoot:
		if imports {
			return UsageError{Msg: importNotPersonal}
		}
		if r.c.FlagSet(flagPassphraseFD) {
			return UsageError{Msg: passphraseNotPersonal}
		}
		return r.makePlan(ctx)
	}
	// every other ceremony is one of a bundle that holds its adopted key, or of a person who had no key before
	if imports {
		return importNotHere(r.k)
	}
	switch r.k.Kind() {
	case next.CardAnswer:
		return r.flagsThenPlan(ctx, cardAnswerRunIn)
	case next.RootCardAdoption:
		return r.flagsThenPlan(ctx, rootCardRunIn)
	case next.EncryptionLoad:
		return r.flagsThenPlan(ctx, loadRunIn)
	case next.CardSetup:
		return r.flagsThenPlan(ctx, setupRunIn)
	}
	r.in.Change = changeInputs(r.c)
	if r.k.BindsCloudKey() {
		r.in.Env.Cloud = cloudSessions(r.c)
	}
	switch {
	case !r.k.OnRootCard():
		return changeRunIn(ctx, r)
	case r.k.Kind() == next.CardRevocation: // refused by the run before anything is asked
		return nil
	}
	return r.planThenFlags(ctx, rootChangeRunIn)
}

// changeRunIn fills the inputs of a change that the adopted key signs: the plan of a direct apply, and the source of the one passphrase that the run
// asks for, the one of the key file of the adopted key. For a plan with births it gives the run the way to open the card and to ask for its user PIN
// ([cardInputs]).
func changeRunIn(ctx context.Context, r *applyRun) error {
	c := r.c
	// The make of an encryption key asks for the passphrase of its backup at a terminal, so it is judged before anything is read.
	encrypts := r.k.Kind() == next.EncryptionKey
	switch {
	case encrypts && c.FlagSet(flagPassphraseFD):
		return UsageError{Msg: makeNoDescriptor}
	case encrypts && !terminalOf(c).IsTerminal():
		return UsageError{Msg: makeNoTerminal}
	}
	if r.k.CardMakesKeys() {
		if err := cardInputs(r); err != nil {
			return err
		}
	}
	input, terminal, err := passphraseInput(c)
	if err != nil {
		return err
	}
	r.ask.input = input
	if err := r.makePlan(ctx); err != nil {
		return err
	}
	if input != nil || r.ask.src != nil {
		return nil
	}
	return r.askAt(terminal)
}

// cardInputs gives a run that makes keys on a card the way to open the card, and the source at the terminal that asks for its user PIN and for the
// passphrase of its sealed file. It judges, before anything is asked, that this program can reach a card (a failure), and that the user PIN can be typed
// at a terminal: standard input is not taken by --passphrase-fd 0 and is a terminal (usage errors).
func cardInputs(r *applyRun) error {
	c := r.c
	if c.Env.CardPorts == nil || c.Env.CardOpener == nil {
		return errors.New("this program cannot reach a smart card, and this apply makes a key on a card; nothing was written")
	}
	if c.FlagSet(flagPassphraseFD) && c.FlagString(flagPassphraseFD) == "0" {
		return UsageError{Msg: "this apply makes a key on a card, whose user PIN is typed at a terminal, and --passphrase-fd 0 takes standard input: give the passphrase with another descriptor N"}
	}
	terminal := terminalOf(c)
	if !terminal.IsTerminal() {
		return UsageError{Msg: "this apply makes a key on a card, whose user PIN is only typed at a terminal, and standard input is not a terminal: run it at a terminal"}
	}
	r.in.Cards.Day = dayCard(r)
	return r.askAt(terminal)
}

// adoptionRunIn fills the inputs of an adoption and judges, before anything of the exported file is read, everything about the
// command line and the input that can be judged: --import is given (the file is read again for the run, as it was for the plan),
// the passphrases have a source (the descriptor of --passphrase-fd, which is not 0 unless --confirm is given because standard
// input cannot then be typed at, or a terminal), and each is a usage error. Then it reads the exported file once, whole, into
// the inputs; for a direct apply it makes the plan from it. [applyRun.clean] clears the bytes.
func adoptionRunIn(ctx context.Context, r *applyRun) error {
	if !r.c.FlagSet(flagImport) {
		return UsageError{Msg: "this plan adopts a key: apply needs --import FILE, the secret key that your own OpenPGP program exported, the same file that the plan was made from"}
	}
	input, terminal, err := passphraseInput(r.c)
	if err != nil {
		return err
	}
	r.ask.input = input
	if r.in.Export, err = readExport(r.c, r.dir); err != nil {
		return err
	}
	if err := r.makePlan(ctx); err != nil {
		return err
	}
	if input != nil {
		return nil
	}
	return r.askAt(terminal)
}

// readExport reads the exported key file named by --import once, whole and at most the size that the reader of a key
// takes, into one buffer, which the caller clears. The file must lie outside the bundle folder dir. It is not copied, not
// kept and not named in the plan or in any text.
func readExport(c *Call, dir string) ([]byte, error) {
	data, err := ceremony.ReadExportFile(c.FlagString(flagImport), dir)
	if err != nil {
		var refused *ceremony.RefusedError
		if errors.As(err, &refused) {
			return nil, err
		}
		return nil, fmt.Errorf("--import: %w", err)
	}
	return data, nil
}

// planOnlyIn is apply --plan-only on the bundle folder dir. The folder is opened once and held alone, with one
// writer, so that what was judged and what is written are one folder even when a parent of dir is swapped between two
// opens. The key directory is checked against the same path of the folder that this open used. The bundle is
// released before the plan is shown, and on every path out.
func planOnlyIn(ctx context.Context, c *Call, dir string) (*Result, error) {
	b, err := next.Open(dir)
	if err != nil {
		return nil, applyError(err)
	}
	released := false
	defer func() {
		if !released {
			// Nothing was written on a path that gets here, so a failed close loses nothing.
			_ = b.Close()
		}
	}()
	k, err := b.Next(ctx, c.Env.Now, applyOptions(c))
	if err != nil {
		return nil, applyError(err)
	}
	if asks := k.CardRequests(); len(asks) > 0 {
		return &Result{ExitCode: ExitOK, Text: cardSecretsText(asks, false)}, nil // --plan-only writes nothing here
	}
	if err := judgePlanFlags(c, k); err != nil {
		return nil, err
	}
	if k.Kind() == next.Nothing {
		return nothingResult(c, k)
	}
	if c.FlagSet(flagKeyDir) {
		// The key directory is judged against the path text of the bundle, not the opened folder; holding it to the folder by identity comes with the part that makes keys.
		if err := k.CheckKeyDir(c.FlagString(flagKeyDir)); err != nil {
			return nil, applyError(err)
		}
	}
	console := applyConsole(c)
	in := next.PlanInputs{Env: ceremony.Env{Now: c.Env.Now, In: c.Env.Stdin, Out: console}}
	if k.HoldsKey() || k.Kind() == next.CompanyIntermediate {
		in.Change = changeInputs(c)
	}
	if k.InCloud() || k.BindsCloudKey() {
		in.Env.Cloud = cloudSessions(c)
	}
	if k.Kind() == next.KeyAdoption {
		if in.Export, err = readExport(c, dir); err != nil {
			return nil, applyError(err)
		}
		defer clear(in.Export)
	}
	if err := k.MakePlan(ctx, in); err != nil {
		return nil, applyError(err)
	}
	err = writePlan(k)
	released = true
	if cerr := b.Close(); cerr != nil && err == nil {
		err = fmt.Errorf("the bundle folder could not be released: %w", cerr)
	}
	if err != nil {
		return nil, err
	}
	return showPlan(console, k.Plan(), k.Found())
}

// judgePlanFlags holds the flags of apply --plan-only against the ceremony that is next.
func judgePlanFlags(c *Call, k *next.Ceremony) error {
	keyDir, imports := c.FlagSet(flagKeyDir), c.FlagSet(flagImport)
	if err := judgeCloudFlags(c, k, true); err != nil {
		return err
	}
	switch kind := k.Kind(); {
	case k.InCloud() && keyDir:
		return UsageError{Msg: cloudKeyDir}
	case k.InCloud() && imports:
		return UsageError{Msg: cloudImport}
	case (kind == next.CompanyRenewal || kind == next.CompanyIntermediate) && keyDir:
		return UsageError{Msg: renewKeyDir}
	case (kind == next.CompanyRenewal || kind == next.CompanyIntermediate) && imports:
		return UsageError{Msg: companyImport}
	case kind == next.CompanyRetire && keyDir:
		return UsageError{Msg: retireKeyDir}
	case kind == next.CompanyRetire && imports:
		return UsageError{Msg: retireImport}
	case kind == next.CompanyAdd && keyDir:
		return UsageError{Msg: companyAddWords.keyDir}
	case kind == next.CompanyAdd && imports:
		return UsageError{Msg: companyAddWords.imported}
	case kind == next.KeyAdoption && !imports:
		return UsageError{Msg: "this bundle adopts a key: apply --plan-only needs --import FILE, the secret key that your own OpenPGP program exported (the plan reads its public facts only and asks for no passphrase)"}
	case (k.HoldsKey() || k.NoEarlierKey()) && imports:
		return importNotHere(k)
	case kind != next.KeyAdoption && imports:
		return UsageError{Msg: importNotPersonal}
	case kind == next.CompanyBirth && keyDir:
		// the plan of a company's birth is refused a key directory as its run is
		return UsageError{Msg: companyKeyDir}
	}
	return nil
}

// writePlan writes the plan folder. A name that is taken, which is a plan made in the same second, is a failure that says
// so, and the folder that exists is untouched.
func writePlan(k *next.Ceremony) error {
	err := k.WritePlan()
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("a plan was made in the same second, and the folder history/%s exists already; run apply --plan-only again a second later; nothing was written: %w", jsonset.EscapeExact(k.Plan().Name), err)
	}
	return err
}
