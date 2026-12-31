package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keydir"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/prompt"
)

// The usage errors of apply of the birth of a company's root on two root cards.
const (
	companyKeyDir         = "this apply makes a company's root on two root cards, and it reads and writes no key file: leave --key-dir out"
	renewKeyDir           = "this apply renews a company's root on a root card, and it reads and writes no key file: leave --key-dir out"
	renewNoDescriptor     = "this apply renews a company's root on a root card, and the PIN is typed at a terminal: leave --passphrase-fd out"
	renewNoTerminal       = "this apply renews a company's root on a root card, whose PIN is only typed at a terminal, and standard input is not a terminal: run it at a terminal"
	retireKeyDir          = "this apply ends a root key of a company's root, and it reads and writes no key file: leave --key-dir out"
	retireNoDescriptor    = "this apply ends a root key of a company's root, and the PIN of each root card is typed at a terminal: leave --passphrase-fd out"
	retireImport          = "this apply ends a root key of a company's root, and no key is imported: leave --import out"
	retireNoTerminal      = "this apply ends a root key of a company's root and asks for the PIN of each root card at a terminal only, and standard input is not a terminal: run it at a terminal"
	companyCardPort       = "--card-port names one USB port, and a company's birth uses two root cards: ritueel finds each card by its serial number, so leave the flag out"
	companyNoDescriptor   = "this apply makes a company's root on two root cards, and each passphrase and PIN is typed at a terminal: leave --passphrase-fd out"
	companyImport         = "a company's root is made on the two root cards, and no key is imported: leave --import out"
	companyRevocationDir  = "apply of a company's birth needs --revocation-dir DIR, the folder for the revocation files and the removal authorisations; make it first, outside the bundle and its work tree"
	companyNoRecoveryFile = "apply of this birth needs --recovery-software FILE: ritueel.yaml names a recovery pair in software that the birth takes over, and FILE is its closed file"
	noRecoveryFileHere    = "--recovery-software is for the birth of a company's root that takes over a recovery pair in software (software_recovery_pair of ritueel.yaml), and this apply is none: leave the flag out"
	companyNoTerminal     = "this apply makes a company's root on two root cards, which asks for passphrases and PINs at a terminal only, and standard input is not a terminal: run it at a terminal"
)

// companyRunWords are the usage errors of apply of a plan that makes root keys of a company, and most is how many cards may
// be connected.
type companyRunWords struct {
	keyDir, cardPort, noDescriptor, imported, revocationDir, noTerminal, tooMany, none string

	most int
}

var (
	companyBirthWords = companyRunWords{keyDir: companyKeyDir, cardPort: companyCardPort, noDescriptor: companyNoDescriptor, imported: companyImport,
		revocationDir: companyRevocationDir, noTerminal: companyNoTerminal, most: 2,
		tooMany: "leave only the two root cards connected, or one of them, and run this command again (none was opened)",
		none:    "no card is connected: connect both root cards, or one of them, and run this command again"}
	companyAddWords = companyRunWords{most: 3,
		keyDir:       "this apply adds a root key to a company's root, and it reads and writes no key file: leave --key-dir out",
		cardPort:     "--card-port names one USB port, and this apply uses every root card of the company: ritueel finds each card by its serial number, so leave the flag out",
		noDescriptor: "this apply adds a root key to a company's root, and each passphrase and PIN is typed at a terminal: leave --passphrase-fd out",
		imported:     "a new root key of a company is made on its root card, and no key is imported: leave --import out",
		revocationDir: "apply of a new root key needs --revocation-dir DIR, the folder for its revocation files and its removal authorisation; " +
			"make it first, outside the bundle and its work tree",
		noTerminal: "this apply adds a root key to a company's root, which asks for passphrases and PINs at a terminal only, and standard input is not a terminal: run it at a terminal",
		tooMany:    "leave only the root cards of the company and the new one connected, or one of them, and run this command again (none was opened)",
		none:       "no card is connected: connect the root cards of the company and the new one, or one of them, and run this command again"}
)

// CompanyBirthOpener is the form of [ceremony.CompanyRunIn.Birth].
type CompanyBirthOpener func(ctx context.Context, serial uint32, row int, purpose string) (ceremony.CompanyBirthCard, error)

// CompanyKeyOpener is the form of [ceremony.CompanyRunIn.SignKey].
type CompanyKeyOpener func(ctx context.Context, serial uint32, row int, purpose string) (ceremony.MainKeySignCard, error)

// CompanyRenewOpener is the form of [ceremony.CompanyRenewalRunIn.Open].
type CompanyRenewOpener func(ctx context.Context, serial uint32, row int, purpose string) (ceremony.RootSignCard, error)

// companyRenewRunIn gives the run of a renewal of a company's root the way to reach its root card and to ask for its PIN. It judges, before
// anything is opened, asked or written, the command line and that there is a terminal.
func companyRenewRunIn(r *applyRun) error {
	c := r.c
	switch {
	case c.FlagSet(flagKeyDir):
		return UsageError{Msg: renewKeyDir}
	case c.FlagSet(flagPassphraseFD):
		return UsageError{Msg: renewNoDescriptor}
	case c.FlagSet(flagImport):
		return UsageError{Msg: companyImport}
	}
	terminal := terminalOf(c)
	if !terminal.IsTerminal() {
		return UsageError{Msg: renewNoTerminal}
	}
	r.in.Cards.CompanyRenew = c.Env.CompanyRenewOpener
	return r.askAt(terminal)
}

// companyRetireRunIn is [companyRenewRunIn] for the end of a root key, which every active root card signs: a card that is
// not connected is asked for.
func companyRetireRunIn(r *applyRun) error {
	c := r.c
	switch {
	case c.FlagSet(flagKeyDir):
		return UsageError{Msg: retireKeyDir}
	case c.FlagSet(flagPassphraseFD):
		return UsageError{Msg: retireNoDescriptor}
	case c.FlagSet(flagImport):
		return UsageError{Msg: retireImport}
	}
	terminal := terminalOf(c)
	if !terminal.IsTerminal() {
		return UsageError{Msg: retireNoTerminal}
	}
	if err := r.askAt(terminal); err != nil {
		return err
	}
	r.in.Cards.CompanyRenew = c.Env.CompanyRenewOpener
	r.in.Swap = companyPrompts{src: r.ask.src}.SwapCard
	return nil
}

// companyRunIn gives the run of a company's birth, or of the adding of a root key, the way to reach the root cards and to ask the person. It judges,
// before anything is opened, asked or written, the command line, that this program can reach a card, that there is a terminal and how many cards are
// connected. The ports are only listed. The library judges the terminal of the papers and the folder of --revocation-dir before its first question.
func companyRunIn(r *applyRun) error {
	c := r.c
	words, takes := companyBirthWords, r.k.Plan().TakesSoftwarePair()
	if r.k.Plan().Plan.CompanyAdd != nil {
		words = companyAddWords
	}
	switch {
	case takes && c.FlagString(flagRecoverySoftware) == "":
		return UsageError{Msg: companyNoRecoveryFile}
	case !takes && c.FlagSet(flagRecoverySoftware):
		return UsageError{Msg: noRecoveryFileHere}
	case c.FlagSet(flagKeyDir):
		return UsageError{Msg: words.keyDir}
	case c.FlagSet(flagCardPort):
		return UsageError{Msg: words.cardPort}
	case c.FlagSet(flagPassphraseFD):
		return UsageError{Msg: words.noDescriptor}
	case c.FlagSet(flagImport):
		return UsageError{Msg: words.imported}
	case c.FlagString(flagRevocationDir) == "":
		return UsageError{Msg: words.revocationDir}
	case c.Env.CardPorts == nil || c.Env.ManagementOpener == nil:
		return errors.New("this program cannot reach a smart card, and this apply makes keys on two; nothing was written")
	}
	terminal := terminalOf(c)
	if !terminal.IsTerminal() {
		return UsageError{Msg: words.noTerminal}
	}
	if err := someRootCards(c.Env.CardPorts, words); err != nil {
		return err
	}
	if takes {
		var err error
		if r.in.RecoveryFile, err = readRecoveryFile(c.FlagString(flagRecoverySoftware), c.FlagString(flagRevocationDir), r.dir); err != nil {
			return err
		}
		r.in.RecoveryName = filepath.Base(c.FlagString(flagRecoverySoftware))
	}
	r.in.Cards = next.Cards{
		Management:   managementBySerial(c.Env.CardPorts, c.Env.ManagementOpener),
		Root:         c.Env.RootCardOpener,
		MainKeySign:  c.Env.MainKeySignOpener,
		CompanyBirth: c.Env.CompanyBirthOpener,
		CompanySign:  c.Env.CompanyKeyOpener,
		CompanyRenew: c.Env.CompanyRenewOpener,
	}
	r.in.EndNotices = c.FlagString(flagRevocationDir)
	return r.askAt(terminal)
}

// readRecoveryFile reads the closed file of the pair in software that a birth takes over. It refuses one that lies in
// the folder of --revocation-dir, which is for the files of this birth only and is copied to a second place, or in
// the bundle, which is committed.
func readRecoveryFile(path, revocationDir, bundleDir string) ([]byte, error) {
	name := jsonset.EscapeExact(filepath.Base(path))
	at, err := keydir.Resolve(path)
	if err != nil {
		return nil, fmt.Errorf("the file of --%s cannot be read, and nothing was written: %w", flagRecoverySoftware, err)
	}
	for _, f := range []struct{ dir, what string }{
		{revocationDir, "the folder of --" + flagRevocationDir + ", which is for the files of this birth only and is copied to a second place"},
		{bundleDir, "the bundle, which is committed"},
	} {
		// a folder that does not resolve is refused by the run, in its own words
		dir, err := keydir.Resolve(f.dir)
		if err != nil {
			continue
		}
		if rel, err := filepath.Rel(dir, at); err == nil && filepath.IsLocal(rel) {
			return nil, UsageError{Msg: "the file " + name + " of --" + flagRecoverySoftware + " lies in " + f.what + ": keep it in another place; nothing was written"}
		}
	}
	data, wrong, err := readInput(path)
	switch {
	case wrong != "":
		return nil, Refusal{Reasons: []string{ceremony.ReasonPairFile}, Msg: wrong}
	case err != nil:
		return nil, fmt.Errorf("the file of --%s cannot be read, and nothing was written: %w", flagRecoverySoftware, err)
	case len(data) == 0:
		return nil, Refusal{Reasons: []string{ceremony.ReasonPairFile}, Msg: name + " is empty"}
	}
	return data, nil
}

// someRootCards refuses a run that makes root keys of a company unless a USB port holds a card, and at most as many as it uses. With fewer the run
// asks for the swaps.
func someRootCards(list CardPorts, words companyRunWords) error {
	ports, err := list()
	switch {
	case err != nil:
		return fmt.Errorf("the connected cards could not be listed, and nothing was written: %w", err)
	case len(ports) > words.most:
		return UsageError{Msg: connectedAt(ports) + ": " + words.tooMany}
	case len(ports) == 0:
		return UsageError{Msg: words.none}
	}
	return nil
}

// companyPrompts is [ceremony.CompanyPrompts] at a terminal.
type companyPrompts struct {
	src  *prompt.Source
	plan *files.CompanyBirthPlan
	// in, out and term are what a paper is shown on: standard input, standard error and the value of TERM.
	in   io.Reader
	out  io.Writer
	term string
}

func (p companyPrompts) HandOverPassphrase(ctx context.Context, path string, again bool) ([]byte, error) {
	for _, k := range p.plan.Keys {
		if k.Sealed != nil && k.Sealed.Path == path {
			return p.src.SealedPassphrase(ctx, jsonset.EscapeExact(path))
		}
		if k.Answer != nil && k.Answer.Path == path {
			return p.src.CompanyHandOverPassphrase(ctx, jsonset.EscapeExact(k.Card), jsonset.EscapeExact(k.Serial), jsonset.EscapeExact(path), again)
		}
	}
	return nil, errors.New("the answer that is asked for is of no card of the plan")
}

func (p companyPrompts) NewPassphrase(ctx context.Context, card string) ([]byte, error) {
	return p.src.CompanyNewPassphrase(ctx, jsonset.EscapeExact(card))
}

func (p companyPrompts) SoftwarePassphrase(ctx context.Context) ([]byte, error) {
	return p.src.CompanySoftwarePassphrase(ctx)
}

func (p companyPrompts) TakenPassphrase(ctx context.Context) ([]byte, error) {
	return p.src.PairPassphrase(ctx)
}

func (p companyPrompts) PIN(ctx context.Context, card, serial string) ([]byte, error) {
	return p.src.BirthPIN(ctx, jsonset.EscapeExact(card), jsonset.EscapeExact(serial))
}

func (p companyPrompts) SwapCard(ctx context.Context, ask ceremony.CompanySwap) error {
	return p.src.CompanySwap(ctx, jsonset.EscapeExact(ask.Card), jsonset.EscapeExact(ask.Serial), jsonset.EscapeExact(ask.HeldCard),
		jsonset.EscapeExact(ask.HeldSerial))
}

func (p companyPrompts) Deletes(ctx context.Context, doomed []ceremony.MainKeyHalfBorn) ([]byte, error) {
	return p.src.BirthDelete(ctx, birthOldKeys(doomed))
}

func (p companyPrompts) Fingerprints(ctx context.Context, shown []ceremony.CompanyKeyMade) ([]byte, error) {
	keys := make([]prompt.CompanyKey, len(shown))
	for i, k := range shown {
		kind := "X.509 root key"
		switch k.Purpose {
		case port.PurposeOpenPGPPrimary:
			kind = "OpenPGP primary key"
		case port.PurposeBackupRecovery:
			kind = "backup recovery key"
		}
		keys[i] = prompt.CompanyKey{Label: jsonset.EscapeExact(k.Label), Card: jsonset.EscapeExact(k.Card), Serial: jsonset.EscapeExact(k.Serial),
			Slot: jsonset.EscapeExact(k.Slot), Kind: kind, Fingerprint: jsonset.EscapeExact(k.Fingerprint), Pin: jsonset.EscapeExact(k.Pin)}
	}
	// a run that makes recovery keys had a paper written for each of them before the keys were born
	papers := slices.ContainsFunc(p.plan.Keys, func(k files.CompanyKeyPlan) bool { return k.Slots.BackupRecovery != "" })
	return p.src.CompanyYes(ctx, keys, papers)
}

func (p companyPrompts) CheckPaperScreen() error { return prompt.CheckScreen(p.in, p.out, p.term) }

func (p companyPrompts) PaperScreen(ctx context.Context) (ceremony.PaperScreen, error) {
	screen, err := prompt.OpenScreen(ctx, p.in, p.out, p.term)
	if err != nil {
		// no typed nil in the interface
		return nil, err
	}
	return screen, nil
}
