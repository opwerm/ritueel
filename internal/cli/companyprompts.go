package cli

import (
	"context"
	"errors"
	"fmt"
	"io"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/prompt"
)

// The usage errors of apply of the birth of a company's root on two root cards.
const (
	companyKeyDir        = "this apply makes a company's root on two root cards, and it reads and writes no key file: leave --key-dir out"
	companyCardPort      = "--card-port names one USB port, and a company's birth uses two root cards: ritueel finds each card by its serial number, so leave the flag out"
	companyNoDescriptor  = "this apply makes a company's root on two root cards, and each passphrase and PIN is typed at a terminal: leave --passphrase-fd out"
	companyImport        = "a company's root is made on the two root cards, and no key is imported: leave --import out"
	companyRevocationDir = "apply of a company's birth needs --revocation-dir DIR, the folder for the revocation files and the removal authorisations; make it first, outside the bundle and its work tree"
	companyNoTerminal    = "this apply makes a company's root on two root cards, which asks for passphrases and PINs at a terminal only, and standard input is not a terminal: run it at a terminal"
)

// CompanyBirthOpener is the form of [ceremony.CompanyRunIn.Birth].
type CompanyBirthOpener func(ctx context.Context, serial uint32, row int, purpose string) (ceremony.CompanyBirthCard, error)

// CompanyKeyOpener is the form of [ceremony.CompanyRunIn.SignKey].
type CompanyKeyOpener func(ctx context.Context, serial uint32, row int, purpose string) (ceremony.MainKeySignCard, error)

// companyRunIn gives the RunIn of a company's birth the way to reach both root cards and to ask the person. It judges, before anything is opened,
// asked or written, the command line, that this program can reach a card, that there is a terminal and how many cards are connected. The ports are
// only listed. The library judges the terminal of the papers and the folder of --revocation-dir before its first question.
func companyRunIn(c *Call, in *ceremony.RunIn, plan *files.CompanyBirthPlan) error {
	switch {
	case c.FlagSet(flagKeyDir):
		return UsageError{Msg: companyKeyDir}
	case c.FlagSet(flagCardPort):
		return UsageError{Msg: companyCardPort}
	case c.FlagSet(flagPassphraseFD):
		return UsageError{Msg: companyNoDescriptor}
	case c.FlagSet(flagImport):
		return UsageError{Msg: companyImport}
	case c.FlagString(flagRevocationDir) == "":
		return UsageError{Msg: companyRevocationDir}
	case c.Env.CardPorts == nil || c.Env.ManagementOpener == nil:
		return errors.New("this program cannot reach a smart card, and this apply makes keys on two; nothing was written")
	}
	terminal := terminalOf(c)
	if !terminal.IsTerminal() {
		return UsageError{Msg: companyNoTerminal}
	}
	if err := oneOrTwoCards(c.Env.CardPorts); err != nil {
		return err
	}
	src, err := prompt.NewSource(terminal)
	if err != nil {
		return err
	}
	in.Company = ceremony.CompanyRunIn{
		Prompts:       companyPrompts{src: src, plan: plan, in: c.Env.Stdin, out: c.Env.Stderr, term: c.Env.Term},
		Management:    managementBySerial(c.Env.CardPorts, c.Env.ManagementOpener),
		Open:          c.Env.RootCardOpener,
		Sign:          c.Env.MainKeySignOpener,
		Birth:         c.Env.CompanyBirthOpener,
		SignKey:       c.Env.CompanyKeyOpener,
		RevocationDir: c.FlagString(flagRevocationDir),
	}
	return nil
}

// oneOrTwoCards refuses a company's birth unless one or two USB ports hold a card: both root cards, or one of them, and the run then asks for the
// swaps.
func oneOrTwoCards(list CardPorts) error {
	ports, err := list()
	switch {
	case err != nil:
		return fmt.Errorf("the connected cards could not be listed, and nothing was written: %w", err)
	case len(ports) > 2:
		return UsageError{Msg: connectedAt(ports) + ": leave only the two root cards connected, or one of them, and run this command again (none was opened)"}
	case len(ports) == 0:
		return UsageError{Msg: "no card is connected: connect both root cards, or one of them, and run this command again"}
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
		if k.Answer.Path == path {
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
		id := "public key SHA-256 " + k.Pin
		if k.Fingerprint != "" {
			id = "fingerprint " + k.Fingerprint + ", " + id
		}
		keys[i] = prompt.CompanyKey{Label: jsonset.EscapeExact(k.Label), Card: jsonset.EscapeExact(k.Card), Serial: jsonset.EscapeExact(k.Serial),
			Slot: jsonset.EscapeExact(k.Slot), Kind: kind, ID: jsonset.EscapeExact(id)}
	}
	return p.src.CompanyYes(ctx, keys)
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
