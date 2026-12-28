package cli

import (
	"context"
	"errors"
	"strings"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/prompt"
	"ritueel.id/ritueel/internal/smartcard/apdu"
)

// The usage errors of apply of the set-up of a card.
const (
	setupNoDescriptor = "this apply sets up a card, and the passphrase of the new sealed file is typed twice at a terminal: leave --passphrase-fd out"
	setupNoTerminal   = "this apply sets up a card, which asks for a passphrase and the Admin PIN at a terminal only, and standard input is not a terminal: run it at a terminal"
)

// setupRunIn gives the RunIn of the set-up of a card the way to open the card and to ask the person. It judges, before anything is written or asked, the
// command line, that this program can reach a card and that there is a terminal. No key file is opened, so --key-dir is not read.
func setupRunIn(c *Call, in *ceremony.RunIn, console *ceremony.Console) error {
	if c.FlagSet(flagPassphraseFD) {
		return UsageError{Msg: setupNoDescriptor}
	}
	if c.Env.CardPorts == nil || c.Env.CardOpener == nil {
		return errors.New("this program cannot reach a smart card, and this apply sets one up; nothing was written")
	}
	terminal := terminalOf(c)
	if !terminal.IsTerminal() {
		return UsageError{Msg: setupNoTerminal}
	}
	src, err := prompt.NewSource(terminal)
	if err != nil {
		return err
	}
	in.OpenCard = cardOpening(c.FlagString(flagCardPort), c.Env.CardPorts, c.Env.CardOpener, plannedCard(in))
	in.Setup = ceremony.SetupIn{Prompts: setupPrompts{src: src, console: console}}
	return nil
}

// setupPromptsFor is prompts, told which card the set-up is of, and whether it is one of the published key.
func setupPromptsFor(prompts ceremony.SetupPrompts, setup *files.CardSetup) ceremony.SetupPrompts {
	if p, ok := prompts.(setupPrompts); ok {
		p.underPublished, p.card, p.serial = setup.Published != "", setup.Card, setup.Serial
		return p
	}
	return prompts
}

// setupPrompts is [ceremony.SetupPrompts] at a terminal.
type setupPrompts struct {
	src     *prompt.Source
	console *ceremony.Console
	// underPublished is true for a card of the published key, which has no key file.
	underPublished bool
	// card and serial are the name and the serial number of the card of the set-up, for the questions for its PIN.
	card, serial string
}

func (p setupPrompts) NewPassphrase(ctx context.Context) ([]byte, error) {
	return p.src.NewSealedPassphrase(ctx, p.underPublished)
}

func (p setupPrompts) SealedPassphrase(ctx context.Context, path string, _ bool) ([]byte, error) {
	return p.src.SealedPassphrase(ctx, jsonset.EscapeExact(path))
}

func (p setupPrompts) WhichAdminPIN(ctx context.Context, before bool) (ceremony.AdminPINAnswer, error) {
	choice, err := p.src.WhichAdminPIN(ctx, before)
	if err != nil {
		return 0, err
	}
	switch choice {
	case prompt.ChoiceFactory:
		return ceremony.AdminPINFactory, nil
	case prompt.ChoiceSealed:
		return ceremony.AdminPINSealed, nil
	case prompt.ChoiceOther:
		return ceremony.AdminPINTyped, nil
	}
	return 0, nil
}

// CurrentAdminPIN asks for the PIN. After one of a length or with a character that no card takes it asks again, at most [pinTries] times in all; no PIN
// was sent to the card then.
func (p setupPrompts) CurrentAdminPIN(ctx context.Context, before bool) (apdu.Secret, bool, error) {
	ask := p.src.CurrentAdminPIN
	if before {
		ask = p.src.AdminPINBeforeSetUp
	}
	for i := 1; ; i++ {
		pin, empty, err := ask(ctx, jsonset.EscapeExact(p.card), jsonset.EscapeExact(p.serial))
		if i >= pinTries || !errors.Is(err, prompt.ErrPINLength) && !errors.Is(err, prompt.ErrPINCharacter) {
			return pin, empty, err
		}
		left := "two more times"
		if pinTries-i == 1 {
			left = "once more"
		}
		p.console.Err("%s; no PIN was sent to the card; you can type it %s", strings.TrimPrefix(err.Error(), "prompt: "), left)
	}
}
