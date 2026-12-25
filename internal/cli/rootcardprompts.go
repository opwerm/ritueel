package cli

import (
	"context"
	"errors"
	"fmt"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/prompt"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/usbreader"
)

// The usage errors of apply of the adoption of a root card.
const (
	rootCardNoDescriptor = "this apply adopts a root card, and the passphrase of its sealed file is typed at a terminal: leave --passphrase-fd out"
	rootCardNoTerminal   = "this apply adopts a root card, which asks for a passphrase, the PUK and the management key at a terminal only, and standard input is not a terminal: run it at a terminal"
	rootCardNoCard       = "no card is connected: plug in the root card that the plan names and run this command again"
)

// ManagementOpener is the form of [usbreader.OpenManagement].
type ManagementOpener func(usbreader.Choice, mgmtapp.Options) (*mgmtapp.Session, error)

// RootCardOpener is the form of [ceremony.RootCardIn.Open].
type RootCardOpener func(ctx context.Context, serial uint32, row int) (ceremony.RootCard, error)

// rootCardRunIn gives the RunIn of the adoption of a root card the way to reach the card and to ask the person. It judges, before anything is
// written or asked, the command line, that this program can reach a card and that there is a terminal. No key file is opened.
func rootCardRunIn(c *Call, in *ceremony.RunIn) error {
	if c.FlagSet(flagPassphraseFD) {
		return UsageError{Msg: rootCardNoDescriptor}
	}
	if c.Env.CardPorts == nil || c.Env.ManagementOpener == nil {
		return errors.New("this program cannot reach a smart card, and this apply adopts one; nothing was written")
	}
	terminal := terminalOf(c)
	if !terminal.IsTerminal() {
		return UsageError{Msg: rootCardNoTerminal}
	}
	src, err := prompt.NewSource(terminal)
	if err != nil {
		return err
	}
	in.RootCard = ceremony.RootCardIn{
		Prompts:    rootCardPrompts{src: src},
		Open:       c.Env.RootCardOpener,
		Management: managementOpening(c.FlagString(flagCardPort), c.Env.CardPorts, c.Env.ManagementOpener),
	}
	return nil
}

// managementOpening returns the way to open the management application of the root card: at the named port, or at the only one there is, as
// [cardOpening] chooses. The port of the first opening is kept, so every later one is of the same card, by port and serial number.
func managementOpening(port string, list CardPorts, open ManagementOpener) func(context.Context, openpgpapp.Serial) (ceremony.ManagementSession, error) {
	return func(ctx context.Context, serial openpgpapp.Serial) (ceremony.ManagementSession, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ports, err := list()
		if err != nil {
			return nil, fmt.Errorf("the connected cards could not be listed: %w", err)
		}
		if port == "" && len(ports) == 0 {
			return nil, UsageError{Msg: rootCardNoCard}
		}
		chosen, err := choosePort(port, ports)
		if err != nil {
			return nil, err
		}
		s, err := open(usbreader.Choice{Port: chosen, Serial: serial.String()}, mgmtapp.Options{})
		switch {
		case errors.Is(err, usbreader.ErrBusy):
			return nil, BackendRefusal{Reasons: []string{reasonCardHeld}, Msg: "another program holds the card at USB port " +
				chosen + ", such as scdaemon of GnuPG or a PC/SC service; to let go of it, run `gpgconf --kill scdaemon` " +
				"or end that service, then run this command again (ritueel does not do that for you)"}
		case errors.Is(err, openpgpapp.ErrWrongSerial):
			// The error of the layer holds both serial numbers, so none of its text is taken over.
			return nil, Refusal{Reasons: []string{reasonCardUnknown}, Msg: "the card at USB port " + chosen +
				" is not the root card that this ceremony is for; it was only asked which card it is"}
		case err != nil:
			return nil, fmt.Errorf("the card at USB port %s could not be opened: %w", chosen, err)
		}
		port = chosen
		return s, nil
	}
}

// rootCardPrompts is [ceremony.RootCardPrompts] at a terminal.
type rootCardPrompts struct{ src *prompt.Source }

func (p rootCardPrompts) NewPassphrase(ctx context.Context) ([]byte, error) {
	return p.src.NewRootCardPassphrase(ctx)
}

func (p rootCardPrompts) SealedPassphrase(ctx context.Context, path string, _ bool) ([]byte, error) {
	return p.src.StoppedRootCardPassphrase(ctx, jsonset.EscapeExact(path))
}

func (p rootCardPrompts) CurrentPUK(ctx context.Context, before bool) ([]byte, error) {
	return p.src.RootCardPUK(ctx, before)
}

func (p rootCardPrompts) CurrentManagementKey(ctx context.Context, before bool) ([]byte, error) {
	return p.src.RootCardManagementKey(ctx, before)
}
