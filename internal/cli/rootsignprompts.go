package cli

import (
	"context"
	"errors"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/prompt"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
)

// The words of the usage errors of an apply that the published key on a root card signs.
const (
	rootSignNoDescriptor = "this apply is signed by a root card, whose PIN is only typed at a terminal, and it opens no key file: leave --passphrase-fd out"
	rootSignNoTerminal   = "this apply is signed by a root card, whose PIN is only typed at a terminal, and standard input is not a terminal: run it at a terminal"
)

// RootSignOpener is the form of [ceremony.RootSignIn.Open].
type RootSignOpener func(ctx context.Context, serial uint32, row int) (ceremony.RootSignCard, error)

// rootSignPrompts is [ceremony.RootSignerPrompts] at a terminal.
type rootSignPrompts struct{ src *prompt.Source }

// PIN asks for the PIN of the root card with the name and the serial.
func (p rootSignPrompts) PIN(ctx context.Context, card, serial string) ([]byte, error) {
	return p.src.RootSignPIN(ctx, card, serial)
}

// rootChangeRunIn gives the RunIn of a binding under the published key the way to reach the root card, and, when a day
// card makes keys, that card. --card-port names the day card only: the root card is found by its serial. No key file is
// opened.
func rootChangeRunIn(c *Call, in *ceremony.RunIn, console *ceremony.Console, makes bool) error {
	if c.FlagSet(flagPassphraseFD) {
		return UsageError{Msg: rootSignNoDescriptor}
	}
	terminal := terminalOf(c)
	if !terminal.IsTerminal() {
		return UsageError{Msg: rootSignNoTerminal}
	}
	var src *prompt.Source
	var err error
	if makes {
		if c.Env.CardPorts == nil || c.Env.CardOpener == nil {
			return errors.New("this program cannot reach a smart card, and this apply makes a key on a card; nothing was written")
		}
		src, err = cardInputs(c, in, console)
	} else {
		src, err = prompt.NewSource(terminal)
	}
	if err != nil {
		return err
	}
	if open := in.OpenCard; open != nil {
		// the root card may be plugged in too, so the words of a choice of the port name the day card
		in.OpenCard = func(ctx context.Context, serial openpgpapp.Serial) (daycard.Session, error) {
			s, err := open(ctx, serial)
			var usage UsageError
			if errors.As(err, &usage) {
				err = UsageError{Msg: usage.Msg + "; the port is that of the day card, and the root card is found by its serial number"}
			}
			return s, err
		}
	}
	// the passphrase of the backup of an encryption key is typed at the same terminal, twice for a new one
	if in.Plan.MakesEncryptionKey() {
		in.Encryption = ceremony.EncryptionIn{Prompts: backupPrompts{src: src, underPublished: true}}
		in.PassphrasesAgain = true
	}
	in.RootSign = ceremony.RootSignIn{Prompts: rootSignPrompts{src: src}, Open: c.Env.RootSignOpener}
	return nil
}
