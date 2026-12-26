package cli

import (
	"context"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/prompt"
)

// The usage errors of apply of an answer to a request for card secrets.
const (
	cardAnswerNoDescriptor = "this apply answers a request for card secrets, and its passphrases are typed at a terminal: leave --passphrase-fd out"
	cardAnswerNoTerminal   = "this apply answers a request for card secrets, which asks for passphrases at a terminal only, and standard input is not a terminal: run it at a terminal"
)

// cardAnswerRunIn gives the RunIn of an answer the way to ask the person. It judges the command line and that there is a terminal, before anything
// is written or asked. No key file and no card is opened.
func cardAnswerRunIn(c *Call, in *ceremony.RunIn) error {
	if c.FlagSet(flagPassphraseFD) {
		return UsageError{Msg: cardAnswerNoDescriptor}
	}
	terminal := terminalOf(c)
	if !terminal.IsTerminal() {
		return UsageError{Msg: cardAnswerNoTerminal}
	}
	src, err := prompt.NewSource(terminal)
	if err != nil {
		return err
	}
	in.CardAnswer = ceremony.CardAnswerIn{Prompts: cardAnswerPrompts{src: src}}
	return nil
}

// cardAnswerPrompts is [ceremony.CardAnswerPrompts] at a terminal.
type cardAnswerPrompts struct{ src *prompt.Source }

func (p cardAnswerPrompts) SourcePassphrase(ctx context.Context, path string, _ bool) ([]byte, error) {
	return p.src.CardAnswerSourcePassphrase(ctx, jsonset.EscapeExact(path))
}

func (p cardAnswerPrompts) NewHandOverPassphrase(ctx context.Context) ([]byte, error) {
	return p.src.NewHandOverPassphrase(ctx)
}
