package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/prompt"
	"ritueel.id/ritueel/internal/wanted"
)

// PINCheckOpener is the form of [ceremony.PINCheckIn.Open].
type PINCheckOpener func(ctx context.Context, serial uint32, row int) (ceremony.PINCheckCard, error)

// checkPINSpec is ritueel cards check-pin: the way back after a mistyped PIN of a root card.
var checkPINSpec = spec{
	name:      "check-pin",
	usage:     "type the PIN of a root card once more, after a wrong one; the right PIN gives the card all its tries again",
	argsUsage: "CARD",
	run:       runCheckPIN,
	secrets:   opensSecrets,
}

// noTerminalForPIN is the usage error of a check without a terminal.
const noTerminalForPIN = "the PIN of a root card is typed at a terminal only, and standard input is not a terminal: run it at a terminal"

func runCheckPIN(ctx context.Context, c *Call) (*Result, error) {
	if len(c.Args) != 1 {
		return nil, UsageError{Msg: "cards check-pin needs one argument, the name of a root card; ritueel cards lists the names"}
	}
	ctx, err := c.protect(ctx)
	if err != nil {
		return nil, err
	}
	terminal := terminalOf(c)
	if !terminal.IsTerminal() {
		return nil, UsageError{Msg: noTerminalForPIN}
	}
	l, err := lookAround(ctx, c)
	if err != nil {
		return nil, err
	}
	card, err := rootCardNamed(l.cards(), c.Args[0])
	if err != nil {
		return nil, err
	}
	src, err := prompt.NewSource(terminal)
	if err != nil {
		return nil, err
	}
	before, err := ceremony.CheckRootPIN(ctx, ceremony.PINCheckIn{
		Card: c.Args[0], Serial: card.serial, Row: wanted.FirstBundleRow, Open: c.Env.PINCheckOpener,
		Ask: func(ctx context.Context, words []string, _ int) ([]byte, error) {
			return src.CheckRootCardPIN(ctx, words)
		},
	})
	if errors.Is(err, prompt.ErrPINNotTerminal) {
		return nil, UsageError{Msg: noTerminalForPIN}
	}
	if err != nil {
		return nil, applyError(err)
	}
	return &Result{ExitCode: ExitOK, Warnings: l.warnings(), Text: fmt.Sprintf(
		"The card %s took the PIN. It had %d tries left and has all of them again.\nNothing else was done, and nothing was written.\n",
		jsonset.EscapeExact(c.Args[0]), before)}, nil
}

// rootCardNamed is the one root card that the folders of the person call by the name.
func rootCardNamed(cards []oneCard, name string) (oneCard, error) {
	found := slices.DeleteFunc(slices.Clone(cards), func(c oneCard) bool {
		called := c.name == name || slices.ContainsFunc(c.held, func(h heldBy) bool { return h.card.name == name })
		return !called || c.kind != wanted.CardRoot && c.kind != wanted.CardRehearsal
	})
	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		return oneCard{}, UsageError{Msg: fmt.Sprintf("no root card has the name %+q; ritueel cards lists your cards", name)}
	}
	return oneCard{}, UsageError{Msg: fmt.Sprintf("%d root cards have the name %+q; name the folder of the keys with --dir", len(found), name)}
}
