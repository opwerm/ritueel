package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/prompt"
	"ritueel.id/ritueel/internal/wanted"
)

// PINUnlockOpener is the form of [ceremony.PINUnlockIn.Open].
type PINUnlockOpener func(ctx context.Context, serial uint32, row int) (ceremony.PINUnlockCard, error)

// unlockSpec is ritueel cards unlock: a new PIN for a root card whose PIN has no try left (record 0003, rule 21).
var unlockSpec = spec{
	name:      "unlock",
	usage:     "give a root card that is locked a new PIN; its keys stay, and ritueel opens the locked file of the card with your passphrase",
	argsUsage: "CARD",
	run:       runUnlock,
	secrets:   opensSecrets,
}

// noTerminalForUnlock is the usage error of an unlock without a terminal.
const noTerminalForUnlock = "the passphrase and the new PIN are typed at a terminal only, and standard input is not a terminal: run it at a terminal"

func runUnlock(ctx context.Context, c *Call) (*Result, error) {
	if len(c.Args) != 1 {
		return nil, UsageError{Msg: "cards unlock needs one argument, the name of a root card; ritueel cards lists the names"}
	}
	ctx, err := c.protect(ctx)
	if err != nil {
		return nil, err
	}
	terminal := terminalOf(c)
	if !terminal.IsTerminal() {
		return nil, UsageError{Msg: noTerminalForUnlock}
	}
	l, err := lookAround(ctx, c)
	if err != nil {
		return nil, err
	}
	cards := l.cards()
	card, err := rootCardNamed(cards, c.Args[0])
	if err != nil {
		return nil, cmp.Or(otherCardWords(cards, c.Args[0]), err)
	}
	in, err := bundleOfCard(ctx, card, c.Args[0])
	if err != nil {
		return nil, applyError(err)
	}
	fsys, err := fsx.OpenFS(in.path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = fsys.Close() }() // it was opened to read only
	src, err := prompt.NewSource(terminal)
	if err != nil {
		return nil, err
	}
	done, err := ceremony.UnlockRootPIN(ctx, ceremony.PINUnlockIn{
		FS: fsys, Card: in.card.name, Serial: card.serial, Row: wanted.FirstBundleRow, Open: c.Env.PINUnlockOpener,
		Passphrase: func(ctx context.Context, words []string, _ string, again bool) ([]byte, error) {
			return src.UnlockPassphrase(ctx, words, again)
		},
		NewPIN: func(ctx context.Context, why string) ([]byte, error) {
			return src.UnlockNewPIN(ctx, in.card.name, why)
		},
		Confirm: src.UnlockConfirm,
	})
	if err != nil {
		return nil, applyError(err)
	}
	keys := "It holds no key yet."
	switch {
	case done.Keys == 1:
		keys = "Its key is the same as before."
	case done.Keys > 1:
		keys = fmt.Sprintf("Its %d keys are the same as before.", done.Keys)
	}
	return &Result{ExitCode: ExitOK, Warnings: l.warnings(), Text: fmt.Sprintf(
		"%s is unlocked and has the new PIN, with all its tries. %s\nNothing was signed, and nothing was written. Note the new PIN where you will find it.\n",
		jsonset.EscapeExact(in.card.name), keys)}, nil
}

// otherCardWords is the error for a card of the name that is no root card, and nil when there is none.
func otherCardWords(cards []oneCard, name string) error {
	at := slices.IndexFunc(cards, func(c oneCard) bool {
		return c.name == name || slices.ContainsFunc(c.held, func(h heldBy) bool { return h.card.name == name })
	})
	if at < 0 {
		return nil
	}
	if cards[at].kind == wanted.CardServer {
		return UsageError{Msg: fmt.Sprintf("%s is the card of a server, and cards unlock is for root cards only; nothing was sent to a card", name)}
	}
	return UsageError{Msg: fmt.Sprintf("%s is a day-to-day card, and cards unlock is for root cards only; nothing was sent to a card. "+
		"Its keys are still on it. Today you unlock its PIN by hand: open its locked file under sealed/cards/ with age -d, "+
		"and use the Admin PIN in it with ykman openpgp access unblock-pin --admin-pin or gpg --card-edit. "+
		"If ritueel did not set up this card, use the Admin PIN that you set yourself", name)}
}

// bundleOfCard is the one folder of the person whose ceremony set up the card.
func bundleOfCard(ctx context.Context, card oneCard, name string) (heldBy, error) {
	var found []heldBy
	var not error
	for _, h := range card.held {
		if h.card.name == "" {
			h.card.name = name
		}
		err := func() error {
			fsys, err := fsx.OpenFS(h.path)
			if err != nil {
				return err
			}
			defer func() { _ = fsys.Close() }() // it was opened to read only
			return ceremony.SetUpRootCard(ctx, fsys, h.card.name, card.serial)
		}()
		var refused *ceremony.RefusedError
		if errors.As(err, &refused) && slices.Contains(refused.Reasons, ceremony.ReasonCardOfOtherKeys) {
			not = cmp.Or(not, err)
			continue
		}
		if err != nil {
			return heldBy{}, err
		}
		found = append(found, h)
	}
	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		return heldBy{}, cmp.Or(not, error(UsageError{Msg: fmt.Sprintf("no folder of your keys has a card file for %+q; name the folder with --dir", name)}))
	}
	var paths []string
	for _, h := range found {
		paths = append(paths, jsonset.EscapeExact(h.path))
	}
	return heldBy{}, UsageError{Msg: fmt.Sprintf("%d folders have a locked file for %+q: %s. Name the one that set up the card last with --dir", len(found), name, strings.Join(paths, ", "))}
}
