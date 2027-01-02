package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	ucli "github.com/urfave/cli/v3"

	"ritueel.id/ritueel/internal/app"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/owners"
)

// The flags of cards look: the name of the cover, and the person's own words. --look is a flag of keys publish too, which
// the offline build leaves out, so this word has its own name for it.
const (
	flagCover = "look"
	flagNote  = "note"
)

// cardLookSpec is ritueel cards look: how a card looks, as the person says it. It is a help to tell cards apart and no
// proof: nothing is decided by it, and no record holds it.
var cardLookSpec = spec{
	name:      "look",
	usage:     "show or say how a card looks, so that you can tell your cards apart; only the list of your owners keeps it, and no card is needed",
	argsUsage: "CARD [--look NAME] [--note WORDS]",
	flags: func() []ucli.Flag {
		return []ucli.Flag{
			&ucli.StringFlag{Name: flagCover, Usage: "the `NAME` of the cover on the card; empty takes it away"},
			&ucli.StringFlag{Name: flagNote, Usage: "your own `WORDS` about the card, at most 30 characters; empty takes them away"},
		}
	},
	run:     runCardLook,
	secrets: opensNothing,
}

func runCardLook(ctx context.Context, c *Call) (*Result, error) {
	if len(c.Args) != 1 {
		return nil, UsageError{Msg: "cards look needs one argument, the name of a card; ritueel cards lists the names"}
	}
	l, err := lookAround(ctx, c)
	if err != nil {
		return nil, err
	}
	name := c.Args[0]
	if l.list == nil {
		return nil, UsageError{Msg: "how a card looks is kept in the list of your owners: run cards look without --dir, outside the folder of a key"}
	}
	if l.list.state != listRead {
		return nil, UsageError{Msg: "how a card looks is kept in the list of your owners, and that list is not there or cannot be used; nothing was changed"}
	}
	var found []oneCard
	for _, card := range l.cards() {
		if card.name == name && card.serial != "" {
			found = append(found, card)
		}
	}
	if len(found) != 1 {
		return nil, UsageError{Msg: fmt.Sprintf("%d cards have the name %s; ritueel cards lists the names", len(found), jsonset.EscapeExact(name))}
	}
	card := found[0]
	look, note := card.look, card.note
	change := c.FlagSet(flagCover) || c.FlagSet(flagNote)
	if c.FlagSet(flagCover) {
		look = c.FlagString(flagCover)
		if look != "" && !slices.Contains(app.Looks(""), look) {
			return nil, UsageError{Msg: "--look takes one of these names: " + strings.Join(app.Looks(""), ", ") + "; for anything else use --note"}
		}
	}
	if c.FlagSet(flagNote) {
		note = c.FlagString(flagNote)
		if err := owners.CheckWords(note); err != nil {
			return nil, UsageError{Msg: "--note: " + err.Error()}
		}
	}
	if change {
		if err := keepLook(c, card.serial, look, note); err != nil {
			return nil, err
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n  Cover: %s\n  Your words: %s\n", jsonset.EscapeExact(card.name), orNotSaid(look), orNotSaid(note))
	if change {
		b.WriteString("Kept in the list of your owners. No card was touched.\n")
	} else {
		fmt.Fprintf(&b, "\nSay it with --look NAME or --note WORDS. The names are: %s.\n", strings.Join(app.Looks(""), ", "))
	}
	return &Result{ExitCode: ExitOK, Warnings: l.warnings(), Text: b.String()}, nil
}

func orNotSaid(words string) string {
	if words == "" {
		return "not said"
	}
	return jsonset.EscapeExact(words)
}

// keepLook writes how the card looks into the list, and reads the list again when another program wrote it meanwhile.
func keepLook(c *Call, serial, look, note string) error {
	store, err := owners.Open(c.Env.Home, c.Env.ConfigDir)
	if err != nil {
		return err
	}
	for range 3 {
		var list *owners.List
		if list, err = store.Read(); err != nil {
			return fmt.Errorf("the list of your owners: %w", err)
		}
		if err = list.SetLook(serial, look, note); err != nil {
			return err
		}
		if err = store.Save(list); !errors.Is(err, owners.ErrChanged) && !errors.Is(err, owners.ErrBusy) {
			break
		}
	}
	return err
}
