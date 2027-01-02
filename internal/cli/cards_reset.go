package cli

import (
	"context"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"ritueel.id/ritueel/internal/cardreset"
	"ritueel.id/ritueel/internal/cardview"
	"ritueel.id/ritueel/internal/jsonset"
)

var cardResetSpec = spec{
	name:      "reset",
	usage:     "empty one part of a card, after you read what is lost and typed the name of the card",
	argsUsage: "[CARD] gpg|piv|passkeys",
	run:       runCardReset,
	secrets:   opensSecrets,
}

// notBuiltParts are the parts that this version does not empty, with the tool of the maker that does.
var notBuiltParts = map[string]string{
	"piv":      "ritueel does not empty the PIV part of a card in this version. The tool of the card maker does: ykman piv reset.",
	"passkeys": "ritueel does not empty passkeys in this version. The tool of the card maker does: ykman fido reset.",
}

func runCardReset(ctx context.Context, c *Call) (*Result, error) {
	usage := UsageError{Msg: "cards reset needs the name of a card and then the part, gpg, piv or passkeys; without a name it takes the only plugged card"}
	if len(c.Args) < 1 || len(c.Args) > 2 {
		return nil, usage
	}
	part, name := c.Args[len(c.Args)-1], ""
	if len(c.Args) == 2 {
		name = c.Args[0]
	}
	if words, ok := notBuiltParts[part]; ok {
		return nil, Refusal{Reasons: []string{cardreset.ReasonNotBuilt}, Msg: words +
			" It does not know which keys are in use, so check your records first. Nothing was deleted."}
	}
	if part != "gpg" {
		return nil, usage
	}
	ctx, err := c.protect(ctx)
	if err != nil {
		return nil, err
	}
	if err := forAPerson(c, "cards reset"); err != nil {
		return nil, err
	}
	r, err := startCard(ctx, c, "cards reset", true)
	if err != nil {
		return nil, err
	}
	p, err := r.target(name)
	if err != nil {
		return nil, err
	}
	if r.listed(p.who.Serial).name == "" {
		if _, err := r.giveName(ctx, p); err != nil {
			return nil, err
		}
	}
	q, err := cardreset.Look(ctx, r.options(p, cardview.PartOpenPGP))
	if err != nil {
		return nil, cardError(err, "Nothing was deleted.")
	}
	page := q.Page()
	for _, l := range page.Text() {
		if l.Warning {
			r.say(notKnownMark + l.Text)
		} else {
			r.say(l.Text)
		}
	}
	first, err := r.line(ctx, "Name of the card (it is not shown): ")
	if err != nil {
		return nil, err
	}
	named, err := q.Name(string(first))
	if err != nil {
		r.say("What you typed is not the name of the card, so nothing was changed on it.")
		return nil, NotConfirmed{}
	}
	second := ""
	if page.SecondLine != "" {
		line, err := r.line(ctx, "Type "+jsonset.Escape(page.SecondLine)+" (it is not shown): ")
		if err != nil {
			return nil, err
		}
		second = string(line)
	}
	yes, err := named.Yes(page, second)
	if err != nil {
		r.say("What you typed is not the second line that was asked for, so nothing was changed on the card.")
		return nil, NotConfirmed{}
	}
	result, err := r.finish(ctx, yes)
	if err != nil {
		return nil, cardError(err, result.Words)
	}
	return &Result{ExitCode: ExitOK, Warnings: r.l.warnings(), Text: jsonset.Escape(strings.TrimSpace(result.Words)) + "\n"}, nil
}

// finish does the act of a yes to its end. From here a signal, as of Ctrl-C or of a closed terminal, does not end the
// program: a stop between two tries of a PIN leaves the worst card.
func (r *cardRun) finish(ctx context.Context, yes *cardreset.Yes) (cardreset.Result, error) {
	signals := make(chan os.Signal, 8)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer signal.Stop(signals)
	r.say("ritueel works on the card. Do not take the card out. It cannot be stopped now.")
	return yes.Do(context.WithoutCancel(ctx))
}
