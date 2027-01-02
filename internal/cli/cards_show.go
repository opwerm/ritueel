package cli

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"ritueel.id/ritueel/internal/cardfacts"
	"ritueel.id/ritueel/internal/cardreset"
	"ritueel.id/ritueel/internal/cardview"
	"ritueel.id/ritueel/internal/jsonset"
)

var cardShowSpec = spec{
	name:      "show",
	usage:     "show what is on a plugged card and what can be done with it; no PIN is sent",
	argsUsage: "[CARD]",
	run:       runCardShow,
	secrets:   opensSecrets,
}

// notKnownMark stands before a line that the app shows with a warning sign.
const notKnownMark = "NOT KNOWN: "

// choose is the card of cards show: with several plugged and no name, the person picks one by its number.
func (r *cardRun) choose(ctx context.Context) (pluggedCard, error) {
	if len(r.plugged) < 2 || r.src == nil {
		return r.only()
	}
	r.say("Several cards are plugged in:")
	for i, p := range r.plugged {
		r.say(cardfacts.NumberedCard(i+1, r.what(p)))
	}
	line, err := r.line(ctx, "Type a number (it is not shown): ")
	if err != nil {
		return pluggedCard{}, err
	}
	n, err := strconv.Atoi(string(line))
	if err != nil || n < 1 || n > len(r.plugged) {
		return pluggedCard{}, NotConfirmed{}
	}
	return r.plugged[n-1], nil
}

func runCardShow(ctx context.Context, c *Call) (*Result, error) {
	if len(c.Args) > 1 {
		return nil, UsageError{Msg: "cards show takes one argument, the name of a card"}
	}
	ctx, err := c.protect(ctx)
	if err != nil {
		return nil, err
	}
	if err := forAPerson(c, "cards show"); err != nil {
		return nil, err
	}
	r, err := startCard(ctx, c, "cards show", false)
	if err != nil {
		return nil, err
	}
	var p pluggedCard
	if len(c.Args) == 1 {
		p, err = r.named(c.Args[0])
	} else {
		p, err = r.choose(ctx)
	}
	if err != nil {
		return nil, err
	}
	card := r.listed(p.who.Serial)
	st, err := r.state(ctx, p)
	if err != nil {
		return nil, err
	}

	var b strings.Builder
	line := func(words ...string) {
		for _, w := range words {
			if w != "" {
				b.WriteString(jsonset.Escape(w) + "\n")
			}
		}
	}
	line("Your cards")
	if card.name != "" {
		line("The card " + card.name + ".")
	} else {
		line("A YubiKey without a name. To give it one: ritueel cards name NAME")
	}
	marked := r.l.list != nil && r.l.list.list != nil && r.l.list.list.NeverEmpty(p.who.Serial.String())
	if st.seen == nil {
		line(st.why...)
		return &Result{ExitCode: ExitOK, Warnings: r.l.warnings(), Text: b.String()}, nil
	}
	got := st.seen
	marked = marked || got.Facts.NeverEmpty == cardview.Yes
	if st.waiting {
		line(cardfacts.WaitingWords)
	}

	line("", "What it is")
	firmware := fmt.Sprintf("%d.%d.%d", got.Info.Firmware[0], got.Info.Firmware[1], got.Info.Firmware[2])
	for _, row := range cardfacts.About(got.Info, got.Part, firmware, "", c.Env.Now) {
		line("  " + row.Name + ": " + row.Text)
	}
	part := func(name string, v cardview.PartView, why []string) {
		b.WriteString("\n" + name + "\n")
		for _, l := range v.Lines {
			mark := "  "
			if l.Answer == cardview.UnknownKey || l.Answer == cardview.CouldNotSee {
				mark += notKnownMark
			}
			line(mark + l.Text)
		}
		if v.Summary != "" {
			line("  " + v.Summary)
		}
		for _, w := range why {
			line("  " + w)
		}
	}
	// a part that is not built refuses before anything is read, with the words of the engine
	var pivWhy []string
	if _, err := cardreset.Look(ctx, r.options(p, cardview.PartPIV)); err != nil {
		pivWhy, _ = cardreset.Lines(err)
	}
	part("PIV part", got.View.PIV, pivWhy)
	gpg := got.View.OpenPGP
	if got.Part.Off {
		gpg.Lines, gpg.Summary = nil, cardfacts.SummaryOfOff(got.Part.Words())
	}
	var why []string
	if marked {
		why = append(why, "You marked this card: never empty it. To take the mark away: ritueel cards keep CARD --off")
	}
	for _, refusal := range got.View.OpenPGP.Verdict.Refusals {
		why = append(why, refusal.Words+" "+refusal.WayOut)
	}
	if card.name == "" {
		why = append(why, "This card has no name in your list. You type the name to say yes, so ritueel cards reset asks for one first.")
	}
	part("GPG part", gpg, why)
	b.WriteString("\nPasskeys\n")
	if got.View.Passkeys.Summary != "" {
		line("  " + got.View.Passkeys.Summary)
	}
	line("  " + cardfacts.PasskeyWords)

	b.WriteString("\nPINs\n")
	for _, row := range st.rows {
		line("  " + row.Name + ": " + row.Text)
	}
	if !st.waiting {
		target := card.name
		if target != "" {
			target += " "
		}
		line("", "What you can do", "  ritueel cards test "+target+"pin|puk|gpg-pin|gpg-admin-pin",
			"  ritueel cards change "+target+"pin|puk|gpg-pin|gpg-admin-pin", "  ritueel cards reset "+target+"gpg")
	}
	return &Result{ExitCode: ExitOK, Warnings: r.l.warnings(), Text: b.String()}, nil
}
