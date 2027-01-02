package cli

import (
	"context"
	"crypto/subtle"
	"errors"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/cardfacts"
	"ritueel.id/ritueel/internal/cardview"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/jsonset"
)

var cardTestSpec = spec{
	name:      "test",
	usage:     "type a PIN of a card and let the card say whether it is right",
	argsUsage: "[CARD] pin|puk|gpg-pin|gpg-admin-pin",
	run:       func(ctx context.Context, c *Call) (*Result, error) { return runCardPIN(ctx, c, false) },
	secrets:   opensSecrets,
}

var cardChangeSpec = spec{
	name:      "change",
	usage:     "give a card a new PIN: you type the old one, then the new one twice",
	argsUsage: "[CARD] pin|puk|gpg-pin|gpg-admin-pin",
	run:       func(ctx context.Context, c *Call) (*Result, error) { return runCardPIN(ctx, c, true) },
	secrets:   opensSecrets,
}

// cardPINWords are the words of the command line for the PINs of a card.
var cardPINWords = map[string]string{"pin": ceremony.HandPIV, "puk": ceremony.HandPUK, "gpg-pin": ceremony.HandGPG, "gpg-admin-pin": ceremony.HandGPGAdmin}

// rowOf is the row of the PIN when the act is offered, and else why it is not.
func rowOf(st *cardState, pin string, change bool) (ceremony.HandRow, error) {
	if st.seen == nil {
		return ceremony.HandRow{}, BackendRefusal{Reasons: []string{reasonNoCard}, Msg: strings.Join(st.why, " ")}
	}
	if st.waiting {
		return ceremony.HandRow{}, Refusal{Reasons: []string{cardview.ReasonInPlan}, Msg: cardfacts.WaitingWords}
	}
	i := slices.IndexFunc(st.rows, func(r ceremony.HandRow) bool { return r.PIN == pin })
	if i < 0 {
		return ceremony.HandRow{}, Refusal{Reasons: []string{reasonPartOff}, Msg: "This part of the card is not there, or it is switched off. " + ceremony.SaidNothing}
	}
	row := st.rows[i]
	if change && row.Change || !change && row.Test {
		return row, nil
	}
	msg := row.Name + ": " + row.Text + " " + ceremony.SaidNothing
	var code string
	switch {
	case row.Left == 0:
		code = ceremony.HandCodeLocked
	case row.Left == 1:
		code = ceremony.HandCodeTriesLow
	case row.Left < 0:
		return row, BackendRefusal{Reasons: []string{reasonNoCard}, Msg: msg}
	case row.Factory:
		code = ceremony.HandCodeDefault
	default:
		return row, Refusal{Reasons: []string{ceremony.CodePINNotSent}, Msg: msg}
	}
	return row, BackendRefusal{Reasons: []string{code}, Msg: msg}
}

// notSent is the end for a typed value that goes to no card.
func notSent(words string) error {
	return BackendRefusal{Reasons: []string{ceremony.CodePINNotSent}, Msg: words}
}

// secret asks one value. An empty line is no entry, unless mayBeEmpty.
func (r *cardRun) secret(ctx context.Context, question string, mayBeEmpty bool) ([]byte, error) {
	value, err := r.line(ctx, question)
	if err != nil {
		return nil, err
	}
	if len(value) == 0 && !mayBeEmpty {
		r.say(ceremony.SaidNothing)
		return nil, NotConfirmed{}
	}
	if ceremony.HandTypedByAYubiKey(value) {
		clear(value)
		return nil, notSent(ceremony.SaidTyped)
	}
	return value, nil
}

func runCardPIN(ctx context.Context, c *Call, change bool) (*Result, error) {
	word := "cards test"
	if change {
		word = "cards change"
	}
	usage := UsageError{Msg: word + " needs the name of a card and then one of pin, puk, gpg-pin and gpg-admin-pin; without a name it takes the only plugged card"}
	if len(c.Args) < 1 || len(c.Args) > 2 {
		return nil, usage
	}
	pin, ok := cardPINWords[c.Args[len(c.Args)-1]]
	if !ok {
		return nil, usage
	}
	name := ""
	if len(c.Args) == 2 {
		name = c.Args[0]
	}
	ctx, err := c.protect(ctx)
	if err != nil {
		return nil, err
	}
	if err := forAPerson(c, word); err != nil {
		return nil, err
	}
	r, err := startCard(ctx, c, word, true)
	if err != nil {
		return nil, err
	}
	p, err := r.target(name)
	if err != nil {
		return nil, err
	}
	if name == "" {
		if name = r.listed(p.who.Serial).name; name == "" {
			if name, err = r.giveName(ctx, p); err != nil {
				return nil, err
			}
		}
	}
	st, err := r.state(ctx, p)
	if err != nil {
		return nil, err
	}
	row, err := rowOf(st, pin, change)
	if err != nil {
		return nil, err
	}
	lines := ceremony.HandLines(row, change, st.owners, st.unknown)
	what := ceremony.HandPINNames[pin]
	title := "Test the " + what + " of " + name
	if change {
		title = "Change the " + what + " of " + name
	}
	r.say(append([]string{title + "."}, lines...)...)

	var current, next, again []byte
	defer func() { clear(current); clear(next); clear(again) }()
	of := " " + what + " of " + jsonset.EscapeExact(name) + " (it is not shown): "
	// A value that the card says is the factory one is not typed (record 0003, rule 14).
	if !row.Factory {
		question, emptyAllowed := "The"+of, change && pin == ceremony.HandGPGAdmin
		if change {
			question = "Old" + of
		}
		if emptyAllowed {
			r.say(ceremony.HandEmptyAnswerWords)
		}
		if current, err = r.secret(ctx, question, emptyAllowed); err != nil {
			return nil, err
		}
		// An empty line sends the factory PIN: not to a card with few tries.
		if ceremony.HandFewForEmpty(row, change, current) {
			return nil, notSent(ceremony.SaidFewForEmpty)
		}
	}
	if change {
		if next, err = r.secret(ctx, "New"+of, false); err != nil {
			return nil, err
		}
		if again, err = r.secret(ctx, "The same new"+of, false); err != nil {
			return nil, err
		}
		if subtle.ConstantTimeCompare(next, again) != 1 {
			return nil, notSent(ceremony.SaidNotSame)
		}
	}
	// A question can stand for long, so the card is read again before anything is sent.
	st2, err := r.state(ctx, p)
	if err != nil {
		return nil, err
	}
	now, err := rowOf(st2, pin, change)
	if err != nil || now.Factory != row.Factory {
		return nil, Refusal{Reasons: []string{reasonCardMoved}, Msg: ceremony.SaidMoved}
	}
	if ceremony.HandFewForEmpty(now, change, current) {
		return nil, notSent(ceremony.SaidFewForEmpty)
	}
	var end ceremony.HandEnd
	serial := p.who.Serial
	switch pin {
	case ceremony.HandPIV, ceremony.HandPUK:
		end = ceremony.RunHandPIV(ctx, c.Env.Cards.HandPIV, uint32(serial), st2.seen.Info, nil, pin == ceremony.HandPUK, change, st2.notKept, current, next)
	default:
		end = ceremony.RunHandGPG(ctx, c.Env.Cards.DayHand, serial, nil, pin == ceremony.HandGPGAdmin, change, st2.notKept, current, next)
	}
	words := end.Words()
	switch code := end.Code(); {
	case end.Err == nil:
		return &Result{ExitCode: ExitOK, Warnings: r.l.warnings(), Text: words + "\n"}, nil
	case code != "":
		return nil, BackendRefusal{Reasons: []string{code}, Msg: words}
	}
	// the cause is not said: a text of a layer below can hold a serial number
	return nil, errors.New(words)
}
