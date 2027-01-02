package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	ucli "github.com/urfave/cli/v3"

	"ritueel.id/ritueel/internal/cardfacts"
	"ritueel.id/ritueel/internal/cardreset"
	"ritueel.id/ritueel/internal/cardview"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/owners"
	"ritueel.id/ritueel/internal/prompt"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/smartcard/usbreader"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is what the commands on one card share (record 0037, rule 14): cards show, test, change, reset, name and
// keep. The words and the rules are those of the page of a card in the app.

// CardHands are how these commands reach a plugged card. Only the program sets them, to the USB reader; a test sets ones
// of its own. With no Plugs the program cannot reach a card.
type CardHands struct {
	// Plugs lists the cards that are plugged in, as [usbreader.Plugs] does, and Identify asks one which card it is.
	Plugs    func() ([]usbreader.Plug, error)
	Identify func(usbreader.Plug) (mgmtapp.Identity, error)
	// HandPIV opens a card to test or change a PIN of its PIV part. Nil is the driver of the computer.
	HandPIV ceremony.HandPINOpen
	// DayHand opens the GPG part of a card for a test or a change of a PIN. Nil offers neither.
	DayHand func(context.Context, openpgpapp.Serial) (daycard.PINActSession, error)
	// Options changes what a card is read and emptied with, for a test.
	Options func(cardreset.Options) cardreset.Options
}

// The reason codes of the end of these commands, beside those of packages cardview and cardreset.
const (
	reasonNoCard    = cardview.ReasonNotReadable
	reasonCardMoved = cardreset.ReasonChanged
	reasonNoName    = cardreset.ReasonNoName
	reasonPartOff   = cardview.ReasonPartOff
)

// pluggedCard is a card in the computer that said which one it is.
type pluggedCard struct {
	port string
	who  mgmtapp.Identity
}

// cardRun is one command on one card.
type cardRun struct {
	c   *Call
	l   *looked
	src *prompt.Source
	// plugged are the cards that said which they are, and silent counts those that did not.
	plugged []pluggedCard
	silent  int
}

// forAPerson refuses what no command on a card takes.
func forAPerson(c *Call, word string) error {
	switch {
	case c.Global.Output == OutputJSON:
		return UsageError{Msg: word + " is for a person and has no JSON output"}
	case c.Global.Dir != "":
		return UsageError{Msg: word + " takes no --dir: it looks at every folder of your list"}
	}
	return nil
}

// startCard reads the folders and asks the plugged cards which ones they are. The caller protected the process. With
// acts, a terminal is needed, and it is judged before any card is touched.
func startCard(ctx context.Context, c *Call, word string, acts bool) (*cardRun, error) {
	r := &cardRun{c: c}
	terminal := terminalOf(c)
	if acts && !terminal.IsTerminal() {
		return nil, noTerminalForCard(word)
	}
	if terminal.IsTerminal() {
		src, err := prompt.NewSource(terminal)
		if err != nil {
			return nil, err
		}
		r.src = src
	}
	var err error
	if r.l, err = lookAround(ctx, c); err != nil {
		return nil, err
	}
	hands := c.Env.Cards
	if hands.Plugs == nil || hands.Identify == nil {
		return nil, errors.New("this program cannot reach a card")
	}
	plugs, err := hands.Plugs()
	if err != nil {
		return nil, fmt.Errorf("the connected cards could not be listed: %w", err)
	}
	for _, p := range plugs {
		who, err := hands.Identify(p)
		if err != nil || who.Serial == 0 {
			r.silent++
			continue
		}
		r.plugged = append(r.plugged, pluggedCard{port: p.Port, who: who})
	}
	return r, nil
}

func noTerminalForCard(word string) error {
	return UsageError{Msg: word + " asks at a terminal only, and standard input is not a terminal: run it at a terminal"}
}

// line asks one line, with the echo off as every question of ritueel is. An entry that was ended is no yes.
func (r *cardRun) line(ctx context.Context, question string) ([]byte, error) {
	line, err := r.src.Ask(ctx, question)
	switch {
	case ctx.Err() != nil:
		clear(line)
		return nil, ctx.Err()
	case errors.Is(err, prompt.ErrInterrupted), errors.Is(err, prompt.ErrNoEntry):
		return nil, NotConfirmed{}
	case errors.Is(err, prompt.ErrNotTerminal):
		return nil, noTerminalForCard("this command")
	}
	return line, err
}

// say writes what a person reads before a question.
func (r *cardRun) say(lines ...string) {
	for _, l := range lines {
		_, _ = fmt.Fprintln(r.c.Env.Stderr, jsonset.Escape(l))
	}
}

// listed is the card of the folders and the list with the serial number, and the zero value when none has it.
func (r *cardRun) listed(serial openpgpapp.Serial) oneCard {
	key := wanted.SerialKey(serial.String())
	for _, card := range r.l.cards() {
		if card.serial != "" && wanted.SerialKey(card.serial) == key {
			return card
		}
	}
	return oneCard{}
}

func (r *cardRun) nameTaken(name string) bool {
	return slices.ContainsFunc(r.l.cards(), func(card oneCard) bool {
		return card.name == name || slices.ContainsFunc(card.held, func(h heldBy) bool { return h.card.name == name })
	})
}

// what tells a card apart without a serial number.
func (r *cardRun) what(p pluggedCard) string {
	card := r.listed(p.who.Serial)
	words := "a card without a name"
	if card.name != "" {
		words = card.name
	}
	if p.who.Firmware != ([3]byte{}) {
		words += fmt.Sprintf(", firmware %d.%d.%d", p.who.Firmware[0], p.who.Firmware[1], p.who.Firmware[2])
	}
	if card.look != "" {
		words += ", " + card.look
	}
	return words
}

func noCardThere() error {
	return BackendRefusal{Reasons: []string{reasonNoCard}, Msg: "ritueel does not find this card in the computer. Put it in."}
}

// only is the one plugged card.
func (r *cardRun) only() (pluggedCard, error) {
	switch {
	case len(r.plugged) == 1 && r.silent == 0:
		return r.plugged[0], nil
	case len(r.plugged) == 0 && r.silent > 0:
		return pluggedCard{}, BackendRefusal{Reasons: []string{reasonCardHeld}, Msg: "a card did not say which one it is. " + cardfacts.BusyWords}
	case len(r.plugged) == 0:
		return pluggedCard{}, BackendRefusal{Reasons: []string{reasonNoCard}, Msg: "Plug the card in."}
	}
	return pluggedCard{}, UsageError{Msg: "several cards are plugged in: name one, or take the others out"}
}

// named is the plugged card that the folders or the list call by the name.
func (r *cardRun) named(name string) (pluggedCard, error) {
	var serials []string
	for _, card := range r.l.cards() {
		called := card.name == name || slices.ContainsFunc(card.held, func(h heldBy) bool { return h.card.name == name })
		if called && card.serial != "" {
			serials = append(serials, wanted.SerialKey(card.serial))
		}
	}
	if len(serials) != 1 {
		return pluggedCard{}, UsageError{Msg: fmt.Sprintf("%d cards have the name %+q; ritueel cards lists your cards", len(serials), name)}
	}
	for _, p := range r.plugged {
		if wanted.SerialKey(p.who.Serial.String()) == serials[0] {
			return p, nil
		}
	}
	if r.silent > 0 {
		return pluggedCard{}, BackendRefusal{Reasons: []string{reasonCardHeld}, Msg: "a card did not say which one it is. " + cardfacts.BusyWords}
	}
	return pluggedCard{}, noCardThere()
}

// target is the card of the command: the named one, or without a name the only plugged one.
func (r *cardRun) target(name string) (pluggedCard, error) {
	if name == "" {
		return r.only()
	}
	return r.named(name)
}

// options are those of a reading or an emptying of the card.
func (r *cardRun) options(p pluggedCard, part cardview.Part) cardreset.Options {
	o := cardreset.Options{Home: r.c.Env.Home, Settings: r.c.Env.ConfigDir, Serial: cardreset.SerialOf(uint32(p.who.Serial)),
		Port: p.port, Part: part, PINs: new(daycard.PINMemory)}
	if r.c.Env.Cards.Options != nil {
		o = r.c.Env.Cards.Options(o)
	}
	return o
}

// cardError is the end of a command for an error of package cardreset. words stand before the reasons.
func cardError(err error, words string) error {
	var e *cardreset.Error
	if !errors.As(err, &e) {
		return err
	}
	lines, busy := cardreset.Lines(err)
	if busy {
		lines = append(lines, cardfacts.BusyWords)
	}
	if words != "" {
		lines = append([]string{words}, lines...)
	}
	msg := jsonset.Escape(strings.Join(lines, " "))
	if slices.ContainsFunc(e.Reasons(), func(reason string) bool {
		return reason == cardview.ReasonNotReadable || reason == cardreset.ReasonUnfinished || reason == cardreset.ReasonMakerKey
	}) {
		return BackendRefusal{Reasons: e.Reasons(), Msg: msg}
	}
	return Refusal{Reasons: e.Reasons(), Msg: msg}
}

// cardState is what a card says, as the page of the card has it.
type cardState struct {
	seen *cardreset.Seen
	// why says why the card cannot be read or used at all; then seen is nil.
	why     []string
	rows    []ceremony.HandRow
	owners  []string
	unknown bool
	waiting bool
	// notKept is true only when every folder was read and none keeps secrets of the card.
	notKept bool
}

// state reads the card. It sends no PIN.
func (r *cardRun) state(ctx context.Context, p pluggedCard) (*cardState, error) {
	who := p.who
	out := &cardState{}
	if who.HasUSB && who.USB.Supported&(mgmtapp.AppPIV|mgmtapp.AppOpenPGP) == 0 && who.USB.Supported&mgmtapp.AppFIDO2 != 0 {
		out.why = []string{cardfacts.PasskeysOnly, cardfacts.NoActWords}
		return out, nil
	}
	if who.Firmware != ([3]byte{}) && slices.Compare(who.Firmware[:], mgmtapp.MinFirmware[:]) < 0 {
		out.why = []string{cardfacts.OldWords}
		return out, nil
	}
	got, err := cardreset.See(ctx, r.options(p, 0))
	if err != nil {
		return nil, cardError(err, "")
	}
	out.seen = got
	serial := who.Serial
	kept, known, owned := cardview.KeptBy(got.Facts.Input, serial.String())
	out.owners, out.notKept = owned, known && !kept
	out.unknown = got.View.PIV.Verdict.Unknown+got.View.OpenPGP.Verdict.Unknown > 0
	out.waiting = cardview.Waiting(got.Facts.Input, got.View)
	i := got.Info
	if i.USB.Supported&i.USB.Enabled&mgmtapp.AppPIV != 0 {
		out.rows = ceremony.HandPIVRows(ctx, r.c.Env.Cards.HandPIV, uint32(serial), kept, known)
	}
	if !got.Part.Off && i.USB.Supported&i.USB.Enabled&mgmtapp.AppOpenPGP != 0 {
		byHand := r.c.Env.Cards.DayHand != nil
		out.rows = append(out.rows, ceremony.HandGPGRows(got.Part.Tries.User, got.Part.Tries.Admin, byHand, kept, known)...)
	}
	return out, nil
}

// giveName asks for a name for a card that has none and keeps it in the list, so that the yes is always a name.
func (r *cardRun) giveName(ctx context.Context, p pluggedCard) (string, error) {
	st, err := r.state(ctx, p)
	if err != nil {
		return "", err
	}
	if st.waiting {
		return "", Refusal{Reasons: []string{cardview.ReasonInPlan}, Msg: cardfacts.WaitingWords}
	}
	line, err := r.line(ctx, "This card has no name in your list. Give it a name (it is not shown): ")
	if err != nil {
		return "", err
	}
	name := string(line)
	if name == "" {
		return "", NotConfirmed{}
	}
	return name, r.keepName(p, name)
}

// keepName keeps the name of a card that has none, with the rules of the app.
func (r *cardRun) keepName(p pluggedCard, name string) error {
	if why := cardfacts.NameProblem(name, r.nameTaken(name)); why != "" {
		return UsageError{Msg: why}
	}
	store, err := owners.Open(r.c.Env.Home, r.c.Env.ConfigDir)
	if err != nil {
		return err
	}
	switch err := store.NameCard(wanted.SerialKey(p.who.Serial.String()), name); {
	case errors.Is(err, owners.ErrNameTaken):
		return UsageError{Msg: cardfacts.NameTakenWords}
	case err != nil:
		return fmt.Errorf("ritueel could not keep the name: %w", err)
	}
	r.say("The card is " + name + " in your list.")
	return nil
}

// runCardName is ritueel cards name.
func runCardName(ctx context.Context, c *Call) (*Result, error) {
	if len(c.Args) != 1 {
		return nil, UsageError{Msg: "cards name needs one argument, the new name of the plugged card that has none"}
	}
	ctx, err := c.protect(ctx)
	if err != nil {
		return nil, err
	}
	if err := forAPerson(c, "cards name"); err != nil {
		return nil, err
	}
	r, err := startCard(ctx, c, "cards name", false)
	if err != nil {
		return nil, err
	}
	var nameless []pluggedCard
	for _, p := range r.plugged {
		if r.listed(p.who.Serial).name == "" {
			nameless = append(nameless, p)
		}
	}
	if len(nameless) != 1 || r.silent > 0 {
		return nil, UsageError{Msg: strconv.Itoa(len(nameless)) + " plugged cards have no name, and cards name needs one: plug in that card alone"}
	}
	st, err := r.state(ctx, nameless[0])
	if err != nil {
		return nil, err
	}
	if st.waiting {
		return nil, Refusal{Reasons: []string{cardview.ReasonInPlan}, Msg: cardfacts.WaitingWords}
	}
	if err := r.keepName(nameless[0], c.Args[0]); err != nil {
		return nil, err
	}
	return &Result{ExitCode: ExitOK, Warnings: r.l.warnings(), Text: "Kept in the list of your owners. Nothing was written to the card.\n"}, nil
}

const flagOff = "off"

// runCardKeep is ritueel cards keep: the mark "Never empty this card" (record 0042).
func runCardKeep(ctx context.Context, c *Call) (*Result, error) {
	if len(c.Args) > 1 {
		return nil, UsageError{Msg: "cards keep takes one argument, the name of a card"}
	}
	if len(c.Args) == 0 {
		// without a name a plugged card is asked which one it is
		protected, err := c.protect(ctx)
		if err != nil {
			return nil, err
		}
		ctx = protected
	}
	if err := forAPerson(c, "cards keep"); err != nil {
		return nil, err
	}
	off := c.FlagBool(flagOff)
	name := ""
	var serial string
	var warnings []string
	var asker *cardRun
	if len(c.Args) == 1 {
		// no card is needed for a card that has a name
		name = c.Args[0]
		l, err := lookAround(ctx, c)
		if err != nil {
			return nil, err
		}
		asker, warnings = &cardRun{c: c, l: l}, l.warnings()
		var found []string
		for _, card := range l.cards() {
			if card.name == name && card.serial != "" {
				found = append(found, card.serial)
			}
		}
		if len(found) != 1 {
			return nil, UsageError{Msg: fmt.Sprintf("%d cards have the name %+q; ritueel cards lists your cards", len(found), name)}
		}
		serial = found[0]
	} else {
		r, err := startCard(ctx, c, "cards keep", false)
		if err != nil {
			return nil, err
		}
		p, err := r.only()
		if err != nil {
			return nil, err
		}
		asker, warnings = r, r.l.warnings()
		serial, name = p.who.Serial.String(), r.listed(p.who.Serial).name
	}
	serial = wanted.SerialKey(serial)
	store, err := owners.Open(c.Env.Home, c.Env.ConfigDir)
	if err != nil {
		return nil, err
	}
	done := func(words string) (*Result, error) {
		return &Result{ExitCode: ExitOK, Warnings: warnings, Text: words + "\n"}, nil
	}
	if !off {
		if err := store.MarkNeverEmpty(serial); err != nil {
			return nil, fmt.Errorf("ritueel could not set the mark: %w", err)
		}
		return done("Marked: never empty this card. " + cardfacts.MarkNothingMore)
	}
	list, err := store.Read()
	if err != nil {
		return nil, fmt.Errorf("the list of your owners: %w", err)
	}
	if !list.NeverEmpty(serial) {
		return done("This card has no mark. Nothing was changed.")
	}
	if name == "" {
		return nil, Refusal{Reasons: []string{reasonNoName}, Msg: cardfacts.MarkNoName}
	}
	terminal := terminalOf(c)
	if !terminal.IsTerminal() {
		return nil, noTerminalForCard("cards keep --off")
	}
	if asker.src, err = prompt.NewSource(terminal); err != nil {
		return nil, err
	}
	asker.say(cardfacts.UnmarkWords(name)...)
	typed, err := asker.line(ctx, "Type the name of the card, "+jsonset.EscapeExact(name)+" (it is not shown): ")
	if err != nil {
		return nil, err
	}
	if string(typed) != name {
		asker.say(cardfacts.MarkWrongName)
		return nil, NotConfirmed{}
	}
	if err := store.UnmarkNeverEmpty(serial, name, ""); err != nil {
		return nil, fmt.Errorf("%s %w", cardfacts.MarkStays, err)
	}
	return done(cardfacts.MarkTakenAway)
}

var cardNameSpec = spec{
	name:      "name",
	usage:     "give a plugged card that has no name one, in the list of your owners; nothing is written to the card",
	argsUsage: "NAME",
	run:       runCardName,
	secrets:   opensSecrets,
}

var cardKeepSpec = spec{
	name:      "keep",
	usage:     "mark a card \"Never empty this card\", or take the mark away with --off after you typed its name",
	argsUsage: "[CARD] [--off]",
	flags: func() []ucli.Flag {
		return []ucli.Flag{&ucli.BoolFlag{Name: flagOff, Usage: "take the mark away; ritueel asks you to type the name of the card"}}
	},
	run:     runCardKeep,
	secrets: opensSecrets,
}
