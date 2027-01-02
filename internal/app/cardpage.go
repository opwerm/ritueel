package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/cardreset"
	"ritueel.id/ritueel/internal/cardview"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/daycard"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/handoff/evidence/attest"
	"ritueel.id/ritueel/internal/handoff/evidence/yubico"
	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/smartcard/mgmtapp"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/wanted"
	"ritueel.id/ritueel/internal/window"
	"ritueel.id/ritueel/internal/window/question"
)

// This file is the page of one card: what is on it, the test and the change of a PIN, the mark "Never empty this card"
// (record 0042) and the emptying of its GPG part (record 0037). The engines decide: packages cardview, cardreset, daycard
// and rootcard. The page of the app gives no PIN and no yes: both are asked on the question page (record 0018, rule 6).
//
// Nothing of a cardreset.Result, Page or NotRead goes to a log or to Fault.

// The words of the page.
const (
	actCardPage     = "card-page"
	actCardMark     = "card-mark"
	actCardUnmark   = "card-unmark"
	actCardPIN      = "card-pin"
	actCardEmpty    = "card-empty"
	actCardGPGOn    = "card-gpg-on"
	actCardEmptyYes = "card-empty-yes"
	actCardName     = "card-name"
)

// The PINs that the page knows, as an act names them.
const (
	pinPIV   = "piv"
	pinPUK   = "puk"
	pinGPG   = "gpg"
	pinAdmin = "gpg-admin"
)

// CardLine is one line of the card page. Warn marks a line that stands out.
type CardLine struct {
	Text string `json:"text"`
	Warn bool   `json:"warn,omitempty"`
}

// CardRow is a row of "What it is".
type CardRow struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

// CardPINRow is one PIN of the card: what is known of it, and what can be done.
type CardPINRow struct {
	PIN    string `json:"pin"`
	Name   string `json:"name"`
	Text   string `json:"text"`
	Test   bool   `json:"test,omitempty"`
	Change bool   `json:"change,omitempty"`
	tries  int    // of the GPG admin PIN, for the program
}

// CardPart is one part of the card: what is on it, and whether it can be emptied. Act is "empty", "gpg-on" or "".
type CardPart struct {
	Name    string         `json:"name"`
	Lines   List[CardLine] `json:"lines"`
	Summary string         `json:"summary,omitempty"`
	Why     List[string]   `json:"why"`
	Act     string         `json:"act,omitempty"`
}

// CardSaid is what the last act of the page ended with.
type CardSaid struct {
	Words string       `json:"words"`
	Why   List[string] `json:"why"`
	// Warn is an end that is not good, also without a reason.
	Warn bool `json:"warn,omitempty"`
}

// CardPage is the page of one card. Number is for the person's own screen only.
type CardPage struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Number string `json:"number,omitempty"`
	// Busy is "reading", "working" while a question or the card is at work, and "emptying" from the yes on.
	Busy  string           `json:"busy,omitempty"`
	Why   List[string]     `json:"why"`
	About List[CardRow]    `json:"about"`
	Parts List[CardPart]   `json:"parts"`
	PINs  List[CardPINRow] `json:"pins"`
	// Marked is the mark "Never empty this card", Markable is true when it can be set or taken away here, and MarkLost when
	// the list was built again in this run, without its marks.
	Marked   bool `json:"marked,omitempty"`
	Markable bool `json:"markable,omitempty"`
	// Nameable is true for a card without a name that can be given one here.
	Nameable bool   `json:"nameable,omitempty"`
	MarkLost string `json:"markLost,omitempty"`
	// Waiting is set while a stopped plan names the card: the page then offers no act.
	Waiting string `json:"waiting,omitempty"`
	// Ask is the page before the yes to an emptying, with every line of it.
	Ask    List[CardLine] `json:"ask"`
	AskAct string         `json:"askAct,omitempty"`
	Said   *CardSaid      `json:"said,omitempty"`
}

// The words of the page.
const (
	markWords     = "You marked this card: never empty it. Take the mark away at the top of this page first: that is a step of its own."
	markLostWords = "ritueel built your list again, so the marks “Never empty this card” are gone. Set them again."
	waitingWords  = "A plan that you did not finish may name this card, so nothing is offered here. Go on with the plan, or end it."
	passkeyWords  = "ritueel does not empty passkeys in this version. A card that holds a key in use keeps all its parts."
	busyWords     = "Another program may be using this card. GnuPG lets go of it with: gpgconf --kill scdaemon"
	oldWords      = "This card is too old for ritueel (it needs 5.7.4). ritueel does not read its keys and does not empty it. Use Yubico’s tool."
	noActWords    = "ritueel cannot use it. To set it up, use Yubico’s tool."
	unplugged     = "Plug the card in to see what is on it."
	otherTool     = "One-time codes and the other parts: use Yubico’s tool."
	factoryPIVOff = "ritueel does not read the factory certificate of the PIV part in this version."
	keptWords     = "ritueel keeps it in a locked file. You never type it."
	unsureWords   = "ritueel cannot tell whether it keeps this one in a locked file, so it does not test or change it here."
)

// cardSeen is what the sitting keeps of the card of the page, for the acts.
type cardSeen struct {
	id     string
	serial openpgpapp.Serial
	info   mgmtapp.Info
	// kept is true when a folder keeps secrets of the card, and known when every folder was read.
	kept, known bool
	owners      []string
	unknown     bool
}

// cardAsk is an emptying that was looked at and waits for its yes.
type cardAsk struct {
	id       string
	question *cardreset.Question
	page     cardreset.Page
}

// serialOfID is the card with the ID of the page. The caller holds the lock.
func (s *Sitting) serialOfID(id string) (openpgpapp.Serial, bool) {
	for _, p := range s.cards.plugged() {
		if p.id == id && p.serial != 0 {
			return p.serial, true
		}
	}
	for _, k := range s.facts.Book.Cards {
		if s.cards.idOf(k.Serial) == id {
			return k.Serial, true
		}
	}
	return 0, false
}

// cardOptions are those of a reading or an emptying of the card at a port.
func (s *Sitting) cardOptions(serial openpgpapp.Serial, port string, part cardview.Part) cardreset.Options {
	o := cardreset.Options{Home: s.cfg.Home, Settings: s.cfg.Settings, Serial: cardreset.SerialOf(uint32(serial)), Port: port, Part: part, PINs: s.dayPINMemory}
	if s.cfg.CardOptions != nil {
		o = s.cfg.CardOptions(o)
	}
	return o
}

func (s *Sitting) portOf(serial openpgpapp.Serial) (string, bool) {
	for _, p := range s.cards.plugged() {
		if p.serial == serial {
			return p.plug.Port, true
		}
	}
	return "", false
}

// cardRefusal are the words of an error of package cardreset, one line for each reason. busy is true when the card could
// not be read.
func cardRefusal(err error) (out []string, busy bool) {
	var e *cardreset.Error
	if !errors.As(err, &e) {
		return []string{"ritueel could not do it. Nothing was changed."}, false
	}
	for _, r := range e.Refusals {
		out = append(out, r.Words+" "+r.WayOut)
		busy = busy || r.Reason == cardview.ReasonNotReadable
	}
	for _, n := range e.NotRead {
		out = append(out, "Not read: "+n.Path+": "+n.Why)
	}
	return out, busy
}

// readCard reads the card for its page. The caller holds no lock.
func (s *Sitting) readCard(ctx context.Context, id string, serial openpgpapp.Serial) (*CardPage, *cardSeen) {
	// from here until the end no card is asked which one it is
	s.cards.use.Lock()
	defer s.cards.use.Unlock()
	return s.readCardHeld(ctx, id, serial)
}

// readCardHeld is [Sitting.readCard] for a caller that holds the cards already, and goes on with one of them.
func (s *Sitting) readCardHeld(ctx context.Context, id string, serial openpgpapp.Serial) (*CardPage, *cardSeen) {
	s.mu.Lock()
	book := s.facts.Book
	s.mu.Unlock()
	seats := s.cards.plugged()
	page := &CardPage{ID: id, Why: List[string]{}, About: List[CardRow]{}, Parts: List[CardPart]{}, PINs: List[CardPINRow]{}, Ask: List[CardLine]{},
		Marked: book.NeverEmpty[serial], Markable: true}
	if k, ok := book.card(serial); ok {
		page.Name = k.Name
	}
	if book.BuiltAgain {
		page.MarkLost = markLostWords
	}
	seen := &cardSeen{id: id, serial: serial}
	at := slices.IndexFunc(seats, func(p seat) bool { return p.serial == serial })
	if at < 0 {
		page.Why = List[string]{unplugged}
		return page, seen
	}
	p := seats[at]
	page.Number = lastDigits(serial, seats)
	if why := noPart(p.who, RoleDay); why != "" && p.who.USB.Supported&(mgmtapp.AppPIV|mgmtapp.AppOpenPGP) == 0 {
		page.Why, page.Markable = List[string]{why, noActWords}, false
		return page, seen
	}
	if oldFirmware(p.who.Firmware) {
		page.Why = List[string]{oldWords}
		return page, seen
	}
	got, err := cardreset.See(ctx, s.cardOptions(serial, p.plug.Port, 0))
	if err != nil {
		why, busy := cardRefusal(err)
		if busy {
			why = append(why, busyWords)
		}
		page.Why = why
		return page, seen
	}
	in := got.Facts.Input
	seen.info, seen.known = got.Info, in.ListRead
	for _, f := range in.Folders {
		seen.known = seen.known && f.Readable
		has := slices.ContainsFunc(f.Cards, func(c cardview.CardRecord) bool {
			return wanted.SerialKey(c.Serial) == wanted.SerialKey(serial.String())
		})
		has = has || slices.ContainsFunc(f.Keys, func(k cardview.Key) bool {
			return slices.ContainsFunc(k.Homes, func(h cardview.Home) bool { return wanted.SerialKey(h.Serial) == wanted.SerialKey(serial.String()) })
		})
		if has {
			seen.kept = true
			seen.owners = append(seen.owners, f.Owner)
		}
	}
	seen.unknown = got.View.PIV.Verdict.Unknown+got.View.OpenPGP.Verdict.Unknown > 0
	page.Marked = page.Marked || got.Facts.NeverEmpty == cardview.Yes
	inPlan := !in.PlansRead || slices.ContainsFunc(slices.Concat(got.View.PIV.Verdict.Refusals, got.View.OpenPGP.Verdict.Refusals),
		func(r cardview.Refusal) bool { return r.Reason == cardview.ReasonInPlan })
	if inPlan {
		page.Waiting, page.Markable = waitingWords, false
	}
	page.Nameable = page.Name == "" && !inPlan
	page.About = aboutRows(got, page.Number, s.cfg.Now)
	page.Parts = s.partRows(ctx, serial, page, got)
	page.PINs = s.pinRows(ctx, serial, got, seen)
	if inPlan {
		for i := range page.Parts {
			page.Parts[i].Act = ""
		}
		for i := range page.PINs {
			page.PINs[i].Test, page.PINs[i].Change = false, false
		}
	}
	return page, seen
}

var modelWords = map[byte]string{1: "USB-A", 2: "USB-A, small", 3: "USB-C", 4: "USB-C, small", 5: "USB-C and Lightning", 6: "USB-A, with a fingerprint reader", 7: "USB-C, with a fingerprint reader"}

func aboutRows(got *cardreset.Seen, number string, now func() time.Time) List[CardRow] {
	i := got.Info
	model := modelWords[i.FormFactor]
	if model != "" {
		model += ". "
	}
	model += "Firmware " + firmwareText(i.Firmware) + ". Number ends " + number + "."
	on := func(app mgmtapp.Apps, name string) string {
		if i.USB.Supported&app == 0 {
			return name + ": not on this card."
		}
		if i.USB.Enabled&app != 0 {
			return name + ": on."
		}
		return name + ": switched off."
	}
	gpg := on(mgmtapp.AppOpenPGP, "GPG")
	if got.Part.Off {
		gpg = "GPG: switched off."
	}
	return List[CardRow]{
		{Name: "Model", Text: model},
		{Name: "Parts", Text: strings.Join([]string{on(mgmtapp.AppPIV, "PIV"), gpg, on(mgmtapp.AppFIDO2, "Passkeys")}, " ")},
		{Name: "Not for ritueel", Text: otherTool},
		{Name: "Factory key, PIV", Text: factoryPIVOff},
		{Name: "Factory key, GPG", Text: factoryGPG(got.Part, now)},
	}
}

// factoryGPG says how far the certificate of the maker in the GPG part was checked (plan 3.3). A proof of the key behind
// it needs the PIN, so it is never said.
func factoryGPG(p daycard.Part, now func() time.Time) string {
	switch {
	case p.Off:
		return "ritueel could not read the certificate."
	case len(p.FactoryCertificate) == 0:
		return "This card has no factory certificate. It was deleted or never there."
	}
	bundle, err := yubico.Bundle()
	if err == nil {
		_, err = bundle.VerifyToken(attest.AppletOpenPGP, p.FactoryCertificate, now())
	}
	var refused *handoff.CodeError
	switch {
	case err == nil:
		return "The certificate is Yubico’s. It is not proven that the key behind it is still the one of the factory. That needs a key that was made on this card."
	case errors.As(err, &refused):
		return "This certificate does not lead to Yubico’s root. Somebody replaced it, or ritueel does not know this root. Do not use this card for a root key."
	}
	return "ritueel could not check the certificate."
}

func linesOfPart(v cardview.PartView) List[CardLine] {
	out := List[CardLine]{}
	for _, l := range v.Lines {
		out = append(out, CardLine{Text: l.Text, Warn: l.Answer == cardview.UnknownKey || l.Answer == cardview.CouldNotSee})
	}
	return out
}

func (s *Sitting) partRows(ctx context.Context, serial openpgpapp.Serial, page *CardPage, got *cardreset.Seen) List[CardPart] {
	piv := CardPart{Name: "PIV part", Lines: linesOfPart(got.View.PIV), Summary: got.View.PIV.Summary, Why: List[string]{}}
	// A part that is not built refuses before anything is read, with the words of the engine.
	if _, err := cardreset.Look(ctx, s.cardOptions(serial, "", cardview.PartPIV)); err != nil {
		why, _ := cardRefusal(err)
		piv.Why = why
	}
	gpg := CardPart{Name: "GPG part", Lines: linesOfPart(got.View.OpenPGP), Summary: got.View.OpenPGP.Summary, Why: List[string]{}}
	if got.Part.Off {
		// a part that is switched off says nothing of its places
		gpg.Lines, gpg.Summary = List[CardLine]{}, capital(got.Part.Words())+"."
	}
	if page.Marked {
		gpg.Why = append(gpg.Why, markWords)
	}
	for _, r := range got.View.OpenPGP.Verdict.Refusals {
		gpg.Why = append(gpg.Why, r.Words+" "+r.WayOut)
	}
	if page.Name == "" {
		gpg.Why = append(gpg.Why, "This card has no name in your list. You type the name to say yes, so it cannot be emptied here.")
	}
	switch {
	case len(gpg.Why) > 0:
	case got.Part.Off && got.Part.Unread:
		gpg.Act = "gpg-on"
	default:
		gpg.Act = "empty"
	}
	passkeys := CardPart{Name: "Passkeys", Lines: List[CardLine]{}, Summary: got.View.Passkeys.Summary, Why: List[string]{passkeyWords}}
	return List[CardPart]{piv, gpg, passkeys}
}

func capital(s string) string {
	if s == "" {
		return ""
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// triesText says the tries of a PIN, and can reports whether a PIN is sent to the card.
func triesText(left int) (text string, can bool) {
	switch {
	case left < 0:
		return "The card does not say how many tries are left.", false
	case left == 0:
		return "Locked.", false
	case left == 1:
		return "One try left. ritueel does not send a PIN to this card. Look it up first.", false
	}
	return strconv.Itoa(left) + " tries left.", true
}

func (s *Sitting) pinRows(ctx context.Context, serial openpgpapp.Serial, got *cardreset.Seen, seen *cardSeen) List[CardPINRow] {
	out := List[CardPINRow]{}
	i := got.Info
	if i.USB.Supported&i.USB.Enabled&mgmtapp.AppPIV != 0 {
		out = append(out, s.pivRows(ctx, serial, seen)...)
	}
	if got.Part.Off || i.USB.Supported&i.USB.Enabled&mgmtapp.AppOpenPGP == 0 {
		return out
	}
	const noWord = " The card does not say whether it is the factory PIN."
	byHand := s.cfg.Readers.DayHand != nil // a program that cannot open a card for it offers neither
	text, can := triesText(got.Part.Tries.User)
	can = can && byHand
	out = append(out, CardPINRow{PIN: pinGPG, Name: "GPG PIN", Text: text + noWord, Test: can, Change: can})
	text, can = triesText(got.Part.Tries.Admin)
	can = can && byHand
	row := CardPINRow{PIN: pinAdmin, Name: "GPG admin PIN", Text: text + noWord, Test: can, Change: can, tries: got.Part.Tries.Admin}
	switch {
	case seen.kept:
		row.Text, row.Test, row.Change = text+" "+keptWords, false, false
	case !seen.known:
		row.Text, row.Test, row.Change = text+" "+unsureWords, false, false
	}
	return append(out, row)
}

func (s *Sitting) pivRows(ctx context.Context, serial openpgpapp.Serial, seen *cardSeen) []CardPINRow {
	unread := []CardPINRow{{PIN: pinPIV, Name: "PIV PIN", Text: "ritueel could not read the PIV PIN of this card."}}
	state, err := ceremony.LookHandPIN(ctx, s.cfg.Readers.HandPIV, uint32(serial))
	if err != nil {
		return unread
	}
	secret := func(pin, name string, x rootcard.Secret) CardPINRow {
		text, can := triesText(x.TriesLeft)
		row := CardPINRow{PIN: pin, Name: name, Text: text, Test: can, Change: can}
		switch x.Factory {
		case rootcard.Yes:
			row.Text += " Still the factory " + pinWord(pin) + "."
			if can {
				row.Text, row.Test = row.Text+" It is not tested. Change it.", false
			}
		case rootcard.No:
			row.Text += " Your own " + pinWord(pin) + "."
		default:
			row.Text, row.Test, row.Change = row.Text+" The card does not say whether it is the factory "+pinWord(pin)+".", false, false
		}
		return row
	}
	pin := secret(pinPIV, "PIV PIN", state.PIN)
	puk := secret(pinPUK, "PUK", state.PUK)
	text, _ := triesText(state.PUK.TriesLeft)
	switch {
	case seen.kept:
		puk.Text, puk.Test, puk.Change = text+" "+keptWords, false, false
	case !seen.known:
		puk.Text, puk.Test, puk.Change = text+" "+unsureWords, false, false
	}
	key := "Its own. ritueel does not know it."
	switch {
	case state.ManagementKeyFactory == rootcard.Yes:
		key = "Still that of the factory."
	case state.ManagementKeyFactory != rootcard.No:
		key = "The card does not say whether it is that of the factory."
	case seen.kept:
		key = "ritueel keeps it in a locked file."
	}
	return []CardPINRow{pin, puk, {PIN: "management", Name: "Management key", Text: key}}
}

func pinWord(pin string) string {
	if pin == pinPUK {
		return "PUK"
	}
	return "PIN"
}

// setCard changes the page of the card with the ID, when it is still the one that is shown.
func (s *Sitting) setCard(id string, edit func(p *CardPage)) {
	s.update(func() {
		if s.cardPage == nil || s.cardPage.ID != id {
			return
		}
		next := *s.cardPage // a view that was given out does not change
		edit(&next)
		s.cardPage = &next
	})
}

// showCard reads the card and puts its page in place of the one before it, with what the last act said.
func (s *Sitting) showCard(ctx context.Context, id string, serial openpgpapp.Serial, said *CardSaid) {
	if err := s.look(ctx); err != nil {
		s.cfg.Fault(err)
	}
	page, seen := s.readCard(ctx, id, serial)
	page.Said = said
	s.update(func() {
		if s.cardPage != nil && s.cardPage.ID == id {
			s.cardPage, s.cardSeen = page, seen
		}
	})
}

// cardAct serves the acts of the card page. handled is false for another act.
func (s *Sitting) cardAct(a act) (handled bool, err error) {
	switch a.word {
	case actCardPage, actCardMark, actCardUnmark, actCardPIN, actCardEmpty, actCardGPGOn, actCardEmptyYes, actCardName:
	default:
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	serial, ok := s.serialOfID(a.card)
	if !ok || s.lead != nil || s.practising {
		return true, window.ErrNotNow
	}
	page, seen, ask := s.cardPage, s.cardSeen, s.cardAsk
	shown := page != nil && page.ID == a.card && page.Busy == ""
	var work func(ctx context.Context)
	busy := "working"
	switch a.word {
	case actCardPage:
		busy = "reading"
		page = &CardPage{ID: a.card, Why: List[string]{}, About: List[CardRow]{}, Parts: List[CardPart]{}, PINs: List[CardPINRow]{}, Ask: List[CardLine]{}}
		if k, ok := s.facts.Book.card(serial); ok {
			page.Name = k.Name
		}
		s.cardSeen = nil
		// the card is read again when it comes or leaves: what the last act said of it is not lost
		var kept *CardSaid
		if s.cardPage != nil && s.cardPage.ID == a.card {
			kept = s.cardPage.Said
		}
		work = func(ctx context.Context) { s.showCard(ctx, a.card, serial, kept) }
	case actCardMark:
		if !shown || !page.Markable || page.Marked {
			return true, window.ErrNotNow
		}
		keeper := s.ownKeeper()
		work = func(ctx context.Context) {
			var said *CardSaid
			if err := keeper.KeepNeverEmpty(serial, true, "", ""); err != nil {
				s.cfg.Fault(err)
				said = &CardSaid{Words: "ritueel could not set the mark.", Why: List[string]{}}
			}
			s.showCard(ctx, a.card, serial, said)
		}
	case actCardName:
		if !shown || !page.Nameable {
			return true, window.ErrNotNow
		}
		keeper, name := s.ownKeeper(), a.name
		if why := s.nameProblem(name); why != "" {
			work = func(ctx context.Context) { s.showCard(ctx, a.card, serial, &CardSaid{Words: why, Why: List[string]{}}) }
			break
		}
		work = func(ctx context.Context) {
			var said *CardSaid
			switch err := keeper.NameCard(serial, name); {
			case errors.Is(err, ErrNameTaken):
				said = &CardSaid{Words: nameTaken, Why: List[string]{}}
			case err != nil:
				s.cfg.Fault(err)
				said = &CardSaid{Words: "ritueel could not keep the name.", Why: List[string]{}}
			}
			s.showCard(ctx, a.card, serial, said)
		}
	case actCardUnmark:
		if !shown || !page.Markable || !page.Marked {
			return true, window.ErrNotNow
		}
		keeper, name := s.ownKeeper(), page.Name
		work = func(ctx context.Context) { s.showCard(ctx, a.card, serial, s.unmark(ctx, keeper, serial, name)) }
	case actCardPIN:
		i := -1
		if shown && seen != nil && seen.id == a.card {
			i = slices.IndexFunc(page.PINs, func(r CardPINRow) bool { return r.PIN == a.pin })
		}
		if i < 0 || a.change && !page.PINs[i].Change || !a.change && !page.PINs[i].Test {
			return true, window.ErrNotNow
		}
		name := page.Name
		work = func(ctx context.Context) { s.pinAct(ctx, a.card, serial, name, a.pin, a.change) }
	case actCardEmpty, actCardGPGOn:
		want := "empty"
		if a.word == actCardGPGOn {
			want = "gpg-on"
		}
		if !shown || !slices.ContainsFunc(page.Parts, func(p CardPart) bool { return p.Act == want }) {
			return true, window.ErrNotNow
		}
		work = func(ctx context.Context) { s.lookEmpty(ctx, a.card, serial, want == "gpg-on") }
	case actCardEmptyYes:
		if !shown || ask == nil || ask.id != a.card || len(page.Ask) == 0 {
			return true, window.ErrNotNow
		}
		work = func(ctx context.Context) { s.empty(ctx, serial, ask) }
	}
	s.cardAsk = nil
	next := *page
	next.Busy, next.Said = busy, nil
	if a.word != actCardEmptyYes {
		next.Ask, next.AskAct = List[CardLine]{}, ""
	}
	s.cardPage = &next
	run, cancel := context.WithCancelCause(s.life)
	s.lead = cancel
	s.goals.Go(func() {
		defer cancel(nil)
		work(run)
		s.update(func() { s.lead = nil })
	})
	s.told()
	return true, nil
}

// ErrNameTaken is what [Keeper.NameCard] gives when the list has the name for a card, or a name for this card.
var ErrNameTaken = errors.New("app: the name is taken, or the card has one")

const nameTaken = "Another card has that name, or this card got one meanwhile. Nothing was changed."

// nameProblem says in one sentence why a name cannot be given to a card here, or "". The caller holds the lock.
func (s *Sitting) nameProblem(name string) string {
	if wanted.ValidName(name) != nil {
		return "A name has 1 to 63 lower-case letters, digits and hyphens, and starts with a letter or a digit. Nothing was changed."
	}
	// these begin the names that ritueel gives, and say the role of a card
	if strings.HasPrefix(name, RoleRoot) || strings.HasPrefix(name, RoleDay) || strings.HasPrefix(name, "sign-") {
		return "Names that begin with root, day or sign- are those of the cards that ritueel makes. Nothing was changed."
	}
	taken := slices.ContainsFunc(s.facts.Book.Cards, func(c KnownCard) bool { return c.Name == name })
	for _, f := range s.bundles {
		_, there := f.Cards[name]
		taken = taken || there
	}
	if taken {
		return nameTaken
	}
	return ""
}

// onlyNamed is true for a card that the list has a name for and nothing else: no role, and no folder has it. It can become a
// new card of a step, which gives it the name of the step; whether it is empty is judged as for a card without a name.
func (s *Sitting) onlyNamed(card KnownCard) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, f := range s.bundles {
		for _, c := range f.Cards {
			if c.Serial == card.Serial {
				return false
			}
		}
	}
	return card.Role == RoleNew
}

// unmark asks for the typed word and takes the mark away.
func (s *Sitting) unmark(ctx context.Context, keeper Keeper, serial openpgpapp.Serial, name string) *CardSaid {
	said := func(words string) *CardSaid { return &CardSaid{Words: words, Why: List[string]{}} }
	const stays = "The mark stays."
	if name == "" {
		return said("This card has no name, and nobody knows its role, so the mark stays: give the card a name first.")
	}
	words := []string{"ritueel takes the mark “Never empty this card” away from " + name + ".", "Nothing on the card changes now."}
	_, err := s.confirm(ctx, "Take away the mark of "+name, name, words, nil, false)
	switch {
	case errors.Is(err, question.ErrWrongName):
		return said("What you typed is not the name of the card, so the mark stays.")
	case ctx.Err() != nil, errors.Is(err, question.ErrNo):
		return said(stays)
	case err != nil:
		s.cfg.Fault(err)
		return said(stays)
	}
	if err := keeper.KeepNeverEmpty(serial, false, name, ""); err != nil {
		s.cfg.Fault(err)
		return said(stays)
	}
	return said("The mark is taken away.")
}

// confirm asks for a typed word on the question page and returns what was typed. destroys marks the yes to a deletion:
// nothing can be pasted there.
func (s *Sitting) confirm(ctx context.Context, title, word string, words []string, warn []bool, destroys bool) (typed string, err error) {
	sum := sha256.Sum256([]byte(title + "\n" + word + "\n" + strings.Join(words, "\n")))
	digest := hex.EncodeToString(sum[:])
	err = s.cfg.Window.Confirm(ctx, question.Plan{Title: title, Name: word, Words: words, Warn: warn, Destroys: destroys, Digest: digest,
		Again: func(context.Context) (string, error) { return digest, nil }, Typed: func(entry string) { typed = entry }})
	return typed, err
}

const nothingDeleted = "Nothing was deleted."

// lookEmpty reads the card for an emptying and shows what is lost.
func (s *Sitting) lookEmpty(ctx context.Context, id string, serial openpgpapp.Serial, switchOn bool) {
	port, _ := s.portOf(serial)
	s.cards.use.Lock()
	q, err := cardreset.Look(ctx, s.cardOptions(serial, port, cardview.PartOpenPGP))
	s.cards.use.Unlock()
	if err != nil {
		why, _ := cardRefusal(err)
		s.showCard(ctx, id, serial, &CardSaid{Words: nothingDeleted, Why: why})
		return
	}
	page := q.Page()
	if (page.Act == cardreset.ActSwitchOn) != switchOn {
		s.showCard(ctx, id, serial, &CardSaid{Words: nothingDeleted + " The card is not as this page showed it. Look at it again.", Why: List[string]{}})
		return
	}
	lines := List[CardLine]{}
	for _, l := range page.Text() {
		lines = append(lines, CardLine{Text: l.Text, Warn: l.Warning})
	}
	s.update(func() {
		if s.cardPage == nil || s.cardPage.ID != id {
			return
		}
		next := *s.cardPage
		next.Busy, next.Ask, next.AskAct = "", lines, "empty"
		if switchOn {
			next.AskAct = "gpg-on"
		}
		s.cardPage, s.cardAsk = &next, &cardAsk{id: id, question: q, page: page}
	})
}

// empty asks for the yes, in the two steps of package cardreset, and does the act.
func (s *Sitting) empty(ctx context.Context, serial openpgpapp.Serial, ask *cardAsk) {
	id, page := ask.id, ask.page
	end := func(words string, why []string) {
		s.showCard(context.WithoutCancel(ctx), id, serial, &CardSaid{Words: words, Why: append(List[string]{}, why...)})
	}
	var words []string
	var warn []bool
	for _, l := range page.Text() {
		words, warn = append(words, l.Text), append(warn, l.Warning)
	}
	title := "Empty the GPG part of " + page.Card + "?"
	if page.Act == cardreset.ActSwitchOn {
		title = "Switch the GPG part of " + page.Card + " on again?"
	}
	refused := func(err error, wrong string) {
		var why []string
		switch {
		case errors.Is(err, question.ErrWrongName):
			end(wrong, nil)
			return
		case !errors.Is(err, question.ErrNo) && ctx.Err() == nil:
			s.cfg.Fault(err)
			why = []string{"ritueel could not ask you on a page of its own."}
		}
		end(nothingDeleted, why)
	}
	// package cardreset gets what the person typed, and compares it itself
	name, err := s.confirm(ctx, title, page.Card, words, warn, true)
	if err != nil {
		refused(err, "What you typed is not the name of the card, so nothing was changed on it.")
		return
	}
	named, err := ask.question.Name(name)
	if err != nil {
		end(nothingDeleted, nil)
		return
	}
	var second string
	if page.SecondLine != "" {
		if second, err = s.confirm(ctx, title, page.SecondLine, words, warn, true); err != nil {
			refused(err, "What you typed is not the second line that was asked for, so nothing was changed on the card.")
			return
		}
	}
	yes, err := named.Yes(page, second)
	if err != nil {
		end(nothingDeleted, nil)
		return
	}
	s.setCard(id, func(p *CardPage) { p.Busy, p.Ask = "emptying", List[CardLine]{} })
	// no stop button from here on
	s.update(func() { s.lead, s.emptying = func(error) {}, true })
	s.cards.use.Lock()
	result, err := yes.Do(context.WithoutCancel(ctx))
	s.cards.use.Unlock()
	s.update(func() {
		s.emptying = false
		if s.life.Err() != nil { // the window is gone: only the terminal can say how it ended
			s.lateWords = result.Words
		}
	})
	var why []string
	if err != nil {
		why, _ = cardRefusal(err)
	}
	end(result.Words, why)
}
