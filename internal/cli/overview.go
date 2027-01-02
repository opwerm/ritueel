package cli

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

// overviewSpec is ritueel with no command word (record 0022, rule 2): what is left to do, and where to go from there. It is
// not in the table of words.
var overviewSpec = spec{run: runOverview, secrets: opensNothing}

var keysSpec = spec{
	name:    "keys",
	usage:   "show your keys by owner, where each one is and until when it is valid",
	run:     runKeys,
	secrets: opensNothing,
	subs:    append(slices.Clone(keysNetworkSubs), makeSpec, keysSignSpec, addCardSpec, renewSpec, replaceSpec, endSpec), // publish is left out by the offline build
}

var cardsSpec = spec{
	name:    "cards",
	usage:   "show your cards and which keys each one holds, as the folders of your keys say it; no card is needed",
	run:     runCards,
	secrets: opensNothing,
	subs:    []spec{checkPINSpec, lostCardSpec, unlockSpec, cardLookSpec},
}

var filesSpec = spec{
	name:    "files",
	usage:   "show the folders of your keys, and where ritueel keeps its own files",
	run:     runFiles,
	secrets: opensNothing,
	subs:    []spec{calendarSpec, filesForgetSpec},
}

// notBuiltGoal is the usage error of a goal that has a name and is not built (record 0022, rule 13); nil for other words.
func notBuiltGoal(words []string) error {
	if err := absentWord(words); err != nil {
		return err
	}
	typed := programName + " " + strings.Join(words, " ")
	for _, g := range guide.Goals() {
		if g.CommandBuilt || typed != g.Command && !strings.HasPrefix(typed, g.Command+" ") {
			continue
		}
		msg := g.Command + " is not built"
		var today []string
		for _, w := range g.Keys {
			for _, c := range w.Today {
				if !slices.Contains(today, c) {
					today = append(today, c)
				}
			}
		}
		if len(today) > 0 {
			msg += "; what works today, with limits, is " + strings.Join(today, ", then ")
		}
		return UsageError{Msg: msg}
	}
	// these have a name in record 0022 and are no goal of the list, and practice is the other spelling
	for _, c := range []string{"practice", "cards name"} {
		if c := programName + " " + c; typed == c || strings.HasPrefix(typed, c+" ") {
			return UsageError{Msg: c + " is not built"}
		}
	}
	return nil
}

// noArguments refuses what stands after one of the three words.
func noArguments(word string, args []string) error {
	if len(args) == 0 {
		return nil
	}
	if err := notBuiltGoal(append([]string{word}, args...)); err != nil {
		return err
	}
	return UsageError{Msg: fmt.Sprintf("%s: unknown command %+q", word, args[0])}
}

// result gives what every one of these words gives. The exit code is 0 also when something is due: the codes 10 to 12 are
// for status, which a script reads.
func (l *looked) result(text string) *Result {
	return &Result{ExitCode: ExitOK, Warnings: l.warnings(), Files: l.filesRef(), Text: text}
}

func runOverview(ctx context.Context, c *Call) (*Result, error) {
	l, err := lookAround(ctx, c)
	if err != nil {
		return nil, err
	}
	res := l.result(l.overviewText())
	res.Owners = l.ownerRefs()
	return res, nil
}

func runKeys(ctx context.Context, c *Call) (*Result, error) {
	if err := noArguments("keys", c.Args); err != nil {
		return nil, err
	}
	l, err := lookAround(ctx, c)
	if err != nil {
		return nil, err
	}
	res := l.result(l.keysText())
	res.Owners = l.ownerRefs()
	return res, nil
}

func runCards(ctx context.Context, c *Call) (*Result, error) {
	if err := noArguments("cards", c.Args); err != nil {
		return nil, err
	}
	l, err := lookAround(ctx, c)
	if err != nil {
		return nil, err
	}
	cards := l.cards()
	res := l.result(l.cardsText(cards))
	res.Cards = cardRefs(cards)
	return res, nil
}

func runFiles(ctx context.Context, c *Call) (*Result, error) {
	if err := noArguments("files", c.Args); err != nil {
		return nil, err
	}
	l, err := lookAround(ctx, c)
	if err != nil {
		return nil, err
	}
	res := l.result(l.filesText())
	res.Owners = l.ownerRefs()
	return res, nil
}

// listWords says a list that cannot be used, and what is shown in its place; "" when there is nothing to say.
func (l *looked) listWords() string {
	if l.list == nil {
		return ""
	}
	var b strings.Builder
	place := jsonset.EscapeExact(l.list.place)
	const elsewhere = " Keys in another place are not shown: name their folder with --dir.\n"
	// the list that is built again from the folders has no marks (record 0042, rule 6)
	const marks = "If you marked a card “Never empty this card”, ritueel does not know that now. Set the mark again after the list is built again.\n"
	switch l.list.state {
	case listMissing:
		if len(l.owners) > 0 {
			fmt.Fprintf(&b, "The list of your owners is not there. This is what ritueel found in %s.%s%s", place, elsewhere, marks)
		}
	case listDamaged, listNewer:
		fmt.Fprintf(&b, "The list of your owners in %s cannot be used: %s. ", jsonset.EscapeExact(l.list.path), strings.TrimSuffix(jsonset.Escape(l.list.why), "."))
		fmt.Fprintf(&b, "Nothing was changed. This is what ritueel found in %s.%s", place, elsewhere)
		if l.list.state == listDamaged { // a list of a later version stays, with its marks
			b.WriteString(marks)
		}
	}
	for _, x := range l.list.left {
		fmt.Fprintf(&b, "Something in %s is not shown: %s.\n", jsonset.EscapeExact(x.Path), strings.TrimSuffix(jsonset.Escape(x.Why), "."))
	}
	if b.Len() > 0 {
		b.WriteString("\n")
	}
	return b.String()
}

// hereWords says why only one folder is shown to a person who stands in it.
func (l *looked) hereWords() string {
	if !l.here {
		return ""
	}
	return "\nThis is only the folder in which you are. In another folder, ritueel shows all your keys.\n"
}

// nothingYet reports that the person has no key that ritueel knows of.
func (l *looked) nothingYet() bool { return len(l.owners) == 0 }

// firstWords are for a person who has no key yet. A goal that does not work is not named.
func firstWords() string {
	var b strings.Builder
	b.WriteString("ritueel knows no keys of yours yet.\n\nWhat do you want to make?\n")
	for _, id := range []guide.GoalID{guide.GoalMakeGPG, guide.GoalMakeRoot, guide.GoalMakeSoftware} {
		g, ok := guide.GoalOf(id)
		if !ok || !g.Works() {
			continue
		}
		fmt.Fprintf(&b, "\n  %s\n    %s\n", g.Title, g.Summary)
		for _, w := range g.Keys {
			fmt.Fprintf(&b, "    Today: %s. %s\n", strings.Join(w.Today, ", then "), w.Limit)
		}
	}
	b.WriteString("\nDo you have keys that ritueel made before? Name their folder: ritueel --dir DIR\n")
	return b.String()
}

// goOn are the ways from here. dir is the folder that the person named, "" for the list or the folder in which they are.
func goOn(dir string) string {
	at := func(word string) string {
		if dir == "" {
			return programName + " " + word
		}
		return commandAt(dir, word)
	}
	return "\nGo on with:\n" +
		"  " + at("keys") + "\n    your keys, and until when each one is valid\n" +
		"  " + at("cards") + "\n    your cards, and which keys each one holds\n" +
		"  " + at("files") + "\n    where the files are\n" +
		"  ritueel --help\n    every command\n"
}

var leftNumbers = []string{"Nothing is", "One thing is", "Two things are", "Three things are", "Four things are", "Five things are", "Six things are"}

// leftHead is the first line of the overview: how many things are left.
func (l *looked) leftHead(n int) string {
	switch {
	case n >= len(leftNumbers):
		return fmt.Sprintf("%d things are left.\n", n)
	case n > 0:
		return leftNumbers[n] + " left.\n"
	}
	return "Your keys are in order.\n"
}

func writeThing(b *strings.Builder, t thing, path string) {
	fmt.Fprintf(b, "  - %s\n", t.words)
	if t.next != "" {
		fmt.Fprintf(b, "    Next: %s\n", commandAt(path, t.next))
	}
}

func (l *looked) overviewText() string {
	if l.nothingYet() {
		return l.listWords() + firstWords()
	}
	var body strings.Builder
	n := 0
	for i := range l.owners {
		o := &l.owners[i]
		var things strings.Builder
		if o.plan != nil {
			t, _, bundle := o.planThing()
			path := ""
			if bundle != nil {
				path = bundle.path
			}
			writeThing(&things, t, path)
			n++
		}
		if o.planFault != "" {
			writeThing(&things, thing{words: "The file of a plan that you did not finish cannot be read: " + strings.TrimSuffix(jsonset.Escape(o.planFault), ".") + ". Your keys do not depend on it."}, "")
			n++
		}
		for j := range o.bundles {
			b := &o.bundles[j]
			if t, ok := b.folderThing(); ok {
				writeThing(&things, t, b.path)
				n++
			}
			for _, t := range b.left {
				writeThing(&things, t, b.path)
				n++
			}
		}
		if len(o.bundles) == 0 && o.plan == nil {
			things.WriteString("  - No folder of keys is in the list for this owner.\n")
			n++
		}
		if things.Len() > 0 {
			fmt.Fprintf(&body, "\n%s\n%s", jsonset.Escape(o.name), things.String())
		}
	}
	dir := ""
	if l.list == nil && !l.here {
		dir = l.owners[0].bundles[0].path
	}
	return l.listWords() + l.leftHead(n) + body.String() + l.firstEndWords() + l.hereWords() + goOn(dir)
}

// firstEndWords says what ends first of all keys.
func (l *looked) firstEndWords() string {
	var what, owner string
	var at time.Time
	for i := range l.owners {
		for j := range l.owners[i].bundles {
			if w, end, ok := l.owners[i].bundles[j].firstEnd(l.now); ok && (what == "" || end.Before(at)) {
				what, at, owner = w, end, l.owners[i].name
			}
		}
	}
	if what == "" {
		return ""
	}
	of := ""
	if len(l.owners) > 1 {
		of = " (" + jsonset.Escape(owner) + ")"
	}
	return fmt.Sprintf("\nWhat ends first: %s%s, on %s.\n", what, of, day(at))
}

func (l *looked) keysText() string {
	if l.nothingYet() {
		return l.listWords() + firstWords()
	}
	var b strings.Builder
	b.WriteString(l.listWords() + "Your keys.\n")
	for i := range l.owners {
		o := &l.owners[i]
		fmt.Fprintf(&b, "\n%s\n", jsonset.Escape(o.name))
		for j := range o.bundles {
			o.bundles[j].writeKeys(&b, l.now)
		}
		if len(o.bundles) == 0 {
			b.WriteString("  No folder of keys is in the list for this owner.\n")
		}
	}
	return b.String() + l.hereWords()
}

// writeKeys writes the keys of one folder.
func (b *bundleLook) writeKeys(w *strings.Builder, now time.Time) {
	folder := jsonset.EscapeExact(b.path)
	if b.path == "." {
		folder = "in which you are"
	}
	if t, ok := b.folderThing(); ok {
		fmt.Fprintf(w, "  %s\n", t.words)
		return
	}
	if c := b.res.Company; c != nil {
		fmt.Fprintf(w, "  Certificate root \"%s\", in the folder %s\n", jsonset.Escape(cmp.Or(c.State.Name, b.name)), folder)
		if !c.State.Made {
			w.WriteString("    It is not made yet.\n")
			return
		}
		writeTest(w, c.State.Test)
		for _, k := range c.State.Keys {
			end := k.CertificateEnd
			if k.PrimaryEnd.Before(end) {
				end = k.PrimaryEnd
			}
			fmt.Fprintf(w, "    Root key on the root card %s. %s\n", jsonset.EscapeExact(k.Card), validWords(end, true, now))
		}
		fmt.Fprintf(w, "    The list of these root keys. %s\n", validWords(c.State.ListEnd, true, now))
		return
	}
	fmt.Fprintf(w, "  GPG key, in the folder %s\n", folder)
	switch k := b.res.Key; {
	case k == nil && len(b.res.Findings) > 0:
		w.WriteString("    Nothing of its keys can be shown. ritueel alone says why.\n")
	case k == nil:
		w.WriteString("    It holds no key yet.\n")
	case len(b.res.MainKeys) == 0:
		writeTest(w, k.Test)
		revoked := slices.ContainsFunc(b.left, func(t thing) bool { return t.code == "key-revoked" })
		valid := validWords(k.End, k.HasEnd, now)
		if revoked {
			valid = "It is revoked."
		}
		fmt.Fprintf(w, "    GPG key, in a locked file. %s\n      Fingerprint: %s\n", valid, k.Fingerprint)
	default:
		writeTest(w, k.Test)
		for _, m := range b.res.MainKeys {
			b.writeMainKey(w, m, now)
		}
	}
	for _, c := range b.cards {
		if uses := usesWords(c.holds); uses != "" {
			fmt.Fprintf(w, "    Keys %s, on the card %s.\n", uses, cardName(c.name))
		}
	}
}

func writeTest(w *strings.Builder, test bool) {
	if test {
		w.WriteString("    These are TEST keys: never rely on them and never publish them.\n")
	}
}

func (b *bundleLook) writeMainKey(w *strings.Builder, k personalstate.MainKey, now time.Time) {
	what, where := "Main key", "in a locked file"
	switch k.Role {
	case personalstate.RoleAdopted:
		what = "Old GPG key"
	case personalstate.RoleStandby:
		what = "Standby main key"
		if behindReplaced(b.res.MainKeys, k) {
			what = "Earlier standby main key"
		}
	case personalstate.RoleFormer, personalstate.RoleReplaced:
		what = "Earlier main key"
	}
	if k.CardSerial != "" {
		where = "on the root card " + cardName("")
		serial := wanted.SerialKey(k.CardSerial)
		if i := slices.IndexFunc(b.cards, func(c heldCard) bool { return c.serial == serial }); i >= 0 {
			where = "on the root card " + cardName(b.cards[i].name)
		}
	}
	valid := validWords(k.End, k.HasEnd, now)
	if k.Revoked {
		valid = "It is revoked."
	}
	fmt.Fprintf(w, "    %s, %s. %s\n      Fingerprint: %s\n", what, where, valid, k.Fingerprint)
}

func validWords(end time.Time, has bool, now time.Time) string {
	switch {
	case !has:
		return "It states no end."
	case !end.After(now):
		return "It ended on " + day(end) + "."
	}
	return "Valid until " + day(end) + "."
}

// cardName names a card by its name, or says that it has none. No serial number stands in the words for a person.
func cardName(name string) string {
	if name == "" {
		return "without a name"
	}
	return jsonset.EscapeExact(name)
}

// cardGroups are the groups of the cards, in the order in which they are shown.
var cardGroups = []struct {
	kind  wanted.CardKind
	title string
}{
	{wanted.CardRoot, "Root cards"},
	{wanted.CardDayToDay, "Day-to-day cards"},
	{wanted.CardServer, "Server cards"},
	{wanted.CardRehearsal, "Cards for practice"},
	{"", "Other cards"},
}

func (l *looked) cardsText(cards []oneCard) string {
	if len(cards) == 0 {
		if l.nothingYet() {
			return l.listWords() + firstWords()
		}
		return l.listWords() + "Your cards.\nThe folders of your keys name no card.\n" + l.hereWords()
	}
	var b strings.Builder
	b.WriteString(l.listWords() + "Your cards.\n")
	b.WriteString("A card is not a key: one card can hold several keys. What you can lose is a card.\n")
	for _, g := range cardGroups {
		in := slices.DeleteFunc(slices.Clone(cards), func(c oneCard) bool { return c.kind != g.kind })
		if len(in) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n%s\n", g.title)
		for _, c := range in {
			l.writeCard(&b, c)
		}
	}
	for _, o := range l.owners {
		for j := range o.bundles {
			if t, ok := o.bundles[j].folderThing(); ok {
				fmt.Fprintf(&b, "\nCards may be missing here. %s\n", t.words)
			}
		}
	}
	if g, ok := guide.GoalOf(guide.GoalLostCard); ok {
		if w, ok := g.Way(guide.KeyGPG); ok && len(w.Built) > 0 {
			fmt.Fprintf(&b, "\n%s?\n  Today: %s, for a day-to-day card. %s\n", g.Title, strings.Join(w.Today, ", then "), w.Limit)
		}
	}
	return b.String() + l.hereWords()
}

func (l *looked) writeCard(w *strings.Builder, c oneCard) {
	line := cardName(c.name)
	if c.name == "" {
		line = "Card " + line
	}
	if c.colour != "" {
		line += ", " + c.colour
	}
	if c.look != "" {
		line += ", looks " + jsonset.EscapeExact(c.look)
	}
	if c.note != "" {
		line += ", \u201c" + jsonset.EscapeExact(c.note) + "\u201d"
	}
	fmt.Fprintf(w, "  %s\n", line)
	if c.name == "" && c.serial != "" {
		w.WriteString("    Its serial number is shown by the same command with --output json.\n")
	}
	if len(c.held) == 0 {
		w.WriteString("    It is only in the list. No folder of your keys names it.\n")
	}
	several := len(l.owners) > 1
	for _, h := range c.held {
		of := ""
		if several {
			of = " of " + jsonset.Escape(h.owner)
		}
		for _, line := range holdWords(h.card, of) {
			fmt.Fprintf(w, "    %s\n", line)
		}
	}
}

// holdWords say what one folder knows of a card. of is " of NAME" when there are several owners.
func holdWords(c heldCard, of string) []string {
	main := func(kind string) string {
		if of == "" {
			return "Your " + kind + "main key."
		}
		return "The " + kind + "main key" + of + "."
	}
	var out []string
	for _, h := range c.holds {
		switch h {
		case holdsPublished:
			out = append(out, main("published "))
		case holdsStandby:
			out = append(out, main("standby "))
		case holdsReplaced:
			out = append(out, main("earlier "))
		case holdsFormer:
			out = append(out, "A main key"+of+" that is revoked.")
		case holdsRootKey:
			if of == "" {
				out = append(out, "A root key of your certificate root.")
			} else {
				out = append(out, "A root key"+of+".")
			}
		}
	}
	if uses := usesWords(c.holds); uses != "" {
		out = append(out, "Keys "+uses+of+".")
	}
	switch {
	case c.unknown:
		out = append(out, "Which keys"+of+" it holds could not be read.")
	case c.lost:
		out = append(out, "Lost or taken out of use: keys"+of+" on it were revoked.")
	case len(out) == 0:
		out = append(out, "It holds no valid key"+of+".")
	}
	return out
}

func (l *looked) filesText() string {
	var b strings.Builder
	b.WriteString(l.listWords() + "Files.\nWhere ritueel keeps its files. No key can be changed here.\n\nWhere the files are\n")
	for i := range l.owners {
		o := &l.owners[i]
		for j := range o.bundles {
			path := jsonset.EscapeExact(o.bundles[j].path)
			if o.bundles[j].path == "." {
				path = "the one in which you are"
			}
			note := ""
			switch o.bundles[j].state {
			case folderMissing:
				note = " (it is not there)"
			case folderUnreadable:
				note = " (it cannot be read)"
			}
			fmt.Fprintf(&b, "  %s: folder %s%s\n", jsonset.Escape(o.name), path, note)
		}
	}
	if l.list == nil {
		return b.String() + l.hereWords()
	}
	if l.nothingYet() {
		b.WriteString("  ritueel knows no keys of yours yet.\n")
	}
	state := ""
	if l.list.state == listMissing {
		state = " It is not there yet."
	}
	fmt.Fprintf(&b, "  The list of your owners and the names of your cards: %s. No key is in it.%s\n", jsonset.EscapeExact(l.list.path), state)
	fmt.Fprintf(&b, "  The folder for new owners: %s\n", jsonset.EscapeExact(l.list.place))
	return b.String()
}
