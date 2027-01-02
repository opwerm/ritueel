package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is what the goals about the root keys of a certificate root share: what root_keys of ritueel.yaml asks for, and
// the steps that make one more root key on a new card. The ceremonies are those of the engine: the new card is adopted, and
// the key is added beside the others (record 0007, rules 5 to 9).

// errHandEditedKeys says that root_keys of ritueel.yaml is not as ritueel wrote it.
var errHandEditedKeys = errors.New("app: ritueel.yaml was changed by hand, so ritueel does not change root_keys")

const handEditedKeys = "ritueel.yaml was changed by hand, so ritueel does not change the root keys in it. ritueel apply does this step."

// rootEntry is the start of one entry of root_keys, as ritueel writes it.
const rootEntry = "  - {label: "

// rootKeysBlock splits the text of ritueel.yaml into what stands before the entries of root_keys, the entries, and the rest.
func rootKeysBlock(text string) (head string, entries []string, tail string, err error) {
	const key = "\nroot_keys:\n"
	at := strings.Index(text, key)
	if at < 0 {
		return "", nil, "", errHandEditedKeys
	}
	head, rest := text[:at+len(key)], text[at+len(key):]
	for strings.HasPrefix(rest, rootEntry) {
		line, after, ok := strings.Cut(rest, "\n")
		if !ok {
			return "", nil, "", errHandEditedKeys
		}
		entries, rest = append(entries, line), after
	}
	if len(entries) == 0 || strings.HasPrefix(rest, "  ") || strings.HasPrefix(rest, "- ") {
		return "", nil, "", errHandEditedKeys
	}
	return head, entries, rest, nil
}

// rootSettings reads ritueel.yaml of the bundle of dir.
func rootSettings(dir string) (*wanted.Settings, error) {
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = fsys.Close() }()
	return wanted.LoadSettings(fsys)
}

// hasMade reports whether a record holds a root key with the label, whether the key still signs or not.
func hasMade(c *ceremony.CompanyState, label string) bool {
	return slices.ContainsFunc(c.Keys, func(k ceremony.CompanyStateKey) bool { return k.Label == label }) ||
		slices.ContainsFunc(c.Revoked, func(k ceremony.CompanyRevokedKey) bool { return k.Label == label }) ||
		slices.ContainsFunc(c.Retired, func(k ceremony.CompanyRetiredKey) bool { return k.Label == label })
}

// active reports whether the root key with the label signs.
func isActiveLabel(c *ceremony.CompanyState, label string) bool {
	return slices.ContainsFunc(c.Keys, func(k ceremony.CompanyStateKey) bool { return k.Label == label })
}

// pendingRootKey is the entry of root_keys whose key is not made yet, and nil when there is none.
func pendingRootKey(f *Facts) *wanted.CompanyKey {
	if f.Company == nil {
		return nil
	}
	s, err := rootSettings(f.Dir)
	if err != nil {
		return nil
	}
	for _, k := range s.RootKeys() {
		if !hasMade(f.Company, k.Label) {
			return &k
		}
	}
	return nil
}

// freeLabel is the first label that no root key had or asks for, and under which the bundle holds no file.
func freeLabel(f *Facts, entries []string) (string, error) {
	text := strings.Join(entries, "\n")
	for l := 'A'; l <= 'Z'; l++ {
		label := string(l)
		if !hasMade(f.Company, label) && !strings.Contains(text, rootEntry+label+",") && !holdsAFile(f.Dir, label) {
			return label, nil
		}
	}
	return "", errNoLabelStandby
}

// freeRootName is a name for a new root card that no card of the list and of the bundle has.
func freeRootName(f *Facts, taken ...string) string {
	for _, name := range f.Book.free("root", 26) {
		if _, here := f.Cards[name]; !here && !slices.Contains(taken, name) {
			return name
		}
	}
	return ""
}

// hadRootKey reports whether a record holds a root key on the card, whether the key still signs, was revoked or was retired.
func (f *Facts) hadRootKey(name string) bool {
	return f.rootKey(name) != nil || f.Ended[name] != "" ||
		f.Company != nil && slices.ContainsFunc(f.Company.Retired, func(k ceremony.CompanyRetiredKey) bool { return k.Card == name })
}

// begunRoot reports whether the card got its PIN and its name for a root key that is not made: its plan ended before that. The
// folder of the root still names it, and no other key is on it.
func (f *Facts) begunRoot(name string) bool {
	c, here := f.Cards[name]
	k, known := f.Book.card(c.Serial)
	if !here || !known || k.Name != name || f.Company == nil || f.hadRootKey(name) {
		return false
	}
	text, err := fromBundle(f.Dir, cardPath(name))
	return err == nil && string(text) == cardText(c.Serial, c.Kind, "piv") && !exists(filepath.Join(f.Dir, filepath.FromSlash(openpgpRootPath)))
}

// begunRootCard is the first card of [Facts.begunRoot], "" when there is none. The next new root key goes on it, because the
// folder asks for its set-up before anything else.
func begunRootCard(f *Facts) string {
	for _, name := range slices.Sorted(maps.Keys(f.Cards)) {
		if f.begunRoot(name) {
			return name
		}
	}
	return ""
}

// begunWords say of such a card what the plan of the next new root key needs to say.
const begunWords = "the card that an earlier plan began to set up. It has its PIN"

// addRootKey writes the entry of a new root key. drop is the label of a key that signs no more, whose entry goes; a list of
// three entries loses the entry of a key that signs no more, since it takes three at most.
func addRootKey(f *Facts, card, replaces, day, drop string) error {
	return change(f.Dir, func(w *fsx.Writer) error {
		old, err := fsx.ReadFile(w.FS, wanted.SettingsPath)
		if err != nil {
			return err
		}
		head, entries, tail, err := rootKeysBlock(string(old))
		if err != nil {
			return err
		}
		if slices.ContainsFunc(entries, func(e string) bool {
			return strings.Contains(e, "card: "+card+",") || strings.Contains(e, "card: "+card+"}")
		}) {
			return nil
		}
		label, err := freeLabel(f, entries)
		if err != nil {
			return err
		}
		gone := func(e string, label string) bool { return strings.HasPrefix(e, rootEntry+label+",") }
		if drop != "" {
			entries = slices.DeleteFunc(entries, func(e string) bool { return gone(e, drop) })
		}
		for len(entries) >= 3 {
			i := slices.IndexFunc(entries, func(e string) bool {
				label, _, _ := strings.Cut(strings.TrimPrefix(e, rootEntry), ",")
				return !isActiveLabel(f.Company, label)
			})
			if i < 0 {
				return errHandEditedKeys
			}
			entries = slices.Delete(entries, i, i+1)
		}
		endReplacements(f.Company, entries) // the list takes one at a time
		entry := rootEntry + label + ", card: " + card
		if replaces != "" {
			entry += ", replaces: " + replaces + ", overlap_until: " + quoted(day)
		}
		entries = append(entries, entry+"}")
		text := head + strings.Join(entries, "\n") + "\n" + tail
		// what the engine would refuse to read is not written
		if _, err := wanted.ParseSettings(wanted.SettingsPath, []byte(text)); err != nil {
			return fmt.Errorf("app: the new root_keys would not read, so nothing is written: %w", err)
		}
		return put(w, f.Dir, wanted.SettingsPath, text)
	})
}

// signsNoMore reports whether the root key with the label was made and signs no more: it was revoked or retired.
func signsNoMore(c *ceremony.CompanyState, label string) bool {
	return hasMade(c, label) && !isActiveLabel(c, label)
}

// endReplacements takes what an entry of root_keys says of a replacement out of each entry whose replacement is over, and
// reports whether it changed one. A replacement is over when one of its two keys signs no more: the old key was ended as
// planned, or the new key was lost, and then it takes the place of nothing.
func endReplacements(c *ceremony.CompanyState, entries []string) (changed bool) {
	for i, e := range entries {
		own, _, _ := strings.Cut(strings.TrimPrefix(e, rootEntry), ",")
		rest, replaced := withoutReplaces(e)
		if replaced != "" && (signsNoMore(c, unquoted(own)) || signsNoMore(c, replaced)) {
			entries[i], changed = rest, true
		}
	}
	return changed
}

// unquoted is a name or a value of an entry without the spaces and the quotes around it.
func unquoted(text string) string { return strings.Trim(strings.TrimSpace(text), `"'`) }

// withoutReplaces is an entry of root_keys without its members replaces and overlap_until, in whatever order they stand, and
// the label that it replaces, "" when it names none. Every other byte stays as it is.
func withoutReplaces(entry string) (rest, replaced string) {
	head, members, tail, ok := entryMembers(entry)
	if !ok {
		return entry, ""
	}
	members = slices.DeleteFunc(members, func(m string) bool {
		name, value, _ := strings.Cut(m, ":")
		switch unquoted(name) {
		case "replaces":
			replaced = unquoted(value)
			return true
		case "overlap_until":
			return true
		}
		return false
	})
	return head + strings.Join(members, ",") + tail, replaced
}

// entryMembers splits one entry of root_keys at the commas between its members: not at a comma inside quotes, or inside a list
// or a map. ok is false when the entry does not end where its line ends.
func entryMembers(entry string) (head string, members []string, tail string, ok bool) {
	at := strings.IndexByte(entry, '{') + 1
	if at == 0 {
		return "", nil, "", false
	}
	head = entry[:at]
	start, depth := at, 0
	quote, last := byte(0), byte('{') // last is the last byte that is no space: a quote opens a value only at its start
	for i := at; i < len(entry); i++ {
		b := entry[i]
		switch {
		case quote != 0:
			if b == '\\' && quote == '"' || b == '\'' && quote == '\'' && strings.HasPrefix(entry[i+1:], "'") {
				i++ // \" and '' are a quote inside the text
			} else if b == quote {
				quote = 0
			}
		case (b == '"' || b == '\'') && strings.IndexByte("{[,:", last) >= 0:
			quote = b
		case b == '{' || b == '[':
			depth++
		case b == '}' && depth == 0:
			return head, append(members, entry[start:i]), entry[i:], true
		case b == '}' || b == ']':
			depth--
		case b == ',' && depth == 0:
			members, start = append(members, entry[start:i]), i+1
		}
		if b != ' ' {
			last = b
		}
	}
	return "", nil, "", false
}

// tidyReplacements takes the replacements that are over out of ritueel.yaml: see [endReplacements]. A file that was changed by
// hand stays as it is, and the goals do not count such an entry.
func tidyReplacements(f *Facts) error {
	if f.Company == nil || !canWriteRootKeys(f.Dir) {
		return nil
	}
	old, err := os.ReadFile(filepath.Join(f.Dir, wanted.SettingsPath))
	if err != nil {
		return err
	}
	if _, entries, _, err := rootKeysBlock(string(old)); err != nil || !endReplacements(f.Company, entries) {
		return err
	}
	return change(f.Dir, func(w *fsx.Writer) error {
		old, err := fsx.ReadFile(w.FS, wanted.SettingsPath)
		if err != nil {
			return err
		}
		head, entries, tail, err := rootKeysBlock(string(old))
		if err != nil {
			return err
		}
		endReplacements(f.Company, entries)
		text := head + strings.Join(entries, "\n") + "\n" + tail
		if _, err := wanted.ParseSettings(wanted.SettingsPath, []byte(text)); err != nil {
			return fmt.Errorf("app: the new root_keys would not read, so nothing is written: %w", err)
		}
		return put(w, f.Dir, wanted.SettingsPath, text)
	})
}

// tidyAfterEnd takes what ritueel.yaml says of the root key of the label out of it, once that key ended. The end is on record by
// then, so a file that cannot be changed stops nothing: it is told, and the person still hears what to publish.
func (l *Leader) tidyAfterEnd(label string) {
	f := l.Facts()
	// a replacement of that key that was asked for and not made has nothing to replace any more
	if k := pendingRootKey(f); k != nil && k.Replaces == label {
		if err := dropRootKey(f, k.Label); err != nil {
			l.s.cfg.Fault(err)
		}
	}
	// and when the key was itself the new one, its entry replaces nothing any more
	if err := tidyReplacements(f); err != nil {
		l.s.cfg.Fault(err)
	}
}

// openReplacement is the sentence for a folder in which another replacement is not over yet: both its keys sign. "" when
// there is none, or when it is the one of the new card. An entry whose own key was made and signs no more replaces nothing.
func openReplacement(f *Facts, card string) string {
	s, err := rootSettings(f.Dir)
	if err != nil {
		return ""
	}
	for _, k := range s.RootKeys() {
		if k.Replaces == "" || k.Card == card || signsNoMore(f.Company, k.Label) {
			continue
		}
		for _, old := range f.Company.Keys {
			if old.Label == k.Replaces {
				return "The key on " + old.Card + " is replaced already, and it still signs. One key is replaced at a time. End it first."
			}
		}
	}
	return ""
}

// dropRootKey takes the entry of a key that is not made yet out of root_keys.
func dropRootKey(f *Facts, label string) error {
	return change(f.Dir, func(w *fsx.Writer) error {
		old, err := fsx.ReadFile(w.FS, wanted.SettingsPath)
		if err != nil {
			return err
		}
		head, entries, tail, err := rootKeysBlock(string(old))
		if err != nil {
			return err
		}
		entries = slices.DeleteFunc(entries, func(e string) bool { return strings.HasPrefix(e, rootEntry+label+",") })
		return put(w, f.Dir, wanted.SettingsPath, head+strings.Join(entries, "\n")+"\n"+tail)
	})
}

// canWriteRootKeys reports whether root_keys of the bundle of dir is as ritueel writes it.
func canWriteRootKeys(dir string) bool {
	data, err := os.ReadFile(filepath.Join(dir, wanted.SettingsPath))
	if err != nil {
		return false
	}
	_, _, _, err = rootKeysBlock(string(data))
	return err == nil
}

// dropNewKey takes the entry of a root key on the card that is not made out of ritueel.yaml, so that no later apply makes it. A
// file that was changed by hand stays as it is, and [entryStays] says so.
func dropNewKey(f *Facts, card string) error {
	if k := pendingRootKey(f); k != nil && k.Card == card && f.Open == "" && canWriteRootKeys(f.Dir) {
		return dropRootKey(f, k.Label)
	}
	return nil
}

// entryStays says how a person takes the entry of a root key on the card that is not made out of a ritueel.yaml that ritueel
// does not change. It is "" when there is no such entry, and when the end of a plan takes it out by itself.
func entryStays(f *Facts, card string) string {
	k := pendingRootKey(f)
	if k == nil || k.Card != card || canWriteRootKeys(f.Dir) {
		return ""
	}
	return fmt.Sprintf("ritueel.yaml was changed by hand, so ritueel leaves it as it is, and it still asks for a new root key on %s. %smakes that key. "+
		"If %s is not to get a key, take the entry with %s out of root_keys in ritueel.yaml, and then %s out of the folder of your keys.",
		card, applyMakes, card, card, cardPath(card))
}

// addTouches are the touches of each card in the ceremony that adds a root key on the card name, by the plan of the engine: the
// new card first. The card of the year vouches for the new key.
func addTouches(f *Facts, without, name string) (cards []string, touches []int) {
	var old, crls []string
	by := ""
	for _, k := range f.Company.Keys {
		if k.Card == without {
			continue
		}
		old = append(old, k.Label)
		if k.SignsCRL {
			crls = append(crls, k.Label)
		}
		if k.Label == f.Company.Year {
			by = k.Label
		}
	}
	if len(old) == 0 {
		return nil, nil
	}
	if by == "" {
		by = old[0]
	}
	const fresh = "new" // no label of a key
	count := map[string]int{}
	for _, s := range ceremony.PlanCompanyAddSignatures(true, old, fresh, by, 0, crls...) {
		count[s.Label]++
	}
	cards, touches = []string{name}, []int{count[fresh]}
	for _, k := range f.Company.Keys {
		if k.Card != without {
			cards, touches = append(cards, k.Card), append(touches, count[k.Label])
		}
	}
	return cards, touches
}

// touchesOfEach says the touches of each card, in one sentence.
func touchesOfEach(cards []string, touches []int) string {
	var parts []string
	for i, card := range cards {
		parts = append(parts, fmt.Sprintf("%s %d", card, touches[i]))
	}
	return "Touches: " + strings.Join(parts, ", ") + "."
}

// rootAdd is the adding of one root key on a new card, as the steps of a goal.
type rootAdd struct {
	// name is the name of the new card, and dir the bundle of the root, "" for that of the goal.
	name, dir string
	// about is true when the touches that the plan says can differ from those of the ceremony.
	about bool
	// without is a card whose key is ended and which signs nothing, replaces the label of the key that the new one replaces,
	// day the last day of the overlap, and drop the label of the entry that the new one takes the place of.
	without, replaces, drop string
	day                     func() string
	// from is the bundle of the person's GPG key, when the new card is the one that just took a main key of it.
	from string
	// keep writes the plan of the goal.
	keep func(l *Leader) error
}

// asked reports whether the new key is asked for in ritueel.yaml, or made already.
func (a rootAdd) asked(f *Facts) bool {
	if f.rootKey(a.name) != nil {
		return true
	}
	k := pendingRootKey(f)
	return k != nil && k.Card == a.name
}

// handOver is the step that takes the place of the new card and its set-up, when that card just took a main key of the
// person: one card for both keys. The card file of the root says which row of the key stays alone, the root asks for the
// secrets of the card, and the bundle of the key answers.
func (a rootAdd) handOver(part int, colour string) Work {
	name := a.name
	view := &NewCardStep{Base: Base{Kind: "new-card", Part: part, Title: "Let your root use " + name, Needs: name + " and your passphrase"},
		Card: name, Role: RoleRoot, Colour: colour, Nth: 1}
	request, answer := secretsFiles(name)
	return Work{View: view, Done: func(f *Facts) bool { return a.asked(f) && inBundle(f.Dir, answer) }, Do: func(ctx context.Context, l *Leader) error {
		if err := a.check(ctx, l); err != nil {
			return err
		}
		if err := a.keep(l); err != nil {
			return err
		}
		key, err := readFacts(ctx, l.Facts().Book, a.from)
		if err != nil {
			return err
		}
		if err := l.stopFor(ctx, key.endFirst(), endPlanFirst); err != nil {
			return err
		}
		card, ok := key.Cards[name]
		if !ok || !l.s.cfg.RealRootCards && card.Kind != testCard {
			if err := l.Say(ctx, haltTitle, realRefused); err != nil {
				return err
			}
			return fmt.Errorf("%w: %w", errHalt, errRealCard)
		}
		if err := writeOwn(l.s.dir, cardDir+"/"+name+".yaml", sharedCardFile(card)); err != nil {
			return err
		}
		if err := addRootKey(l.Facts(), name, a.replaces, "", a.drop); err != nil {
			return err
		}
		// the files of the key were locked with this passphrase
		if err := l.open(ctx, key); err != nil {
			return err
		}
		if !inBundle(l.s.dir, answer) {
			if !inBundle(l.s.dir, request) {
				if err := writeRequests(ctx, l, l.s.dir); err != nil {
					return err
				}
			}
			if err := l.sameRequest(ctx, key, name); err != nil {
				return err
			}
			if err := l.takeSecrets(ctx, key, name); err != nil {
				return err
			}
		}
		return l.s.look(ctx)
	}}
}

// otherWork is the sentence for a folder in which another step comes before the adding of a root key, "" when none does.
func (a rootAdd) otherWork(f *Facts) string {
	kind, err := dueNow(f)
	switch {
	case err != nil:
		return sentence(err)
	case kind == next.RootCardAdoption:
		for name, c := range f.Cards { // another card that waits for its set-up comes first, and this goal does not do that
			if name != a.name && !c.Ready && !f.hadRootKey(name) {
				return otherStepFirst
			}
		}
		return ""
	case kind == next.Nothing || kind == next.CompanyAdd:
		return ""
	case a.from != "" && (kind == next.CardRequests || kind == next.CardAnswer):
		return "" // the hand-over of the card of the new key is under way
	}
	return otherStepFirst
}

const otherStepFirst = "Another step of this folder comes first, for example a renewal or a waiting request. Do that one, then start this again."

// check holds the job to what the plan of the goal refused, also when it goes on from a saved plan.
func (a rootAdd) check(ctx context.Context, l *Leader) error {
	if a.dir != "" {
		if err := l.into(ctx, a.dir); err != nil {
			return err
		}
	}
	f := l.Facts()
	why := ""
	switch {
	case f.Company == nil || f.Root == nil || f.Root.Cloud:
		why = "This folder holds no certificate root on two cards."
	case f.HalfEnded != nil:
		return l.stopFor(ctx, f.endFirst(), endPlanFirst)
	case !canWriteRootKeys(f.Dir):
		why = handEditedKeys
	case f.rootKey(a.name) == nil:
		if k := pendingRootKey(f); k != nil && k.Card != a.name {
			why = "ritueel.yaml asks for another new root key, on " + k.Card + ". One new root key is made at a time."
		} else if other := openReplacement(f, a.name); a.replaces != "" && other != "" {
			why = other
		} else if f.Open == "" {
			why = a.otherWork(f)
		}
	}
	return l.stopFor(ctx, why)
}

// unlock asks for the passphrase that the next ceremony locks the secrets and the file of the new key with. Both ceremonies
// need it, so a folder in which ritueel finds no file to try it on stops here, and not in the middle of the ceremony.
func (a rootAdd) unlock(ctx context.Context, l *Leader) error {
	if err := l.open(ctx, l.Facts()); err != nil || l.pass != nil {
		return err
	}
	return l.stopFor(ctx, "ritueel found no locked file of your root cards, so it cannot check your passphrase. "+
		"When these cards hold your GPG key too, its folder must be in the list of this window. Open that folder first, then try again.")
}

// steps are the new card, its two places for files, the new key and the second copy of the files. cards are the root cards
// that sign beside the new one.
func (a rootAdd) steps(out *Outline, part int, f *Facts, cards []string) {
	name := a.name
	colour := colourOf(RoleRoot, 0)
	add := func(w Work) { out.Steps = append(out.Steps, w) }
	// said of a card that holds a key by now. The next goal would take the same card again while its file is there.
	after := " Or end this plan, and start the goal again with another card. If " + cardPath(name) + " is still in the folder of your keys then, take it out first."
	// the card of a key that the person keeps is there and set up: only its secrets go to the root
	newCard := Work{View: newCardStep(part, 1, name, RoleRoot, colour, "a new card"),
		Done: func(f *Facts) bool {
			c, ok := f.Cards[name]
			if !ok || !a.asked(f) {
				return false
			}
			k, known := f.Book.card(c.Serial)
			return known && k.Name == name
		},
		Do: func(ctx context.Context, l *Leader) error {
			if err := a.check(ctx, l); err != nil {
				return err
			}
			if err := a.keep(l); err != nil {
				return err
			}
			day := ""
			if a.day != nil {
				day = a.day()
			}
			// a card that has its PIN already, from a plan before this one, gets its entry only
			if l.Facts().begunRoot(name) {
				if err := l.back(ctx, name); err != nil {
					return err
				}
				if err := l.keyless(ctx, l.Facts().Cards[name].Serial, after); err != nil {
					return err
				}
				return addRootKey(l.Facts(), name, a.replaces, day, a.drop)
			}
			return l.NewCard(ctx, NewCard{Name: name, Role: RoleRoot, Colour: colour, Later: true, Want: func(serial openpgpapp.Serial) error {
				if err := wantOwnRootCard(l.s.dir, name, serial, !l.s.cfg.RealRootCards); err != nil {
					return err
				}
				return addRootKey(l.Facts(), name, a.replaces, day, a.drop)
			}})
		}}
	adopt := &NewCardStep{Base: Base{Kind: "new-card", Part: part, Title: "Set up " + name, Needs: name + ", 1 touch"}, Card: name, Role: RoleRoot, Colour: colour, Nth: 1}
	// a card that an earlier plan set up is ready before this goal asks for its key, and the steps before this one are still to do
	setUp := Work{View: adopt, Done: func(f *Facts) bool { return a.asked(f) && f.Cards[name].Ready }, Do: func(ctx context.Context, l *Leader) error {
		if err := a.check(ctx, l); err != nil || l.Facts().Cards[name].Ready {
			return err
		}
		if err := a.unlock(ctx, l); err != nil {
			return err
		}
		if err := l.back(ctx, name); err != nil {
			return err
		}
		// it can have been put to use since it got its PIN, and the adoption sees one part of it only
		if err := l.keyless(ctx, l.Facts().Cards[name].Serial, after); err != nil {
			return err
		}
		return l.Ceremony(ctx, Ceremony{Kind: next.RootCardAdoption, Card: name, Phase: PhaseTouch, Now: true, After: after})
	}}
	if a.from != "" {
		add(a.handOver(part, colour))
	} else {
		add(newCard)
		add(setUp)
	}
	add(Work{View: plain(StepEndPlaces, part, "Choose two places for files", "two places for files, for example two USB sticks"),
		Do: func(ctx context.Context, l *Leader) error { return l.ChoosePlaces(ctx) }})
	with := slices.Concat([]string{name}, cards)
	about := touchesOfEach(addTouches(f, a.without, name))
	if a.about {
		about = "About these. " + about
	}
	keys := &TouchStep{Base: Base{Kind: "touch", Part: part, Title: "Make the new root key", Needs: strings.Join(with, " and ")},
		Run: RunAddRootKey, Card: name, Cards: with, Only: true,
		Sure: []string{"One new root key is made on " + name + ".", "Your root keys that are there sign for it.", about}}
	add(Work{View: keys, Done: func(f *Facts) bool { return f.rootKey(name) != nil }, Do: func(ctx context.Context, l *Leader) error {
		if err := a.check(ctx, l); err != nil {
			return err
		}
		if err := a.unlock(ctx, l); err != nil {
			return err
		}
		return l.Ceremony(ctx, Ceremony{Kind: next.CompanyAdd, Phase: PhaseRun, Name: l.Facts().Name, Only: true, Step: keys, EndNotices: l.noticeFolder})
	}})
	add(Work{View: &FilesStep{Base: Base{Kind: "files", Part: part, Title: "Save the files that can end a key", Needs: "the second of your two places"}, Second: true},
		Do: func(ctx context.Context, l *Leader) error {
			return l.saveNotices(ctx, func(f *Facts) []string {
				if k := f.rootKey(name); k != nil {
					return []string{k.Pin + ".removal.jws"}
				}
				return nil
			})
		}})
}

// copyRootFiles copies the files of the newest trust set beside the files in the first place, and says where they are.
func (l *Leader) copyRootFiles() string {
	set := l.Facts().Company.SetDir
	lead := "The new files of your root are in your bundle, in " + set + "."
	if len(l.places) == 0 {
		return lead
	}
	entries, err := os.ReadDir(filepath.Join(l.s.dir, filepath.FromSlash(set)))
	files := map[string][]byte{}
	for _, e := range entries {
		if err != nil || !e.Type().IsRegular() {
			continue
		}
		files[e.Name()], err = os.ReadFile(filepath.Join(l.s.dir, filepath.FromSlash(set), e.Name()))
	}
	if err != nil {
		return lead
	}
	under, err := l.publishCopy(l.places[0], files)
	if err != nil {
		return "ritueel could not copy the new files to the folder that you chose. " + lead
	}
	return "The new files of your root are in the folder that you chose, under " + under + "." + olderFiles(under)
}

// publishCopy copies the new public files to a folder in the place, and gives its name. An older folder of files to
// publish that holds other files is left as it is, and the new files go into a folder of their own.
func (l *Leader) publishCopy(p Spot, files map[string][]byte) (under string, err error) {
	under = publishFolderName
	for n := 2; n <= mostFolders && holdsOthers(l.in(p, under), files); n++ {
		under = publishFolderName + "-" + strconv.Itoa(n)
	}
	to := l.in(p, under)
	if err := os.MkdirAll(to, 0o700); err != nil {
		return "", err
	}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if err := copyFile(filepath.Join(to, name), files[name]); err != nil {
			return "", err
		}
	}
	return under, syncDir(to)
}

// holdsOthers says whether the folder holds a file of one of the names with other content.
func holdsOthers(dir string, files map[string][]byte) bool {
	for name, data := range files {
		if have, err := os.ReadFile(filepath.Join(dir, name)); err == nil && !bytes.Equal(have, data) {
			return true
		}
	}
	return false
}

// olderFiles says that the folder of an earlier run is still there, when the new files went elsewhere.
func olderFiles(under string) string {
	if under == publishFolderName {
		return ""
	}
	return " The folder " + publishFolderName + " holds older files, which are left as they are. Take the files of " + under + "."
}

// serviceNames are the services whose certificate of a root key is asked about.
func serviceNames(f *Facts, revokedOnly bool) []string {
	var names []string
	for _, i := range f.Company.Intermediates {
		if !revokedOnly || i.RevokedOnly {
			names = append(names, i.Delegation)
		}
	}
	return names
}

// rootsAway is the step that puts the root cards away.
func rootsAway(part int, cards []string, after func(l *Leader)) Work {
	return Work{View: &AwayStep{Base: Base{Kind: "root-away", Part: part, Title: "Put the root cards away", Needs: "a place for each"}, Cards: cards},
		Do: func(ctx context.Context, l *Leader) error {
			a, err := l.Form(ctx, Now{Phase: PhaseForm}, actRootAway)
			if err != nil {
				return err
			}
			l.putAway(cards, a.there)
			after(l)
			return nil
		}}
}

// putAway takes the answer about the places of cards that are kept apart from each other.
func (l *Leader) putAway(cards, there []string) {
	for i, card := range cards {
		l.place(card, cards[(i+1)%len(cards)], slices.Contains(there, card))
	}
}

// place keeps one line of "Left to do" for a card that is not in its place yet. A goal about two keys on the same cards asks
// twice, and an earlier goal can have left a line too: the last answer about a card is the one that counts.
func (l *Leader) place(card, apart string, there bool) {
	l.placed = append(l.placed, card)
	l.left = slices.DeleteFunc(l.left, func(old Left) bool { return old.Kind == leftCardPlace && old.Card == card })
	if !there {
		l.left = append(l.left, Left{Kind: leftCardPlace, Card: card, ApartFrom: apart})
	}
}

// readDay reads a day as the bundle writes one, and says whether it is after today.
func readDay(day string, now time.Time) (time.Time, bool) {
	t, err := time.Parse(time.DateOnly, day)
	return t, err == nil && day > now.UTC().Format(time.DateOnly)
}
