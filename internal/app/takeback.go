package app

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/smartcard/openpgpapp"
	"ritueel.id/ritueel/internal/wanted"
)

// What the end of a plan takes back. A step of a new card writes the card into the wanted files before it gives the card its
// PIN. When the plan ends before the card got anything from ritueel, those files would still ask for keys on it, also when it
// is a card that ritueel refused: ritueel apply would be led to that card, and the window would add no other one. So these
// files go with the plan. Only what the journal proves is taken back. In doubt the files stay, and the words of the end say
// how the person takes them out.

const delegationDir = "want/delegations"

// blank marks the cards on which, by the journal, no key was made or loaded and for which no file was locked. A ceremony that
// readies a card locks a file before it changes the card, and never removes that file, so without one the card has every
// secret that it had before, but for the PIN of the person. What cannot be read proves nothing.
func (f *Facts) blank(fsys fsx.FS) {
	locked := map[string]bool{}
	ents, err := fsx.ReadDir(fsys, files.SealedCardsDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return
	}
	for _, e := range ents {
		if fsx.HasTempPrefix(e.Name()) {
			continue // it never got its name, so the card was not changed
		}
		name, _, ok := files.ParseSealedCardPath(files.SealedCardsDir + "/" + e.Name())
		if !ok {
			return
		}
		locked[name] = true
	}
	serials := map[string]string{} // of the cards that are still possible
	for name, c := range f.Cards {
		if !locked[name] {
			serials[name] = c.Serial.String()
		}
	}
	if len(serials) == 0 {
		return // so a bundle whose cards are all ready is not read again
	}
	runs, err := fsx.ReadDir(fsys, "history")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return
	}
	for _, run := range runs {
		dir := "history/" + run.Name()
		if _, err := fsx.ReadFile(fsys, dir+"/"+files.AttemptFile); errors.Is(err, fs.ErrNotExist) {
			continue // it did not begin
		} else if err != nil {
			return
		}
		used, err := fsx.ReadDir(fsys, dir+"/"+files.WantedDir+"/"+cardDir)
		if errors.Is(err, fs.ErrNotExist) {
			continue // it used no card
		}
		if err != nil {
			return
		}
		data, err := fsx.ReadFile(fsys, dir+"/"+files.PlanFile)
		if err != nil {
			return
		}
		plan, err := files.ReadPlan(data)
		if err != nil {
			return
		}
		readies := plan.CardSetup != nil || plan.CardAdoption != nil
		for _, e := range used {
			data, err := fsx.ReadFile(fsys, dir+"/"+files.WantedDir+"/"+cardDir+"/"+e.Name())
			if err != nil {
				return
			}
			then := strings.TrimSuffix(e.Name(), ".yaml")
			card, err := wanted.ParseCard(then, data)
			if err != nil {
				return
			}
			maps.DeleteFunc(serials, func(name, serial string) bool {
				same := name == then || wanted.SerialKey(serial) == card.SerialKey()
				return same && (!readies || locked[then])
			})
		}
	}
	for name := range serials {
		c := f.Cards[name]
		c.Blank = true
		f.Cards[name] = c
	}
}

// goneCard is a card whose files go with the plan. home are the facts of the bundle that names it, and entry is true when its
// line in the file of the main keys goes too.
type goneCard struct {
	home   *Facts
	name   string
	serial openpgpapp.Serial
	entry  bool
}

// goneCard gives the card when the bundle proves that nothing was done for it, and every file that names it is as ritueel
// wrote it.
func (f *Facts) goneCard(name string) (goneCard, bool) {
	c, there := f.Cards[name]
	if !there || !c.Blank || f.Ended[name] != "" {
		return goneCard{}, false
	}
	entry, ok := f.asWritten(name)
	return goneCard{home: f, name: name, serial: c.Serial, entry: entry}, ok
}

// goes are the cards of the plan whose files the end of it takes back. Nothing is taken out of a file that is not as ritueel
// wrote it. The caller holds the lock.
func (s *Sitting) goes(job Job, f *Facts) (out []goneCard) {
	if s.practising { // the folder of a practice is for the bin as a whole
		return nil
	}
	look := func(home *Facts, names ...string) {
		if home == nil {
			return
		}
		for _, name := range names {
			if g, ok := home.goneCard(name); ok && !holdsKey(s.bundles, KnownCard{Serial: g.serial}) {
				out = append(out, g)
			}
		}
	}
	if j, ok := job.(*lostRootJob); ok { // its two kinds of keys are in two bundles, and it works in one of them now
		look(j.gpg, append(slices.Clone(j.days), j.newRoot)...)
		look(j.root, j.newKey)
		return out
	}
	look(f, madeCards(job, f)...)
	return out
}

// without are the facts after the files of the cards are gone. Cards of another bundle change nothing.
func (f *Facts) without(gone []goneCard) *Facts {
	if f == nil || !slices.ContainsFunc(gone, func(g goneCard) bool { return g.home == f }) {
		return f
	}
	out := *f
	out.Cards, out.taken = maps.Clone(f.Cards), true
	for _, g := range gone {
		if g.home == f {
			delete(out.Cards, g.name)
		}
	}
	return &out
}

// waits reports whether the files of the keys ask for a step.
func (f *Facts) waits() bool {
	if f.taken {
		// Nothing waited when the plan began, and the files of its card are as good as gone. What is left is a key for mail
		// that the end of a published key asked for.
		return f.MainKeys() && encrypts(f.Dir) && !f.Encrypted
	}
	if f.Open != "" {
		return true // the end of the plan closes a ceremony that was begun, and the files ask for the same one again
	}
	due, err := dueNow(f)
	return err == nil && due != next.Nothing
}

// delegationText is the wanted file of one key of a day-to-day card.
func delegationText(capability, card string) string {
	return "version: 1\ntype: openpgp-subkey\nroot: openpgp\ncapability: " + capability + "\ncard: " + card + "\ntouch: on\n"
}

// namesCard matches a line of a wanted file that names the card.
func namesCard(name string) *regexp.Regexp {
	return regexp.MustCompile(`(?m)^.*\bcard: *["']?` + regexp.QuoteMeta(name) + `["']?(?:[ ,}#].*)?$`)
}

// comments are the comments of a wanted file.
var comments = regexp.MustCompile(`(?m)(?:^|[ \t])#.*$`)

// keyLine is a line of the file of the main keys as this package writes it.
var keyLine = regexp.MustCompile(`^  - \{label: [A-Z], role: (?:published|standby), card: [^ ,]+, .*\}$`)

// asWritten reports whether every wanted file that names the card is as ritueel wrote it, and whether the file of the main keys
// has a line for it that came with the card. The entry of a new root key in ritueel.yaml goes before the card: see
// [dropRootKey].
func (f *Facts) asWritten(name string) (entry, ok bool) {
	if entryStays(f, name) != "" {
		return false, false
	}
	text := func(rel string) (string, bool) {
		b, err := fromBundle(f.Dir, rel)
		return string(b), err == nil
	}
	c := f.Cards[name]
	card, read := text(cardPath(name))
	if !read || card != cardText(c.Serial, c.Kind, "piv") && card != cardText(c.Serial, c.Kind, "openpgp") {
		return false, false
	}
	own := map[string]string{}
	for what, capability := range capabilities {
		own[delegationOf(what, name)+".yaml"] = delegationText(capability, name)
	}
	ents, err := os.ReadDir(filepath.Join(f.Dir, filepath.FromSlash(delegationDir)))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, false
	}
	for _, e := range ents {
		if fsx.HasTempPrefix(e.Name()) {
			continue
		}
		b, read := text(delegationDir + "/" + e.Name())
		if !read || b != own[e.Name()] && (own[e.Name()] != "" || namesCard(name).MatchString(b)) {
			return false, false
		}
	}
	root, read := text(openpgpRootPath)
	if !read {
		return false, !exists(filepath.Join(f.Dir, filepath.FromSlash(openpgpRootPath)))
	}
	switch lines := namesCard(name).FindAllString(root, -1); {
	case len(lines) == 0:
		return false, true
	case len(lines) > 1 || !keyLine.MatchString(lines[0]):
		return false, false
	default:
		// two kinds of bundles name their root cards from the first step on, before there is a card
		return f.Software == nil && !strings.Contains(lines[0], ", replaces: none,"), true
	}
}

// errOvertaken is a bundle that another program or a person changed after it was judged which files go with the plan.
var errOvertaken = errors.New("app: the files of a card changed while the plan was ended")

const overtakenWords = "The files of your keys changed just now, in another program or by hand. So ritueel did not end your plan. " +
	"Read on its page what stays, and then end the plan again."

// take removes the wanted files of the card. The card file is the last one, so a program that ends in the middle leaves files
// that hold together: the next end of the plan goes on, and so does the plan, which writes the missing ones again. Everything
// is judged again here, where no other program can change the bundle.
func (g goneCard) take(ctx context.Context) error {
	dir := g.home.Dir
	return change(dir, func(w *fsx.Writer) error {
		f, err := readFacts(ctx, Book{}, dir)
		if err != nil {
			return err
		}
		if now, ok := f.goneCard(g.name); !ok || now.serial != g.serial || now.entry != g.entry {
			return errOvertaken
		}
		if g.entry {
			if err := w.Ready(); err != nil {
				return err
			}
			if err := editRoot(w, dir, func(text string) (string, error) {
				lines := namesCard(g.name).FindAllString(text, -1)
				if len(lines) != 1 {
					return "", errHandEdited
				}
				return strings.Replace(text, lines[0]+"\n", "", 1), nil
			}); err != nil {
				return err
			}
		}
		gone := []string{cardPath(g.name)}
		for what := range capabilities {
			gone = slices.Insert(gone, 0, delegationDir+"/"+delegationOf(what, g.name)+".yaml")
		}
		for _, rel := range gone {
			if err := w.Ready(); err != nil {
				return err
			}
			if err := os.Remove(filepath.Join(dir, filepath.FromSlash(rel))); errors.Is(err, fs.ErrNotExist) {
				continue
			} else if err != nil {
				return errNotWritten
			}
			if err := syncDir(filepath.Join(dir, filepath.FromSlash(filepath.Dir(rel)))); err != nil {
				return err
			}
		}
		return nil
	})
}

// goneWords say what is true of a card whose files go with the plan. known is true when its PIN was set to the end.
func goneWords(name string, known, keys bool) string {
	words := "The card that you tried as " + name + " got no key. It has the PIN that it had before, or the last one that you typed for it."
	if known {
		words = name + " got no key. It has the PIN that you chose for it."
	}
	if keys {
		words += " The files of your keys do not ask for a key on it any more."
	}
	return words
}

// takeOut says how a person ends by hand that the files ask for keys on a card. It is "" when they do not name it.
func (f *Facts) takeOut(name string) string {
	var found []string
	for _, rel := range []string{cardPath(name), delegationDir + "/" + delegationOf(signing, name) + ".yaml", delegationDir + "/" + delegationOf(login, name) + ".yaml"} {
		if inBundle(f.Dir, rel) {
			found = append(found, rel)
		}
	}
	if root, err := fromBundle(f.Dir, openpgpRootPath); err == nil && namesCard(name).Match(root) {
		found = append(found, "the line with "+name+" in "+openpgpRootPath)
	}
	if len(found) == 0 {
		return ""
	}
	return " If " + name + " is not to get a key, or ritueel refuses that card, take this out of the folder of your keys: " + strings.Join(found, ", ") + "."
}
