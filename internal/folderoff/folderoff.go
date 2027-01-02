// Package folderoff takes a folder of keys off the list of owners. The app and `ritueel files forget` use it, so that
// both read, refuse and say the same. It deletes no file of a folder of keys: one entry of the list goes. For a folder
// that is not there or cannot be read, the unfinished plan of that folder ends with it, because nobody can go on with
// it. The names, looks and notes of cards stay, because the cards still exist.
//
// It weakens a rule: ritueel empties no card that a folder of the list needs (record 0037, rules 8 and 9). So the person
// is told first what it costs, and says yes with the name of the owner.
package folderoff

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/cardfacts"
	"ritueel.id/ritueel/internal/cardview"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/owners"
	"ritueel.id/ritueel/internal/wanted"
	"ritueel.id/ritueel/internal/window/question"
)

// State says whether the folder could be read. The zero value is a folder that cannot be read.
type State int

// The states.
const (
	Unreadable State = iota
	Missing
	Read
)

// The errors that a caller tells apart. After each of them but ErrHalf the list and the plans are as they were.
var (
	ErrNotListed = errors.New("this folder is not on your list")
	ErrTwice     = errors.New("several folders of your list are this one folder, so name it as the list has it (ritueel files shows that)")
	ErrName      = errors.New("this is not what was asked for, and nothing was changed")
	ErrChanged   = errors.New("the list or the folder changed since it was shown, and nothing was changed: look again")
	// ErrHalf says that the plan is ended and the list was not written.
	ErrHalf = errors.New("the unfinished plan of this folder is ended, but the folder is still on your list: look again and take it off")
)

// answerWords are typed in the place of the name of an owner that cannot be typed safely.
const answerWords = "take it off"

// planFile is the name of the file of an unfinished plan, in the folder of its owner (record 0028).
const planFile = "plan.json"

// Refused says why the folder cannot be taken off the list now, and what to do.
type Refused string

// Error is the sentence.
func (r Refused) Error() string { return string(r) }

// Facts are what the person is told about one folder of the list before the yes. Make them with [Look].
type Facts struct {
	// Owner is the name of the owner as the list shows it. OwnerFolder is the name of the owner's folder in the
	// default place.
	Owner, OwnerFolder string
	// Path is the folder as the list has it.
	Path  string
	State State
	// Cards are the names of the cards of the folder, "" for one without a name. InUse is how many keys in use it
	// holds; keys of a test are not counted. Of a folder that cannot be read whole they are what could be read.
	Cards []string
	InUse int
	// Why says what could not be read of a folder that cannot be read whole.
	Why string
	// Open is true when a ceremony in the folder stopped and is not closed.
	Open bool
	// Own is true for a folder in ritueel's own place for keys. ritueel reads that place before it empties a card,
	// whatever the list says.
	Own bool
	// Practice is true for a folder of the list of practising.
	Practice bool
	// EndsPlan is true when the unfinished plan of this folder ends with it.
	EndsPlan bool
	// Refused is why the folder cannot be taken off now, "" when it can.
	Refused Refused

	store *owners.Store
	entry []string
	owner owners.Owner
	plan  *owners.Plan
}

// Look reads the list and the folder that dir names. It changes nothing.
func Look(ctx context.Context, store *owners.Store, dir string) (*Facts, error) {
	f, _, err := look(ctx, store, dir)
	return f, err
}

// LookBoth is [Look] in the list of the person's keys, and then in the list of practising.
func LookBoth(ctx context.Context, store, practice *owners.Store, dir string) (*Facts, error) {
	f, err := Look(ctx, store, dir)
	if !errors.Is(err, ErrNotListed) {
		return f, err
	}
	p, err := Look(ctx, practice, dir)
	if err != nil {
		return nil, err
	}
	p.Practice = true
	return p, nil
}

func look(ctx context.Context, store *owners.Store, dir string) (*Facts, *owners.List, error) {
	list, err := store.Read()
	switch {
	case errors.Is(err, owners.ErrMissing):
		return nil, nil, ErrNotListed
	case err != nil:
		return nil, nil, fmt.Errorf("the list of your owners %s cannot be used, and nothing was changed: %w", jsonset.Escape(store.ListPath()), err)
	}
	owner, path, err := find(list, dir)
	if err != nil {
		return nil, nil, err
	}
	f := &Facts{Owner: owner.Name, OwnerFolder: owner.Folder, Path: path, store: store, owner: owner,
		entry: append([]string{owner.Name, owner.Folder}, owner.Bundles...)}
	names := map[string]string{}
	for _, c := range list.Cards {
		names[c.Serial] = c.Name
	}
	folder, open, why := cardfacts.ReadFolder(ctx, owner.Name, path, names)
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	switch _, err := os.Stat(path); {
	case errors.Is(err, fs.ErrNotExist):
		f.State = Missing
	case folder.Readable:
		f.State = Read
	}
	f.Own = own(store.DataPath(), path)
	if f.State != Missing {
		f.Cards, f.InUse, f.Open = cardsOf(folder, names), keysInUse(folder.Keys), open
	}
	if f.State == Unreadable && len(why) > 0 {
		f.Why = why[0]
	}
	f.judgePlan()
	return f, list, nil
}

// judgePlan says what an unfinished plan of the owner, and an open ceremony, do to the folder.
func (f *Facts) judgePlan() {
	plan, err := f.store.ReadPlan(f.owner)
	base := filepath.Base(f.Path)
	switch {
	case errors.Is(err, owners.ErrMissing):
	case err != nil:
		f.Refused = Refused("The plan of " + jsonset.Escape(f.Owner) + " that was not finished cannot be read, so ritueel cannot tell whether it is of this folder, and does not delete it. " +
			"Move the file " + jsonset.Escape(filepath.Join(f.store.OwnerPath(f.owner), planFile)) + " away by hand first.")
	case plan.Bundle != base:
	case f.State == Read:
		f.Refused = "A plan that you did not finish uses this folder. Go on with it or end it first."
	default:
		// a plan says the name of its folder alone, and no two folders of a list have one name
		f.plan, f.EndsPlan = plan, true
	}
	if f.State == Read && f.Open {
		f.Refused = "A ceremony in this folder stopped and is not closed. Go on with it or close it first."
	}
}

// find is the entry of the list for dir: the folder with this path, or else the one that is the same folder by another
// way, such as a link.
func find(list *owners.List, dir string) (owners.Owner, string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil || dir == "" {
		return owners.Owner{}, "", ErrNotListed
	}
	for _, o := range list.Owners {
		if slices.Contains(o.Bundles, abs) {
			return o, abs, nil
		}
	}
	there, err := os.Stat(abs)
	if err != nil {
		return owners.Owner{}, "", ErrNotListed
	}
	var owner owners.Owner
	path := ""
	for _, o := range list.Owners {
		for _, p := range o.Bundles {
			if info, err := os.Stat(p); err == nil && os.SameFile(there, info) {
				if path != "" {
					return owners.Owner{}, "", ErrTwice
				}
				owner, path = o, p
			}
		}
	}
	if path == "" {
		return owners.Owner{}, "", ErrNotListed
	}
	return owner, path, nil
}

// own reports whether ritueel reads the folder at path also when no list names it: something stands there, and it, or
// what it links to, lies two levels below place, where a folder of keys of the default place lies.
func own(place, path string) bool {
	if _, err := os.Lstat(path); err != nil {
		return false
	}
	real := func(p string) string {
		if r, err := filepath.EvalSymlinks(p); err == nil {
			return r
		}
		return p
	}
	below := func(p string) bool { return real(filepath.Dir(filepath.Dir(p))) == real(place) }
	return below(path) || below(real(path))
}

// cardsOf are the names of the cards that the folder knows, each card once.
func cardsOf(folder cardview.Folder, names map[string]string) []string {
	known := map[string]string{}
	add := func(serial, name string) {
		key := wanted.SerialKey(serial)
		if key == "" {
			key = "name " + name
		}
		if known[key] == "" {
			known[key] = name
		}
		if names[key] != "" {
			known[key] = names[key]
		}
	}
	for _, c := range folder.Cards {
		add(c.Serial, c.Name)
	}
	for _, k := range folder.Keys {
		for _, h := range k.Homes {
			add(h.Serial, h.Name)
		}
	}
	var out []string
	for _, name := range known {
		out = append(out, name)
	}
	slices.SortFunc(out, strings.Compare)
	return out
}

// keysInUse counts each key once, also when several records name it.
func keysInUse(keys []cardview.Key) int {
	seen := map[string]bool{}
	n := 0
	for _, k := range keys {
		if !cardview.InUse(k) {
			continue
		}
		id := k.PublicSHA256 + "/" + string(k.Public) + "/" + string(k.Fingerprint)
		if id == "//" || !seen[id] {
			n++
		}
		seen[id] = true
	}
	return n
}

// Answer is what the person types for the yes: the name of the owner, or "take it off" for a name that cannot be typed
// safely.
func (f *Facts) Answer() string {
	if question.Typable(f.Owner) {
		return f.Owner
	}
	return answerWords
}

// Forget takes the folder off the list. typed is what the person typed: [Facts.Answer]. The list and the folder are read
// again, and nothing is changed when they say something else than what was shown. A plan that ends with the folder is
// ended first: when the list cannot be written after that, the same can be done again.
func (f *Facts) Forget(ctx context.Context, typed string) error {
	if f.Refused != "" {
		return f.Refused
	}
	if typed != f.Answer() {
		return ErrName
	}
	now, list, err := look(ctx, f.store, f.Path)
	switch {
	case errors.Is(err, ErrNotListed):
		return ErrChanged
	case err != nil:
		return err
	case now.Refused != "":
		return now.Refused
	case !slices.Equal(now.entry, f.entry), now.Path != f.Path, now.State != f.State, now.InUse != f.InUse, !slices.Equal(now.Cards, f.Cards),
		now.EndsPlan != f.EndsPlan, now.Open != f.Open:
		return ErrChanged
	}
	if now.plan != nil {
		// DropPlan deletes only the plan that was read here
		if err := f.store.DropPlan(now.owner, now.plan); errors.Is(err, owners.ErrChanged) {
			return ErrChanged
		} else if err != nil {
			return err
		}
	}
	list.RemoveBundle(f.Path)
	// Save writes under the lock of the list, and only over the list that was read here.
	err = f.store.Save(list)
	switch {
	case err == nil:
		return nil
	case now.plan != nil:
		return fmt.Errorf("%w (%w)", ErrHalf, err)
	case errors.Is(err, owners.ErrChanged):
		return ErrChanged
	}
	return err
}

// costs is what follows for the cards of a folder that ritueel reads no longer.
var costs = []string{
	"ritueel no longer knows the keys in this folder and no longer warns about them.",
	"ritueel can then empty these cards, after a longer yes. That deletes the keys for ever.",
}

// moveOut says how a folder of the default place is read no longer.
func (f *Facts) moveOut(show func(string) string) string {
	return "To end that too, move the folder out of " + show(f.store.DataPath()) + "."
}

// Lines say what is there and what it costs, before the yes. show writes a name or a path for the place where it is
// shown: [jsonset.Escape] for a terminal, and as it is for a page that writes it safely itself.
func (f *Facts) Lines(show func(string) string) []string {
	out := []string{"Owner: " + show(f.Owner), "Folder: " + show(f.Path)}
	if f.Practice {
		out = append(out, "This folder is of a practice, with test keys.")
	}
	out = append(out, f.holds(show)...)
	if f.EndsPlan {
		out = append(out, "The plan that you did not finish for this folder ends too. Its steps cannot be gone on with.")
	}
	if f.Own {
		out = append(out,
			"After this, ritueel no longer shows the keys in this folder. No file of the folder is deleted.",
			"The folder is in ritueel's own place for keys. So ritueel still reads it before it empties a card.",
			f.moveOut(show))
	} else {
		out = append(out, "After this, "+costs[0], costs[1], "No file of the folder is deleted.")
	}
	if f.Answer() != f.Owner {
		out = append(out, `The name of the owner cannot be typed safely, so you type "`+answerWords+`" in its place.`)
	}
	return out
}

// holds says which cards and keys are in the folder, as far as ritueel knows.
func (f *Facts) holds(show func(string) string) (out []string) {
	var cards []string
	unnamed := 0
	for _, c := range f.Cards {
		if c == "" {
			unnamed++
		} else {
			cards = append(cards, show(c))
		}
	}
	if unnamed > 0 {
		cards = append(cards, fmt.Sprintf("%d without a name", unnamed))
	}
	keys := fmt.Sprintf("%d keys in use", f.InUse)
	switch f.InUse {
	case 0:
		keys = "no key in use"
	case 1:
		keys = "1 key in use"
	}
	switch f.State {
	case Missing:
		return []string{"The folder is not there, so ritueel cannot say which cards and keys it holds."}
	case Unreadable:
		out = []string{"The folder cannot be read whole: " + show(f.Why) + "."}
		if len(cards) > 0 {
			out = append(out, "Cards of this folder, as far as it could be read: "+strings.Join(cards, ", ")+".")
		}
		if f.InUse > 0 {
			out = append(out, "It holds at least "+keys+", and may hold more. Test keys are not counted.")
		} else {
			out = append(out, "ritueel cannot say which keys it holds.")
		}
		if f.Open {
			out = append(out, "A ceremony in this folder stopped and is not closed.")
		}
		return out
	}
	if len(cards) == 0 {
		cards = []string{"none"}
	}
	return []string{"Cards of this folder: " + strings.Join(cards, ", ") + ".", "It holds " + keys + ". Test keys are not counted."}
}

// Done says what follows, after the folder is off the list. show is that of [Facts.Lines].
func (f *Facts) Done(show func(string) string) []string {
	path := show(f.Path)
	out := slices.Clone(costs)
	if f.Own {
		out = []string{"ritueel no longer shows the keys in this folder. It still reads the folder before it empties a card.", f.moveOut(show)}
	}
	if f.EndsPlan {
		out = append(out, "The unfinished plan of this folder ended too.")
	}
	if f.State == Missing {
		out = append(out, "No file was deleted. The folder was not at "+path+".")
	} else {
		out = append(out, "Nothing of the folder was deleted: it is still at "+path+".")
	}
	if f.Practice {
		return out
	}
	return append(out, "To add it again: in ritueel app, choose “Use my keys on another computer”, then this folder.")
}
