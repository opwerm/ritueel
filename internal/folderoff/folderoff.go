// Package folderoff takes a folder of keys off the list of owners. The app and `ritueel files forget` use it, so that
// both read, refuse and say the same. It deletes no file and changes no folder: one entry of the list goes, and nothing
// else. The names, looks and notes of cards stay, because the cards still exist.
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
)

// State says whether the folder could be read. The zero value is a folder that cannot be read.
type State int

// The states.
const (
	Unreadable State = iota
	Missing
	Read
)

// The errors that a caller tells apart. After each of them the list is as it was.
var (
	ErrNotListed = errors.New("this folder is not on your list")
	ErrTwice     = errors.New("several folders of your list are this one folder, so name it as the list has it (ritueel files shows that)")
	ErrName      = errors.New("this is not the name of the owner, and nothing was changed")
	ErrChanged   = errors.New("the list or the folder changed since it was shown, and nothing was changed: look again")
)

// Refused says why the folder cannot be taken off the list now, and what to do.
type Refused string

// Error is the sentence.
func (r Refused) Error() string { return string(r) }

// Facts are what the person is told about one folder of the list before the yes. Make them with [Look].
type Facts struct {
	// Owner is the name of the owner as the list shows it, and what the person types. OwnerFolder is the name of the
	// owner's folder in the default place.
	Owner, OwnerFolder string
	// Path is the folder as the list has it.
	Path  string
	State State
	// Cards are the names of the cards of the folder, "" for one without a name. InUse is how many keys in use it
	// holds; keys of a test are not counted. Both are empty when the folder was not read.
	Cards []string
	InUse int
	// Own is true for a folder in ritueel's own place for keys. ritueel reads that place before it empties a card,
	// whatever the list says.
	Own bool
	// Refused is why the folder cannot be taken off now, "" when it can.
	Refused Refused

	store *owners.Store
	entry []string
}

// Look reads the list and the folder that dir names. It changes nothing.
func Look(ctx context.Context, store *owners.Store, dir string) (*Facts, error) {
	f, _, err := look(ctx, store, dir)
	return f, err
}

func look(ctx context.Context, store *owners.Store, dir string) (*Facts, *owners.List, error) {
	list, err := store.Read()
	switch {
	case errors.Is(err, owners.ErrMissing):
		return nil, nil, ErrNotListed
	case err != nil:
		return nil, nil, fmt.Errorf("the list of your owners %s cannot be used, and nothing was changed: %w", jsonset.EscapeExact(store.ListPath()), err)
	}
	owner, path, err := find(list, dir)
	if err != nil {
		return nil, nil, err
	}
	f := &Facts{Owner: owner.Name, OwnerFolder: owner.Folder, Path: path, store: store,
		entry: append([]string{owner.Name, owner.Folder}, owner.Bundles...)}
	names := map[string]string{}
	for _, c := range list.Cards {
		names[c.Serial] = c.Name
	}
	folder, open := cardfacts.ReadFolder(ctx, owner.Name, path, names)
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	switch _, err := os.Stat(path); {
	case errors.Is(err, fs.ErrNotExist):
		f.State = Missing
	case folder.Readable:
		f.State = Read
	}
	f.Own = f.State != Missing && inside(store.DataPath(), path)
	if f.State != Read {
		return f, list, nil
	}
	f.Cards, f.InUse = cardsOf(folder, names), keysInUse(folder.Keys)
	plan, err := store.ReadPlan(owner)
	switch {
	case errors.Is(err, owners.ErrMissing):
	case err != nil:
		f.Refused = Refused("The plan of " + jsonset.Escape(owner.Name) + " that was not finished cannot be read, so ritueel cannot tell whether it uses this folder. The plan is in " +
			jsonset.EscapeExact(store.OwnerPath(owner)) + ".")
	case plan.Bundle == filepath.Base(path):
		f.Refused = "A plan that you did not finish uses this folder. Go on with it or end it first."
	}
	if open {
		f.Refused = "A ceremony in this folder stopped and is not closed. Go on with it or close it first."
	}
	return f, list, nil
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

// inside reports whether path lies two levels below place, where a folder of keys of the default place lies.
func inside(place, path string) bool {
	real := func(p string) string {
		if r, err := filepath.EvalSymlinks(p); err == nil {
			return r
		}
		return p
	}
	return real(filepath.Dir(filepath.Dir(real(path)))) == real(place)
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

// Forget takes the folder off the list. typed is what the person typed: the name of the owner. The list and the folder
// are read again, and nothing is written when they say something else than what was shown.
func (f *Facts) Forget(ctx context.Context, typed string) error {
	if f.Refused != "" {
		return f.Refused
	}
	if typed != f.Owner {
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
	case !slices.Equal(now.entry, f.entry), now.Path != f.Path, now.State != f.State, now.InUse != f.InUse, !slices.Equal(now.Cards, f.Cards):
		return ErrChanged
	}
	list.RemoveBundle(f.Path)
	// Save writes under the lock of the list, and only over the list that was read here.
	if err := f.store.Save(list); errors.Is(err, owners.ErrChanged) {
		return ErrChanged
	} else if err != nil {
		return err
	}
	return nil
}

// Lines say what is there and what it costs, one sentence each, before the yes.
func (f *Facts) Lines() []string {
	out := []string{"Owner: " + jsonset.Escape(f.Owner), "Folder: " + jsonset.EscapeExact(f.Path)}
	switch f.State {
	case Missing:
		out = append(out, "The folder is not there, so ritueel cannot say which cards and keys it holds.")
	case Unreadable:
		out = append(out, "The folder cannot be read, so ritueel cannot say which cards and keys it holds.")
	default:
		var cards []string
		unnamed := 0
		for _, c := range f.Cards {
			if c == "" {
				unnamed++
			} else {
				cards = append(cards, jsonset.EscapeExact(c))
			}
		}
		if unnamed > 0 {
			cards = append(cards, fmt.Sprintf("%d without a name", unnamed))
		}
		if len(cards) == 0 {
			out = append(out, "Cards of this folder: none.")
		} else {
			out = append(out, "Cards of this folder: "+strings.Join(cards, ", ")+".")
		}
		keys := fmt.Sprintf("%d keys in use", f.InUse)
		switch f.InUse {
		case 0:
			keys = "no key in use"
		case 1:
			keys = "1 key in use"
		}
		out = append(out, "It holds "+keys+". Test keys are not counted.")
	}
	if f.Own {
		return append(out,
			"After this, ritueel no longer shows the keys in this folder. No file is deleted.",
			"The folder is in ritueel's own place for keys. So ritueel still reads it before it empties a card.",
			"To end that too, move the folder out of "+jsonset.EscapeExact(f.store.DataPath())+".")
	}
	return append(out, "After this, ritueel no longer knows the keys in this folder and no longer warns about them. No file is deleted.")
}

// Done says what follows, after the folder is off the list.
func (f *Facts) Done() []string {
	path := jsonset.EscapeExact(f.Path)
	first := "ritueel no longer knows the keys in this folder and no longer warns about them."
	if f.Own {
		first = "ritueel no longer shows the keys in this folder. It still reads the folder before it empties a card."
	}
	kept := "Nothing was deleted: the folder is still at " + path + "."
	if f.State == Missing {
		kept = "Nothing was deleted. The folder was not at " + path + "."
	}
	return []string{first, kept, "To add it again: in ritueel app, choose “Use my keys on another computer”, then this folder."}
}
