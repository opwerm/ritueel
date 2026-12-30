package owners

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/wanted"
)

// Bundle is what a bundle says about its owner and its cards, for the list. It is read from the settings and the card files
// alone: nothing here says that a key is good.
type Bundle struct {
	// Name is the name of the person or of the company, and "" when the settings cannot be read.
	Name string
	// Personal is true for the bundle of a person's own key.
	Personal bool
	Cards    []Card
	// Unread are the card files that cannot be read, by the name of the card.
	Unread []string
}

// LookAt reads what a bundle says for the list. A folder that is not there is an error that wraps [fs.ErrNotExist], and so
// is one that has no settings.
func LookAt(path string) (*Bundle, error) {
	fsys, err := fsx.OpenFS(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = fsys.Close() }() // it was opened to read only
	return Look(fsys)
}

// Look is [LookAt] for a folder that is open.
func Look(fsys fsx.FS) (*Bundle, error) {
	b := &Bundle{}
	settings, err := wanted.LoadSettings(fsys)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, err
	case err != nil: // the folder is a bundle, and its owner is not known
	case settings.Personal && settings.Person != nil:
		b.Name, b.Personal = settings.Person.Name, true
	default:
		b.Name = settings.Name
	}
	names, err := wanted.ListCardNames(fsys)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, name := range names {
		card, err := wanted.LoadCard(fsys, name)
		if err != nil {
			b.Unread = append(b.Unread, name)
			continue
		}
		b.Cards = append(b.Cards, Card{Serial: card.SerialKey(), Name: card.Name})
	}
	return b, nil
}

// LeftOut is something in the default place that a list which was built again does not hold, with the reason in words.
type LeftOut struct{ Path, Why string }

// Rebuild builds a list from the bundles in the default place (record 0020, rule 12). It writes nothing. The names of the
// owners and the names and serial numbers of the cards come back. Colours, names on GitHub and names of cards that ritueel
// did not set up do not, and neither does a folder in another place: the caller asks for those, and adds each with
// [List.AddBundle]. No list and no default place give an empty list. What cannot be looked at, the default place or a folder
// in it, is in the second result and the rest is read; the only error for the whole run is a home folder that is not there.
func (s *Store) Rebuild() (*List, []LeftOut, error) {
	l := &List{}
	var out []LeftOut
	owners, err := s.folders(nil)
	switch {
	case errors.Is(err, ErrNoHome):
		return nil, nil, err
	case err != nil:
		return l, []LeftOut{{s.DataPath(), err.Error()}}, nil
	}
	for _, dir := range owners {
		more, err := s.rebuildOwner(l, dir)
		if err != nil {
			out = append(out, LeftOut{s.OwnerPath(Owner{Folder: dir}), err.Error()})
			continue
		}
		out = append(out, more...)
	}
	return l, out, nil
}

// folders are the names of the folders in the default place, or in one of its folders. A link is not one, and nor is a name
// that ritueel does not give.
func (s *Store) folders(below []string) ([]string, error) {
	fsys, err := fsx.OpenFS(s.home)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s", ErrNoHome, jsonset.EscapeExact(s.home))
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = fsys.Close() }() // it was opened to read only
	entries, err := fsx.ReadDir(fsys, filepath.ToSlash(filepath.Join(append(append([]string{}, dataPath...), below...)...)))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() && wanted.ValidName(e.Name()) == nil {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// rebuildOwner adds the owner of one folder of the default place, with the bundles in it.
func (s *Store) rebuildOwner(l *List, dir string) ([]LeftOut, error) {
	names, err := s.folders([]string{dir})
	if err != nil {
		return nil, err
	}
	ownerPath := s.OwnerPath(Owner{Folder: dir})
	if len(l.Owners) >= maxOwners {
		return []LeftOut{{ownerPath, "the list is full"}}, nil
	}
	var out []LeftOut
	var paths []string
	var person, company string
	bundles := map[string]*Bundle{}
	for _, name := range names {
		path := filepath.Join(ownerPath, name)
		b, err := LookAt(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue // a folder without settings is no bundle
		}
		if err != nil {
			out = append(out, LeftOut{path, err.Error()})
			continue
		}
		paths, bundles[path] = append(paths, path), b
		switch {
		case b.Personal && person == "":
			person = b.Name
		case !b.Personal && company == "":
			company = b.Name
		}
	}
	if len(paths) == 0 {
		return out, nil // an empty folder makes no owner
	}
	owner := l.freeName(person, company, dir)
	l.Owners = append(l.Owners, Owner{Name: owner, Folder: dir})
	for _, path := range paths {
		if err := l.AddBundle(owner, path); err != nil {
			out = append(out, LeftOut{path, err.Error()})
			continue
		}
		for _, name := range bundles[path].Unread {
			out = append(out, LeftOut{path, "the card file " + name + " cannot be read"})
		}
		for _, c := range bundles[path].Cards {
			// the first bundle that knows the card gives it its name in the list
			if _, ok := l.Card(c.Serial); !ok && len(l.Cards) < maxCards {
				l.Cards = append(l.Cards, c)
			}
		}
	}
	return out, nil
}

// freeName is the name of an owner that was found again: the person before the company, and the name of the folder when no
// bundle says one. Two folders with one name are two owners, and the second one says which folder is meant.
func (l *List) freeName(person, company, dir string) string {
	name := person
	if name == "" {
		name = company
	}
	if CheckName(name) != nil {
		name = dir
	}
	if l.Owner(name) == nil {
		return name
	}
	// the names of folders differ, but another owner can have this very name
	for n := 1; ; n++ {
		end := fmt.Sprintf(" (%s)", cut(dir, 20))
		if n > 1 {
			end = fmt.Sprintf(" (%s, %d)", cut(dir, 20), n)
		}
		r := []rune(name)
		if with := string(r[:min(len(r), maxName-len(end))]) + end; CheckName(with) == nil && l.Owner(with) == nil {
			return with
		}
	}
}
