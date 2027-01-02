package cardfacts

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"ritueel.id/ritueel/internal/cardview"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/owners"
	"ritueel.id/ritueel/internal/wanted"
)

// Result is what [Read] found.
type Result struct {
	Input cardview.Input
	// NeverEmpty says whether a list marks the card as one that is never emptied. It is Unknown when one of the two lists
	// was not read, and the zero value is Unknown too. Only [cardview.No] lets a caller empty a part, whatever the verdict
	// of package cardview is: that package does not know the mark.
	NeverEmpty cardview.Tri
	// NotRead is everything that could not be read, for the person's own screen: it holds paths and names.
	NotRead []NotRead
	// Folders is every bundle folder that was asked for, whether it could be read or not. A caller that is about to empty
	// a card locks all of them, and holds the next answer to the same ones.
	Folders []Place
}

// Place is one bundle folder and the name of its owner.
type Place struct{ Owner, Path string }

// NotRead is one thing that could not be read, or that contradicts another one.
type NotRead struct {
	// Owner is the name of the owner, "" for a list.
	Owner string
	// Path is the folder or the file.
	Path string
	// Why is in words, and may hold text of the file.
	Why string
}

// Read reads everything that [cardview.Of] needs beside the card. home and settings are those of [owners.Open]. The list
// of the practice keys is read beside that of the person, because a spare card can hold both. It never fails: what it
// could not read stands in the input as not read.
func Read(ctx context.Context, home, settings string, card cardview.Card) Result {
	r := &reader{ctx: ctx}
	r.out.Input.Card = card
	in := &r.out.Input
	in.ListRead, in.PlansRead = true, true
	r.out.NeverEmpty = cardview.No
	key := wanted.SerialKey(strconv.FormatUint(uint64(card.Serial), 10))
	for _, s := range []struct {
		open     func(home, settings string) (*owners.Store, error)
		practice bool
	}{{owners.Open, false}, {owners.OpenPractice, true}} {
		store, err := s.open(home, settings)
		if err != nil {
			r.noList("", err)
			continue
		}
		r.store(store, s.practice, key)
	}
	return r.out
}

type reader struct {
	ctx context.Context
	out Result
}

func (r *reader) notRead(owner, path, why string) {
	r.out.NotRead = append(r.out.NotRead, NotRead{Owner: owner, Path: path, Why: why})
}

// noList says that a list, or the default place, was not read. Nobody then knows which folders and plans there are.
func (r *reader) noList(path string, err error) {
	r.out.Input.ListRead, r.out.Input.PlansRead = false, false
	r.mark(cardview.Unknown)
	r.notRead("", path, err.Error())
}

// mark takes the answer of one list. A mark of any list counts, and "no mark" only when every list says so.
func (r *reader) mark(says cardview.Tri) {
	if r.out.NeverEmpty != cardview.Yes && says != cardview.No {
		r.out.NeverEmpty = says
	}
}

// neverEmpty says whether a list that was read marks the card with the serial number key as one that is never emptied
// (record 0042). A list that was not read has answered already: see noList.
func neverEmpty(l *owners.List, key string) cardview.Tri {
	if l.NeverEmpty(key) {
		return cardview.Yes
	}
	return cardview.No
}

// owner is an owner of a list, or a folder of the default place that no list names.
type owner struct {
	owners.Owner
	listed bool
}

// store reads one list with its folders and plans. key is the serial number of the card.
func (r *reader) store(s *owners.Store, practice bool, key string) {
	in := &r.out.Input
	found, err := defaultPlace(s)
	if err != nil {
		r.noList(s.DataPath(), err)
	}
	list, err := s.Read()
	if practice && errors.Is(err, owners.ErrMissing) && len(found) == 0 {
		return // this person never practised
	}
	if err != nil {
		r.noList(s.ListPath(), err)
		list = &owners.List{}
	}
	r.mark(neverEmpty(list, key))
	names := map[string]string{}
	for _, c := range list.Cards {
		if _, twice := names[c.Serial]; twice {
			r.noList(s.ListPath(), errors.New("the list has one card twice"))
		}
		names[c.Serial] = c.Name
		if c.Name == "" {
			continue
		}
		in.ListCards = append(in.ListCards, cardview.Home{Serial: c.Serial, Name: c.Name})
		if wanted.SerialKey(c.Serial) == key && in.CardName == "" {
			in.CardName = c.Name
		}
	}
	for _, o := range merge(list.Owners, found) {
		var known []cardview.Home
		for _, c := range list.Cards {
			known = append(known, cardview.Home{Serial: c.Serial, Name: c.Name})
		}
		for _, dir := range o.Bundles {
			r.out.Folders = append(r.out.Folders, Place{Owner: o.Name, Path: dir})
			b := readBundle(r.ctx, o.Name, dir, names)
			in.Folders = append(in.Folders, b.out)
			in.Stops = append(in.Stops, b.stops...)
			if !b.opened || b.cardsUnread {
				in.PlansRead = false // refuses every card: what was not read can be about any of them
			}
			for _, why := range b.why {
				r.notRead(o.Name, dir, why)
			}
			for _, c := range b.out.Cards {
				known = append(known, cardview.Home{Serial: c.Serial, Name: c.Name})
			}
		}
		r.plan(s, o, known)
	}
}

// plan reads the stopped plan of the owner. known are the cards that its names can mean.
func (r *reader) plan(s *owners.Store, o owner, known []cardview.Home) {
	p, err := s.ReadPlan(o.Owner)
	if errors.Is(err, owners.ErrMissing) {
		return
	}
	if err != nil {
		r.out.Input.PlansRead = false
		r.notRead(o.Name, s.OwnerPath(o.Owner), "the plan that was stopped: "+err.Error())
		return
	}
	stop := stopOf(planNames(p), nil, known, o.Name)
	if _, err := guide.NameCards(p.Answers); err != nil {
		stop.CardsTold = cardview.No
		r.notRead(o.Name, s.OwnerPath(o.Owner), "the plan that was stopped does not say its cards: "+err.Error())
	}
	r.out.Input.Stops = append(r.out.Input.Stops, stop)
}

// planNames are the names of every card that a stopped plan holds, also in an answer that its goal does not ask for.
func planNames(p *owners.Plan) []string {
	n := p.Answers.Names
	out := slices.Concat(p.Cards(), n.Root, n.Daily, n.NewDaily, n.NewPair, n.Signing, []string{n.NewRoot, p.Answers.Lost})
	for _, k := range p.FoundKeys {
		out = append(out, k.RootCard)
	}
	return tidy(out)
}

func tidy(list []string) []string {
	out := slices.DeleteFunc(slices.Clone(list), func(s string) bool { return s == "" })
	slices.Sort(out)
	return slices.Compact(out)
}

// isSerial is false for the serial number 0, which is that of no card.
func isSerial(text string) bool {
	key := wanted.SerialKey(text)
	return key != "" && key != "0"
}

// stopOf is a stopped plan or an open ceremony with the names and the serial numbers of its cards. A name that known has
// gives the serial number of every card with it instead. Another one stays a name, with a second entry that is the name
// of no card, because a card of the same name in the folder of somebody else must not explain it.
func stopOf(names, serials []string, known []cardview.Home, where string) cardview.Stop {
	stop := cardview.Stop{CardsTold: cardview.Yes, Serials: slices.Clone(serials)}
	for _, name := range names {
		resolved := false
		for _, h := range known {
			if h.Name != "" && strings.EqualFold(h.Name, name) && isSerial(h.Serial) {
				stop.Serials, resolved = append(stop.Serials, h.Serial), true
			}
		}
		if !resolved {
			stop.Names = append(stop.Names, name, fmt.Sprintf("%s\x00%s", name, where))
		}
	}
	stop.Serials = tidy(stop.Serials)
	return stop
}

// merge adds to the owners of the list the folders of the default place that the list does not name: a folder that was
// taken off the list keeps its keys, and a plan can lie in the folder of an owner who is not in the list.
func merge(list, found []owners.Owner) []owner {
	var out []owner
	listed := map[string]bool{}
	for _, o := range list {
		out = append(out, owner{Owner: o, listed: true})
		out[len(out)-1].Bundles = slices.Clone(o.Bundles)
		for _, dir := range o.Bundles {
			listed[filepath.Clean(dir)] = true
		}
	}
	for _, f := range found {
		i := slices.IndexFunc(out, func(o owner) bool { return o.listed && o.Folder == f.Folder })
		if i < 0 {
			out = append(out, owner{Owner: owners.Owner{Name: f.Folder, Folder: f.Folder}})
			i = len(out) - 1
		}
		for _, dir := range f.Bundles {
			if !listed[filepath.Clean(dir)] {
				out[i].Bundles = append(out[i].Bundles, dir)
			}
		}
	}
	return out
}

// defaultPlace are the folders of owners in the default place, each with the bundles in it. A link counts as a bundle: it
// is then one that cannot be read.
func defaultPlace(s *owners.Store) ([]owners.Owner, error) {
	fsys, err := fsx.OpenFS(s.DataPath())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = fsys.Close() }() // it was opened to read only
	entries, err := fsx.ReadDir(fsys, ".")
	if err != nil {
		return nil, err
	}
	var out []owners.Owner
	for _, e := range entries {
		o := owners.Owner{Folder: e.Name()}
		switch {
		case e.Type()&fs.ModeSymlink != 0:
			return nil, fmt.Errorf("%+q is a link, and ritueel follows none here", e.Name())
		case !e.IsDir() || fsx.HasTempPrefix(e.Name()):
			continue
		}
		below, err := fsx.ReadDir(fsys, e.Name())
		if err != nil {
			return nil, err
		}
		for _, b := range below {
			if b.Type()&fs.ModeSymlink != 0 || b.IsDir() && !fsx.HasTempPrefix(b.Name()) && holdsBundle(fsys, e.Name()+"/"+b.Name()) {
				o.Bundles = append(o.Bundles, filepath.Join(s.DataPath(), e.Name(), b.Name()))
			}
		}
		out = append(out, o)
	}
	return out, nil
}

// holdsBundle is false only for a folder that was listed and has nothing of a bundle: no settings, and no folder that a
// ceremony writes.
func holdsBundle(fsys fsx.FS, dir string) bool {
	entries, err := fsx.ReadDir(fsys, dir)
	return err != nil || slices.ContainsFunc(entries, func(e fs.DirEntry) bool {
		return slices.Contains([]string{wanted.SettingsPath, "history", "roots", "trust", "sealed", "requests"}, e.Name())
	})
}
