package app

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/owners"
	"ritueel.id/ritueel/internal/places"
	"ritueel.id/ritueel/internal/wanted"
	"ritueel.id/ritueel/internal/window"
)

// This file is "Use my keys on another computer" (record 0020, rule 10): a folder with keys that lies elsewhere is added to
// the list. It stays where it is: nothing is copied, moved or changed in it. No goal is led for this, so the page that chooses
// is served here.

// The words of the page.
const (
	actOpenFolder = "open-folder"
	actOpenKeys   = "open-keys"
	chooseKeys    = "keys-folder"
)

// FoundKeys is what ritueel found in the folder that was chosen. Its members are those of the page.
type FoundKeys struct {
	Folder string `json:"folder"`
	Owner  string `json:"owner"`
	Keys   string `json:"keys"`
	Place  string `json:"place"`
	Until  string `json:"until"`
	// Days are the names of the day-to-day cards of the keys: after they are opened, the page leads to their use on this computer.
	Days List[string] `json:"days,omitempty"`
}

// openedFolder is the folder that was chosen and found good, until the person opens its keys or chooses another.
type openedFolder struct {
	FoundKeys
	dir, owner string
	cards      []owners.Card
}

// adder is a [Keeper] that can add a folder with keys that lies elsewhere. A card that the list knows stays as it is.
type adder interface {
	AddBundle(owner, dir string, cards []owners.Card) error
}

// The refusals of a folder, in words.
const (
	refusedNotOurs   = "This is not a folder of ritueel: it has no settings file. Choose the folder that holds ritueel.yaml."
	refusedNewer     = "A newer version of ritueel made this folder. Use that version."
	refusedSettings  = "The settings file in this folder does not check, so ritueel does not add it."
	refusedHistory   = "The history in this folder does not check, so ritueel does not add it. Do not use it until you know why."
	refusedListed    = "This folder is on your list already."
	refusedSameName  = "Your list has a folder with this name already. Give this folder another name first."
	refusedNoKey     = "No key is made in this folder yet."
	refusedNotOpened = "ritueel cannot open this folder."
)

var versionLine = regexp.MustCompile(`(?m)^version:[ \t]*([0-9]+)`)

// openAct serves the acts of this page. handled is false for an act that is none of them, or that a goal waits for. A goal
// that is led has a page that chooses of its own.
func (s *Sitting) openAct(ctx context.Context, a act) (handled bool, err error) {
	s.mu.Lock()
	choosing := s.job == nil && s.choose != nil && s.choose.Kind == chooseKeys
	idle := s.job == nil && !s.practising
	s.mu.Unlock()
	switch {
	case a.word == actOpenFolder && idle:
		s.update(func() {
			s.refusedFolder, s.choose = "", &ChooseView{Kind: chooseKeys, Places: s.startPlaces()}
		})
	case a.word == actOpenKeys && idle:
		return true, s.addOpened(ctx)
	case choosing && a.word == actChooseBack:
		s.update(func() { s.choose = nil })
	case choosing && a.word == actChoosePlaces:
		s.update(func() { s.choose = &ChooseView{Kind: chooseKeys, Places: s.startPlaces()} })
	case choosing && a.word == actChooseOpen:
		list, err := s.cfg.Places.List(a.place, a.way)
		s.update(func() {
			if s.choose == nil {
				return
			}
			view := *s.choose // a view that was given out does not change
			switch {
			case errors.Is(err, places.ErrGone):
				view.Places, view.Folder, view.Why = s.startPlaces(), nil, whyGone
			case err != nil:
				view.Why = whyClosed
			default:
				view.Folder, view.Why = &ChooseFolder{Place: a.place, Names: a.way, Listing: list}, ""
			}
			s.choose = &view
		})
	case choosing && a.word == actChooseUse:
		return true, s.useFolder(ctx, a)
	default:
		return false, nil
	}
	return true, nil
}

func (s *Sitting) startPlaces() []places.Place {
	all, err := s.cfg.Places.Places()
	if err != nil {
		s.cfg.Fault(err) // the usual folders can be there all the same
	}
	return all
}

// useFolder looks at the folder that the person chose. What is wrong with it is said on the page.
func (s *Sitting) useFolder(ctx context.Context, a act) error {
	s.mu.Lock()
	view := s.choose
	s.mu.Unlock()
	if view == nil {
		return window.ErrNotNow
	}
	dir, isFolder, err := s.cfg.Places.Path(a.place, a.way)
	if err != nil || !isFolder {
		return window.ErrNotNow
	}
	book, err := s.cfg.Keeper.Read()
	if err != nil {
		s.cfg.Fault(err)
		return window.ErrNotNow
	}
	found, refused := s.look4(ctx, book, dir)
	if found != nil {
		found.Folder = chosenName(view.Places, &a, false)
	}
	s.update(func() {
		s.choose, s.opened, s.refusedFolder = nil, found, refused
	})
	return nil
}

// look4 judges a folder: what is in it, or why it is not added. It reads and changes nothing.
func (s *Sitting) look4(ctx context.Context, book Book, dir string) (*openedFolder, string) {
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		return nil, refusedNotOpened
	}
	defer func() { _ = fsys.Close() }()
	data, err := fsx.ReadFile(fsys, wanted.SettingsPath)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, refusedNotOurs
	case err != nil:
		return nil, refusedNotOpened
	}
	if _, err := wanted.ParseSettings(wanted.SettingsPath, data); err != nil {
		if m := versionLine.FindSubmatch(data); m != nil {
			if n, err := strconv.Atoi(string(m[1])); err == nil && n > wanted.Version {
				return nil, refusedNewer
			}
		}
		return nil, refusedSettings
	}
	for _, o := range book.Owners {
		for _, other := range o.Bundles {
			if sameFolder(other, dir) {
				return nil, refusedListed
			}
			if filepath.Base(other) == filepath.Base(dir) {
				return nil, refusedSameName
			}
		}
	}
	bundle, err := owners.Look(fsys)
	if err != nil {
		return nil, refusedSettings
	}
	f, err := s.read(ctx, book, dir)
	if err != nil {
		s.cfg.Fault(err)
		return nil, refusedHistory
	}
	group, ok := groupOf(f)
	if !ok {
		return nil, refusedNoKey
	}
	o := &openedFolder{dir: dir, owner: strings.TrimSpace(bundle.Name), cards: bundle.Cards}
	if o.owner == "" {
		o.owner = "My keys"
	}
	o.FoundKeys = FoundKeys{Owner: o.owner, Keys: "GPG key", Place: placeCards, Until: f.Until, Days: f.dayCards()}
	if group.Way == wayRoot {
		o.Keys, o.Until = "certificate root “"+f.Name+"”", f.Root.Until
		if f.Root.Cloud {
			o.Place = "cloud"
		}
	}
	return o, ""
}

// addOpened puts the folder on the list.
func (s *Sitting) addOpened(ctx context.Context) error {
	s.mu.Lock()
	o := s.opened
	s.mu.Unlock()
	keeper, ok := s.cfg.Keeper.(adder)
	if o == nil || !ok {
		return window.ErrNotNow
	}
	cards := slices.Clone(o.cards)
	if err := keeper.AddBundle(o.owner, o.dir, cards); err != nil {
		s.cfg.Fault(err)
		return window.ErrNotNow
	}
	s.update(func() { s.opened = nil })
	if err := s.look(ctx); err != nil {
		s.cfg.Fault(err)
	}
	return nil
}
