package app

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/places"
)

// This file is the page that chooses a folder or a file (ui/src/app/engine/choose.ts). The page gets names from a list, and
// sends them back. It never makes a path: every path comes from [Chooser.Path], which looks at it again each time.

// Chooser lists the folders and files that a person can choose from, as *places.Finder does. No error of it is shown.
type Chooser interface {
	// Places are where a choice begins.
	Places() ([]places.Place, error)
	// List is what is in a folder: a place, and the names of the folders from there.
	List(place string, way []string) (places.Listing, error)
	// Path is the path of a folder or a file in a place. It refuses a place that is not there, a hidden name and a link.
	Path(place string, way []string) (path string, isFolder bool, err error)
}

// The kinds of a choice. The page knows more, for goals that do not exist here yet. An old key is a file, and everything
// else is a folder.
const (
	chooseOldKey      = "old-key"
	chooseBackupPlace = "backup-place"
	// chooseEndPlace is the folder with the files that can end a key.
	chooseEndPlace = "end-place"
	// chooseCertificatePlace is the folder for the root certificate.
	chooseCertificatePlace = "certificate-place"
	// chooseKeyringPlace is the folder for the keyring file of a software key.
	chooseKeyringPlace = "keyring-place"
	// chooseRequest is the request file of a service, and chooseAnswerPlace the folder for the answer.
	chooseRequest     = "request"
	chooseAnswerPlace = "answer-place"
)

// Why the last press did not work.
const (
	whyGone   = "gone"
	whyClosed = "closed"
	whySame   = "same"
)

// ChooseView is the page that chooses. It stands in front of everything else.
type ChooseView struct {
	Kind string `json:"kind"`
	// Nth is the first or the second place for files, from 1.
	Nth    int                `json:"nth,omitempty"`
	Places List[places.Place] `json:"places"`
	// Folder is the folder that the person looks at. Without it the places are shown.
	Folder *ChooseFolder `json:"folder,omitempty"`
	Why    string        `json:"why,omitempty"`
}

// ChooseFolder is what is in a folder, and where that folder is.
type ChooseFolder struct {
	Place string       `json:"place"`
	Names List[string] `json:"names"`
	places.Listing
}

// choice is a folder or a file that the person chose. It is kept as the page sent it, so that it can be checked again.
type choice struct {
	place string
	way   []string
	// spot has the path, and the name that the page shows, which is no full path.
	spot Spot
}

// still reports whether a choice is there as it was: no part of its path is a link now.
func (l *Leader) still(c *choice, folder bool) bool {
	path, isFolder, err := l.s.cfg.Places.Path(c.place, c.way)
	return err == nil && isFolder == folder && path == c.spot.Path
}

// sameFolder reports whether two paths are one folder.
func sameFolder(a, b string) bool {
	x, errX := os.Stat(a)
	y, errY := os.Stat(b)
	return a == b || errX == nil && errY == nil && os.SameFile(x, y)
}

// choose shows the page that chooses, over the step that shows back, until the person used something or left. other is a
// folder that cannot be chosen, and "" is none. No choice and no error is a person who left.
func (l *Leader) choose(ctx context.Context, kind string, nth int, back Now, other string) (*choice, error) {
	// The page is dropped with the next state of the step, or with the end of the goal.
	defer func() {
		l.choosing = nil
		l.s.mu.Lock()
		defer l.s.mu.Unlock()
		l.s.choose = nil
	}()
	file := kind == chooseOldKey || kind == chooseRequest
	view := ChooseView{Kind: kind, Nth: nth, Places: l.starts()}
	for {
		shown := view // a view that was given out does not change
		l.choosing = &shown
		a, err := l.Form(ctx, back, actChoosePlaces, actChooseOpen, actChooseUse, actChooseBack)
		if err != nil {
			return nil, err
		}
		switch a.word {
		case actChooseBack:
			return nil, nil
		case actChoosePlaces:
			view.Places, view.Folder, view.Why = l.starts(), nil, ""
		case actChooseOpen:
			list, err := l.s.cfg.Places.List(a.place, a.way)
			if err != nil {
				l.refuse(&view, err)
				continue
			}
			view.Folder, view.Why = &ChooseFolder{Place: a.place, Names: a.way, Listing: list}, ""
		case actChooseUse:
			path, isFolder, err := l.s.cfg.Places.Path(a.place, a.way)
			switch {
			case err != nil:
				l.refuse(&view, err)
			case isFolder == file: // another kind than the one that is chosen: nothing happens
			case other != "" && sameFolder(path, other):
				view.Why = whySame
			default:
				return &choice{place: a.place, way: a.way, spot: Spot{Name: chosenName(view.Places, a, file), Path: path}}, nil
			}
		}
	}
}

// chosenName is what the page shows of a choice: the name of a file, and for a folder the way from its place.
func chosenName(all []places.Place, a *act, file bool) string {
	if file {
		return a.way[len(a.way)-1] // a place is a folder, so a file has a name of its own
	}
	i := slices.IndexFunc(all, func(p places.Place) bool { return p.Path == a.place })
	way := a.way
	if i >= 0 { // else the place came after the list was made
		way = slices.Concat([]string{all[i].Name}, way)
	}
	return strings.Join(way, "/")
}

// refuse says why something was not opened. What is gone takes the folder from the page, and a folder that may not be
// opened leaves the one before.
func (l *Leader) refuse(view *ChooseView, err error) {
	if errors.Is(err, places.ErrGone) {
		view.Places, view.Folder, view.Why = l.starts(), nil, whyGone
		return
	}
	view.Why = whyClosed
}

// starts are the places of now.
func (l *Leader) starts() []places.Place {
	all, err := l.s.cfg.Places.Places()
	if err != nil {
		l.s.cfg.Fault(err) // the usual folders can be there all the same
	}
	return all
}
