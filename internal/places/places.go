// Package places lists folders and files by name, so that a person can choose one on a page of the app. The window gives no
// path of a file that is chosen in the browser, so ritueel shows the list itself.
//
// A choice begins at a place ([Finder.Places]): a USB stick, another disk that the desktop opened, or a usual folder of the
// person. From there a page asks for one folder after the other ([Finder.List]), and at the end for the path of what was
// chosen ([Finder.Path]).
//
// # What a page can learn here
//
// The request comes from a page that a hostile script could steer, so this package gives as little as a choice needs:
//
//   - Names only. No file is opened, and nothing of a file but its name and its kind is given out.
//   - A request counts only from a place that is there now. No other path is listed.
//   - Hidden names (with a dot in front) are not listed and not entered. Keys and passwords of other programs lie there.
//   - A link is not shown and not followed, wherever it leads. A person who needs what is behind one types its path.
//   - There are limits for the number of names and for the depth.
//
// The usual folder itself is the exception for links: a person can keep Documents on another disk, behind a link, and that
// folder is the place.
package places

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Kind says what a place is.
type Kind string

// The kinds of places, in the order of the list.
const (
	Stick     Kind = "stick" // a disk on a USB port
	Disk      Kind = "disk"  // another disk that is mounted where the desktop puts the disks of a person
	Desktop   Kind = "desktop"
	Documents Kind = "documents"
	Downloads Kind = "downloads"
	Home      Kind = "home"
)

// Place is where a choice begins.
type Place struct {
	Kind Kind `json:"kind"`
	// Name is the last part of the path. For a stick it is the name that the person gave to it.
	Name string `json:"name"`
	Path string `json:"path"`
}

// Entry is one name in a folder.
type Entry struct {
	Name   string `json:"name"`
	Folder bool   `json:"folder"`
}

// Listing is what a folder holds.
type Listing struct {
	// Entries are the folders and then the files, each in the order of the names.
	Entries []Entry `json:"entries"`
	// NotShown counts what is there, is not hidden and cannot be chosen: links, devices, and names that a page cannot show.
	NotShown int `json:"notShown"`
	// More is true when the folder holds more than one list may have.
	More bool `json:"more"`
}

const (
	// MaxEntries is the most entries of one list.
	MaxEntries = 1000
	// maxRead is the most names that are read from one folder. The names of a larger folder are not all looked at.
	maxRead = 20 * MaxEntries
	// MaxDepth is the most folders between a place and a choice.
	MaxDepth = 32
)

var (
	// ErrGone marks a place or a folder that is not there any more, such as a stick that was unplugged.
	ErrGone = errors.New("places: this is not there any more")
	// ErrNotAllowed marks a name that cannot be chosen: a hidden one, a link, a device, or no name of a file at all.
	ErrNotAllowed = errors.New("places: this cannot be chosen here")
)

// Finder looks for the places of one person.
type Finder struct {
	getenv func(string) string
	// root stands before the paths of the system that are read (/proc and /sys). It is empty in the program.
	root string
}

// New makes a finder. getenv reads the environment of the person.
func New(getenv func(string) string) *Finder { return &Finder{getenv: getenv} }

// Places returns the places that are there now and can be opened: the sticks first, then the other disks, then the usual
// folders. When the list of disks cannot be read, it returns the usual folders and an error.
func (f *Finder) Places() ([]Place, error) {
	disks, err := f.disks()
	var all []Place
	for _, p := range slices.Concat(disks, f.usual()) {
		if !shown(p.Name) || slices.ContainsFunc(all, func(o Place) bool { return o.Path == p.Path }) {
			continue
		}
		if folder, err := os.OpenRoot(p.Path); err == nil {
			_ = folder.Close()
			all = append(all, p)
		}
	}
	return all, err
}

// List returns what is in a folder. place is the path of a place, and way are the names of the folders from there.
func (f *Finder) List(place string, way []string) (Listing, error) {
	folder, err := f.enter(place, way)
	if err != nil {
		return Listing{}, err
	}
	defer func() { _ = folder.Close() }()
	return list(folder)
}

// Path returns the path of a folder or a file that the person chose, and whether it is a folder. Whoever opens it later
// looks again at what is there then.
func (f *Finder) Path(place string, way []string) (path string, isFolder bool, err error) {
	if len(way) == 0 {
		folder, err := f.enter(place, nil)
		if err != nil {
			return "", false, err
		}
		return place, true, folder.Close()
	}
	last := len(way) - 1
	folder, err := f.enter(place, way[:last])
	if err != nil {
		return "", false, err
	}
	defer func() { _ = folder.Close() }()
	info, err := look(folder, way[last])
	if err != nil {
		return "", false, err
	}
	return filepath.Join(append([]string{place}, way...)...), info.IsDir(), nil
}

// enter opens a folder, one name after the other. It never leaves the place.
func (f *Finder) enter(place string, way []string) (*os.Root, error) {
	if len(way) > MaxDepth {
		return nil, ErrNotAllowed
	}
	// A disk that cannot be read is no reason to refuse a usual folder.
	all, _ := f.Places()
	if !slices.ContainsFunc(all, func(p Place) bool { return p.Path == place }) {
		return nil, ErrGone
	}
	folder, err := os.OpenRoot(place)
	if err != nil {
		return nil, bare(err)
	}
	for _, name := range way {
		next, err := step(folder, name)
		_ = folder.Close()
		if err != nil {
			return nil, err
		}
		folder = next
	}
	return folder, nil
}

// step opens a folder in a folder. The folder that is open must be the one that was looked at, and not a link that took its
// place.
func step(folder *os.Root, name string) (*os.Root, error) {
	seen, err := look(folder, name)
	if err != nil {
		return nil, err
	}
	if !seen.IsDir() {
		return nil, ErrNotAllowed
	}
	next, err := folder.OpenRoot(name)
	if err != nil {
		return nil, bare(err)
	}
	if now, err := next.Stat("."); err != nil || !os.SameFile(seen, now) {
		_ = next.Close()
		return nil, ErrGone
	}
	return next, nil
}

// look returns what a name in a folder is. It must be a folder or a file, and a name that a list shows.
func look(folder *os.Root, name string) (fs.FileInfo, error) {
	if hidden(name) || !shown(name) || strings.ContainsRune(name, filepath.Separator) {
		return nil, ErrNotAllowed
	}
	info, err := folder.Lstat(name)
	if err != nil {
		return nil, bare(err)
	}
	if !info.IsDir() && !info.Mode().IsRegular() {
		return nil, ErrNotAllowed
	}
	return info, nil
}

func list(folder *os.Root) (Listing, error) {
	open, err := folder.Open(".")
	if err != nil {
		return Listing{}, bare(err)
	}
	defer func() { _ = open.Close() }()
	out := Listing{Entries: []Entry{}}
	for read := 0; ; {
		part, err := open.ReadDir(256)
		for _, e := range part {
			switch {
			case hidden(e.Name()):
			case !shown(e.Name()) || !e.IsDir() && !e.Type().IsRegular():
				out.NotShown++
			default:
				out.Entries = append(out.Entries, Entry{Name: e.Name(), Folder: e.IsDir()})
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Listing{}, bare(err)
		}
		if read += len(part); read >= maxRead {
			out.More = true
			break
		}
	}
	slices.SortFunc(out.Entries, func(a, b Entry) int {
		if a.Folder != b.Folder {
			if a.Folder {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), cmp.Compare(a.Name, b.Name))
	})
	if len(out.Entries) > MaxEntries {
		out.Entries, out.More = out.Entries[:MaxEntries], true
	}
	return out, nil
}

func hidden(name string) bool { return name == "" || name[0] == '.' }

// shown reports whether a page can show a name as it is and send it back unchanged. A sign that turns the direction of the
// text could make a name look like another one.
func shown(name string) bool {
	return utf8.ValidString(name) && !strings.ContainsFunc(name, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r)
	})
}

// bare takes the path out of an error of the system: the place is known to whoever asked, and an error may end in a log.
func bare(err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return ErrGone
	}
	if at := (*fs.PathError)(nil); errors.As(err, &at) {
		err = at.Err
	}
	return fmt.Errorf("places: this cannot be read: %w", err)
}
