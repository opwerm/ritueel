package owners

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/wanted"
)

// The names of the files.
const (
	listName = "list.json"
	planName = "plan.json"
	// lockName is an empty file. The program that writes holds a lock on it.
	lockName = "ritueel.lock"
	// newEnding ends the name of a file that is being written. The next writer deletes one that a stopped run left.
	newEnding = ".new"
)

// lockWait is how long a writer waits for another one. A write takes a few milliseconds.
var lockWait = 2 * time.Second

// The errors that a caller tells apart.
var (
	// ErrMissing says that there is no such file.
	ErrMissing = errors.New("the file is not there")
	// ErrNewer says that a later version of ritueel wrote the file. It is not damaged, and nothing may take its place.
	ErrNewer = errors.New("a later version of ritueel wrote this file: use that version")
	// ErrChanged says that another program changed the file after it was read. Read it again.
	ErrChanged = errors.New("another program changed the file meanwhile, and nothing was written: read it again")
	// ErrBusy says that another program holds the lock.
	ErrBusy = errors.New("another ritueel is writing at this moment, and nothing was written: try again")
	// ErrNoHome says that the home folder is not there.
	ErrNoHome = errors.New("the home folder is not there")
)

// Damaged is a file that is there and cannot be used.
type Damaged struct {
	// Why is in words, and may hold text of the file.
	Why string
	Err error
}

// Error says why.
func (d *Damaged) Error() string { return "the file cannot be used: " + d.Why }

// Unwrap returns the cause.
func (d *Damaged) Unwrap() error { return d.Err }

// Store reads and writes the files of one person.
type Store struct {
	home string
	// settings is the folder of the list when it is not ~/.config/ritueel, and "" when it is.
	settings string
	// suffix is after the name "ritueel" of both folders: "" for the person's keys, "-practise" for practice.
	suffix string
}

const practiceSuffix = "-practise"

// OpenPractice returns the store of the practice keys (test keys on spare cards). Its list and its folders lie beside those
// of [Open], never inside them, so nothing that reads the person's list or builds it again sees them.
func OpenPractice(home, settings string) (*Store, error) {
	s, err := New(home)
	if err != nil {
		return nil, err
	}
	s.suffix = practiceSuffix
	if settings != "" && filepath.Clean(settings) != s.below(settingsPath) {
		s.settings = filepath.Clean(settings) + practiceSuffix
	}
	return s, nil
}

// lists is the place of the folder of the list below the home folder, and data that of the default place.
func (s *Store) lists() []string { return suffixed(settingsPath, s.suffix) }
func (s *Store) data() []string  { return suffixed(dataPath, s.suffix) }

func suffixed(place []string, suffix string) []string {
	out := slices.Clone(place)
	out[len(out)-1] += suffix
	return out
}

// In sets the folder of the list, as [SettingsDir] gives it, and returns the store. "" keeps ~/.config/ritueel.
func (s *Store) In(settings string) *Store {
	if settings != "" && filepath.Clean(settings) != s.below(settingsPath) {
		s.settings = filepath.Clean(settings)
	}
	return s
}

// settingsDir is the folder of the list.
func (s *Store) settingsDir() string {
	if s.settings != "" {
		return s.settings
	}
	return s.below(s.lists())
}

// open opens the folder of a place. A folder of the list elsewhere is reached from the folder above it, which is opened
// as the system gives it, as the home folder is; with create it is made when it is not there.
func (s *Store) open(place []string, create bool) (*folder, error) {
	if s.settings == "" || place[0] != settingsPath[0] {
		return openFolder(s.home, place, create)
	}
	above := filepath.Dir(s.settings)
	if _, err := os.Stat(above); errors.Is(err, fs.ErrNotExist) {
		if !create {
			return nil, ErrMissing
		}
		if err := os.MkdirAll(above, 0o700); err != nil {
			return nil, fmt.Errorf("make the folder %s: %w", jsonset.EscapeExact(above), err)
		}
	}
	return openFolder(above, []string{filepath.Base(s.settings)}, create)
}

// Open returns the store that every command uses: of the person with this home folder, with the list in the folder of
// settings that [SettingsDir] gave. It reads nothing.
func Open(home, settings string) (*Store, error) {
	s, err := New(home)
	if err != nil {
		return nil, err
	}
	return s.In(settings), nil
}

// New returns the store of the person with this home folder, with the list below it. It reads nothing. A command uses
// [Open].
func New(home string) (*Store, error) {
	if !filepath.IsAbs(home) {
		return nil, fmt.Errorf("the home folder %s is not a whole path from the top", jsonset.EscapeExact(home))
	}
	return &Store{home: filepath.Clean(home)}, nil
}

// The two folders below the home folder.
var (
	settingsPath = []string{".config", "ritueel"}
	dataPath     = []string{".local", "share", "ritueel"}
)

func (s *Store) below(elems []string) string {
	return filepath.Join(append([]string{s.home}, elems...)...)
}

// ListPath is the path of the list.
func (s *Store) ListPath() string { return filepath.Join(s.settingsDir(), listName) }

// DataPath is the default place: it holds a folder for each owner.
func (s *Store) DataPath() string { return s.below(s.data()) }

// OwnerPath is the folder of the owner in the default place.
func (s *Store) OwnerPath(o Owner) string { return filepath.Join(s.DataPath(), o.Folder) }

// Read reads the list. The error is [ErrMissing] when there is none, [ErrNewer] for the list of a later version, a
// [*Damaged] for one that cannot be used, and [ErrNoHome] without a home folder.
func (s *Store) Read() (*List, error) {
	data, err := s.readFile(s.lists(), listName)
	if err != nil {
		return nil, err
	}
	return parse(data)
}

// Save writes the list in place of the one that it was read from. A list that was not read from a file is written only
// when there is none. The error is [ErrChanged] when the file is another one by now, and the file is then as it was.
func (s *Store) Save(l *List) error {
	data, err := l.bytes()
	if err != nil {
		return fmt.Errorf("the list was not written: %w", err)
	}
	if err := s.checkPlaces(l); err != nil {
		return err
	}
	if err := s.replace(s.lists(), listName, data, l.seen); err != nil {
		return err
	}
	l.seen = digest(data)
	return nil
}

// checkPlaces refuses a bundle in the folder of the list, which holds the list and nothing else.
func (s *Store) checkPlaces(l *List) error {
	settings := s.settingsDir()
	for _, o := range l.Owners {
		for _, p := range o.Bundles {
			if p == settings || strings.HasPrefix(p, settings+string(filepath.Separator)) {
				return fmt.Errorf("the folder %s is where the list itself is, so it cannot hold keys", jsonset.EscapeExact(p))
			}
		}
	}
	return nil
}

// Restore writes a list that was built again. A damaged file is kept beside it under another name, which is returned; it is
// "" when there was no file. A list that can be read is never put aside: that is [ErrChanged], and [ErrNewer] for the list of
// a later version.
func (s *Store) Restore(l *List, now time.Time) (kept string, err error) {
	data, err := l.bytes()
	if err != nil {
		return "", fmt.Errorf("the list was not written: %w", err)
	}
	if err := s.checkPlaces(l); err != nil {
		return "", err
	}
	dir, done, err := s.openToWrite(s.lists())
	if err != nil {
		return "", err
	}
	defer done()
	old, err := dir.read(listName)
	if err == nil {
		_, err = parse(old)
	}
	var damaged *Damaged
	switch {
	case errors.Is(err, ErrMissing):
	case errors.As(err, &damaged):
		if kept, err = keep(dir, now); err != nil {
			return "", err
		}
	case err == nil:
		return "", ErrChanged
	default:
		return "", err
	}
	if err := dir.write(listName, data); err != nil {
		return kept, err
	}
	l.seen = digest(data)
	return kept, nil
}

// maxKept is the most names that are tried for a damaged file.
const maxKept = 100

// keep gives the damaged list a name that is free. The lock is held, so no other ritueel takes the name meanwhile.
func keep(dir *folder, now time.Time) (string, error) {
	base := "list-damaged-" + now.UTC().Format("20060102T150405Z")
	for n := 1; n <= maxKept; n++ {
		name := base + ".json"
		if n > 1 {
			name = base + "-" + strconv.Itoa(n) + ".json"
		}
		there, err := dir.holds(name)
		if err != nil {
			return "", err
		}
		if !there {
			return name, dir.rename(listName, name)
		}
	}
	return "", errors.New("the folder of the list holds too many damaged lists: put them in another place first")
}

// replace writes a file in place of the one with the digest seen, or a new one when seen is "".
func (s *Store) replace(place []string, name string, data []byte, seen string) error {
	dir, done, err := s.openToWrite(place)
	if err != nil {
		return err
	}
	defer done()
	if err := unchanged(dir, name, seen); err != nil {
		return err
	}
	return dir.write(name, data)
}

// remove deletes a file that is still the one with the digest seen.
func (s *Store) remove(place []string, name, seen string) error {
	dir, done, err := s.openToWrite(place)
	if err != nil {
		return err
	}
	defer done()
	if err := unchanged(dir, name, seen); err != nil {
		return err
	}
	return dir.remove(name)
}

// unchanged compares the file with the one that the caller read. The lock is held.
func unchanged(dir *folder, name, seen string) error {
	old, err := dir.read(name)
	switch {
	case errors.Is(err, ErrMissing) && seen == "":
		return nil
	case errors.Is(err, ErrMissing), err == nil && digest(old) != seen:
		return ErrChanged
	}
	return err
}

func (s *Store) readFile(place []string, name string) ([]byte, error) {
	dir, err := s.open(place, false)
	if err != nil {
		return nil, err
	}
	defer dir.close()
	// a file that is not there is just not there, whatever the mode of its folder
	there, err := dir.holds(name)
	if err != nil {
		return nil, openFault("the file "+jsonset.EscapeExact(filepath.Join(dir.path, name)), err)
	}
	if !there {
		return nil, ErrMissing
	}
	if err := dir.judge(false); err != nil {
		return nil, err
	}
	return dir.read(name)
}

// openToWrite opens a folder, which it makes when it is not there, and takes its lock. done lets both go.
func (s *Store) openToWrite(place []string) (dir *folder, done func(), err error) {
	dir, err = s.open(place, true)
	if err != nil {
		return nil, nil, err
	}
	if err := dir.judge(true); err != nil {
		dir.close()
		return nil, nil, err
	}
	unlock, err := dir.lock(lockWait)
	if err != nil {
		dir.close()
		return nil, nil, err
	}
	return dir, func() { unlock(); dir.close() }, nil
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ownerPlace is the place of the owner's folder. Its name is held to the form that ritueel gives, so it is one element.
func (s *Store) ownerPlace(o Owner) ([]string, error) {
	if wanted.ValidName(o.Folder) != nil {
		return nil, fmt.Errorf("the folder name %+q of an owner is not one that ritueel gives", o.Folder)
	}
	return append(s.data(), o.Folder), nil
}

// openFault turns a failed open into one of the errors of this package.
func openFault(what string, err error) error {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return ErrMissing
	case isLinkError(err):
		return &Damaged{Why: what + " is a link, and ritueel follows none here", Err: err}
	case errors.Is(err, fs.ErrPermission):
		return &Damaged{Why: what + " cannot be opened", Err: err}
	}
	return fmt.Errorf("%s: %w", what, err)
}
