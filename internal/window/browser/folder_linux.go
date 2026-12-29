package browser

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"ritueel.id/ritueel/internal/jsonset"
)

const (
	// folderPrefix starts the name of every folder of a window.
	folderPrefix = "ritueel-window-"
	// markName is the file that marks such a folder. The run that owns the folder holds a lock on it.
	markName = "ritueel.lock"
	// markText is what the file holds.
	markText = "This folder belongs to a window of ritueel.\n"
	// removeWait is how long the removal is tried: a process of the browser can write until its very end.
	removeWait = 3 * time.Second
)

// folder is the folder of one run: the profile, the home folder and the temporary files of the browser.
type folder struct {
	path string
	mark *os.File
}

// runtimeBase is the folder of the person that the system keeps in memory and closes to others.
func runtimeBase() string { return "/run/user/" + strconv.Itoa(os.Getuid()) }

// checkBase accepts a folder that is in memory, belongs to this person and is closed to everybody else.
func checkBase(base string) error {
	if err := ownFolder(base); err != nil {
		return &Refusal{Why: fmt.Sprintf("%s, where the window keeps its files in memory, cannot be used: %v", jsonset.Escape(base), err)}
	}
	var st unix.Statfs_t
	if err := unix.Statfs(base, &st); err != nil || st.Type != unix.TMPFS_MAGIC {
		return &Refusal{Why: fmt.Sprintf("%s is not in memory, so files of the window would stay on a disk", jsonset.Escape(base))}
	}
	return nil
}

// ownFolder accepts a folder, not a link, that belongs to this person and has the mode 0700.
func ownFolder(path string) error {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return err
	}
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFDIR:
		return errors.New("it is not a folder")
	case int(st.Uid) != os.Getuid():
		return errors.New("it belongs to another user")
	case st.Mode&0o777 != 0o700:
		return errors.New("others can open it")
	}
	return nil
}

// newFolder makes the folder of a run under base and takes its lock. The lock is held before the mark has its name, so
// that another start never sees a mark that nobody holds in the folder of a living run.
func newFolder(base string) (*folder, error) {
	path, err := os.MkdirTemp(base, folderPrefix)
	if err != nil {
		return nil, fmt.Errorf("browser: the folder of the window: %w", err)
	}
	f := &folder{path: path}
	if err := f.fill(); err != nil {
		return nil, errors.Join(fmt.Errorf("browser: the folder of the window: %w", err), f.remove())
	}
	return f, nil
}

func (f *folder) fill() error {
	for _, name := range []string{f.home(), f.profile(), f.temporary()} {
		if err := os.Mkdir(name, 0o700); err != nil {
			return err
		}
	}
	early := filepath.Join(f.path, "new")
	mark, err := os.OpenFile(early, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	f.mark = mark
	if err := unix.Flock(int(mark.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return err
	}
	if _, err := mark.WriteString(markText); err != nil {
		return err
	}
	return os.Rename(early, filepath.Join(f.path, markName))
}

func (f *folder) home() string      { return filepath.Join(f.path, "home") }
func (f *folder) profile() string   { return filepath.Join(f.path, "profile") }
func (f *folder) temporary() string { return filepath.Join(f.path, "tmp") }

// remove takes the folder away with all that is in it, and then lets the lock go.
func (f *folder) remove() error {
	err := removeAll(f.path)
	if f.mark != nil {
		_ = f.mark.Close()
		f.mark = nil
	}
	return err
}

func removeAll(path string) error {
	end := time.Now().Add(removeWait)
	for {
		err := os.RemoveAll(path)
		if err == nil {
			return nil
		}
		if time.Now().After(end) {
			return fmt.Errorf("browser: the folder of the window could not be deleted: %w", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// sweep deletes the folders of runs that died. A folder is one only when it has the name, belongs to this person, is
// closed to others, and holds the mark whose lock nobody has. Everything else stays.
func sweep(base string) error {
	entries, err := os.ReadDir(base)
	if err != nil {
		return fmt.Errorf("browser: the folder of an earlier window: %w", err)
	}
	var failed []error
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), folderPrefix) || !e.IsDir() {
			continue
		}
		path := filepath.Join(base, e.Name())
		if mark := deadMark(path); mark != nil {
			failed = append(failed, removeAll(path))
			_ = mark.Close()
		}
	}
	return errors.Join(failed...)
}

// deadMark returns the open and locked mark of a folder of a run that died, or nil.
func deadMark(path string) *os.File {
	if ownFolder(path) != nil {
		return nil
	}
	mark, err := os.OpenFile(filepath.Join(path, markName), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil
	}
	if !isMark(mark) || unix.Flock(int(mark.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		_ = mark.Close()
		return nil
	}
	return mark
}

func isMark(file *os.File) bool {
	info, err := file.Stat()
	if err != nil || info.Mode().Type() != fs.FileMode(0) || info.Size() != int64(len(markText)) {
		return false
	}
	text := make([]byte, len(markText))
	n, err := file.ReadAt(text, 0)
	return err == nil && string(text[:n]) == markText
}
