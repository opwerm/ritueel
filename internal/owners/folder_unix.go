//go:build linux || darwin

package owners

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"ritueel.id/ritueel/internal/jsonset"
)

const (
	folderFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	// readFlags keep the open of a pipe from waiting, and a terminal from becoming the terminal of the process.
	readFlags   = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY | unix.O_CLOEXEC
	createFlags = unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL | unix.O_NOFOLLOW | unix.O_CLOEXEC
	lockFlags   = unix.O_RDWR | unix.O_CREAT | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC

	privateFolder = 0o700
	privateFile   = 0o600
	// others are the bits that let somebody else read or write, and writable those that let somebody else write.
	others   = 0o077
	writable = 0o022
)

// folder is an open folder of the person. Every call on it goes through the open folder, so nobody can put another one in
// its place between two calls.
type folder struct {
	fd   int
	path string
	// above is what [folder.judge] found wrong with the folder of ritueel above this one.
	above error
}

// openFolder opens the folder at elems below the home folder, one element at a time and through no link. The home folder
// itself is opened as the system gives it. With create it makes the folders that are not there, for the person only, never
// the home folder.
//
// Who owns a folder and who can write to it is judged by [folder.judge], which the caller asks, and only for ritueel's own
// folders: the last one, and ~/.local/share/ritueel above the folder of an owner. The folders on the way there, such as
// ~/.config and ~/.local, can be writable by a group on many computers and are not judged.
func openFolder(home string, elems []string, create bool) (*folder, error) {
	fd, err := unix.Open(home, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
		return nil, fmt.Errorf("%w: %s", ErrNoHome, jsonset.EscapeExact(home))
	}
	if err != nil {
		return nil, fmt.Errorf("the home folder %s: %w", jsonset.EscapeExact(home), err)
	}
	f := &folder{fd: fd, path: home}
	if create {
		// with the rights of another user, ritueel would leave files that the person cannot change
		if err := f.mine(); err != nil {
			f.close()
			return nil, err
		}
	}
	var above error
	for i, e := range elems {
		next, err := f.enter(e, create)
		f.close()
		if err != nil {
			return nil, err
		}
		f = next
		// the folder of ritueel in the default place, when the folder of an owner lies below it
		if i == len(dataPath)-1 && i < len(elems)-1 {
			above = f.private(false)
		}
	}
	f.above = above
	return f, nil
}

// judge holds ritueel's own folders to the person. With closeIt the last one is closed to everybody else. The one above it
// is never changed: what others can write to there is refused.
func (f *folder) judge(closeIt bool) error {
	if f.above != nil {
		return f.above
	}
	return f.private(closeIt)
}

func (f *folder) enter(name string, create bool) (*folder, error) {
	path := f.path + "/" + name
	fd, err := unix.Openat(f.fd, name, folderFlags, 0)
	if create && errors.Is(err, unix.ENOENT) {
		if err := unix.Mkdirat(f.fd, name, privateFolder); err != nil && !errors.Is(err, unix.EEXIST) {
			return nil, fmt.Errorf("make the folder %s: %w", jsonset.EscapeExact(path), err)
		}
		if err := unix.Fsync(f.fd); err != nil {
			return nil, fmt.Errorf("make the folder %s: %w", jsonset.EscapeExact(path), err)
		}
		fd, err = unix.Openat(f.fd, name, folderFlags, 0)
	}
	if err != nil {
		return nil, openFault("the folder "+jsonset.EscapeExact(path), err)
	}
	return &folder{fd: fd, path: path}, nil
}

// isLinkError reports an open that O_NOFOLLOW stopped. With O_DIRECTORY the system says ENOTDIR for a link too.
func isLinkError(err error) bool { return errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) }

func (f *folder) stat() (unix.Stat_t, error) {
	var st unix.Stat_t
	if err := unix.Fstat(f.fd, &st); err != nil {
		return st, fmt.Errorf("the folder %s: %w", jsonset.EscapeExact(f.path), err)
	}
	return st, nil
}

func (f *folder) mine() error {
	st, err := f.stat()
	if err != nil {
		return err
	}
	if int(st.Uid) != os.Getuid() {
		return &Damaged{Why: "the folder " + jsonset.EscapeExact(f.path) + " belongs to another user"}
	}
	return nil
}

// private holds the folder to the person. A writer closes it to others; a reader refuses one that others can write to.
func (f *folder) private(closeIt bool) error {
	if err := f.mine(); err != nil {
		return err
	}
	st, err := f.stat()
	if err != nil {
		return err
	}
	switch {
	case closeIt && st.Mode&others != 0:
		if err := unix.Fchmod(f.fd, privateFolder); err != nil {
			return fmt.Errorf("close the folder %s to others: %w", jsonset.EscapeExact(f.path), err)
		}
	case !closeIt && st.Mode&writable != 0:
		// the path of the command keeps its spaces, so that it can be typed
		quoted := "'" + strings.ReplaceAll(jsonset.Escape(f.path), "'", `'\''`) + "'"
		return &Damaged{Why: "others can write into the folder " + jsonset.EscapeExact(f.path) + ": to close it to them, type chmod go-w " + quoted}
	}
	return nil
}

func (f *folder) close() { _ = unix.Close(f.fd) }

// read returns the content of a file: a plain one, of this person, that no one else can write, and not a link.
func (f *folder) read(name string) ([]byte, error) {
	what := "the file " + jsonset.EscapeExact(f.path+"/"+name)
	fd, err := unix.Openat(f.fd, name, readFlags, 0)
	if err != nil {
		return nil, openFault(what, err)
	}
	file := os.NewFile(uintptr(fd), name)
	defer func() { _ = file.Close() }() // it was opened to read only
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		return nil, &Damaged{Why: what + " is not a plain file"}
	case int(st.Uid) != os.Getuid():
		return nil, &Damaged{Why: what + " belongs to another user"}
	case st.Mode&writable != 0:
		return nil, &Damaged{Why: "others can write to " + what}
	case st.Size > maxFileSize:
		return nil, &Damaged{Why: what + " is too long"}
	}
	data, err := io.ReadAll(io.LimitReader(file, maxFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	if len(data) > maxFileSize {
		return nil, &Damaged{Why: what + " is too long"}
	}
	return data, nil
}

// lock takes the lock of the folder, and waits for another program at most as long as wait. The system lets the lock go
// when a program ends, however it ends.
func (f *folder) lock(wait time.Duration) (unlock func(), err error) {
	fd, err := unix.Openat(f.fd, lockName, lockFlags, privateFile)
	if err != nil {
		return nil, openFault("the file "+jsonset.EscapeExact(f.path+"/"+lockName), err)
	}
	for end := time.Now().Add(wait); ; time.Sleep(10 * time.Millisecond) {
		err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return func() { _ = unix.Close(fd) }, nil
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if !errors.Is(err, unix.EWOULDBLOCK) || time.Now().After(end) {
			_ = unix.Close(fd)
			if errors.Is(err, unix.EWOULDBLOCK) {
				return nil, ErrBusy
			}
			return nil, fmt.Errorf("the lock of %s: %w", jsonset.EscapeExact(f.path), err)
		}
	}
}

// write writes the file whole under another name, brings it to the disk and gives it its name. Until then the old file
// stands. The lock is held, so a file under the other name is one that a stopped run left.
func (f *folder) write(name string, data []byte) error {
	early := name + newEnding
	fail := func(err error) error {
		_ = unix.Unlinkat(f.fd, early, 0)
		return fmt.Errorf("write %s: %w", jsonset.EscapeExact(f.path+"/"+name), err)
	}
	if err := unix.Unlinkat(f.fd, early, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return fail(err)
	}
	fd, err := unix.Openat(f.fd, early, createFlags, privateFile)
	if err != nil {
		return fail(err)
	}
	file := os.NewFile(uintptr(fd), early)
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if err := errors.Join(err, file.Close()); err != nil {
		return fail(err)
	}
	if err := unix.Renameat(f.fd, early, f.fd, name); err != nil {
		return fail(err)
	}
	return f.sync()
}

func (f *folder) sync() error {
	if err := unix.Fsync(f.fd); err != nil {
		return fmt.Errorf("bring the folder %s to the disk: %w", jsonset.EscapeExact(f.path), err)
	}
	return nil
}

// holds reports whether the folder has an entry of any kind with the name.
func (f *folder) holds(name string) (bool, error) {
	var st unix.Stat_t
	err := unix.Fstatat(f.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	return err == nil, err
}

func (f *folder) rename(from, to string) error {
	if err := unix.Renameat(f.fd, from, f.fd, to); err != nil {
		return fmt.Errorf("keep the damaged list as %s: %w", jsonset.EscapeExact(f.path+"/"+to), err)
	}
	return f.sync()
}

func (f *folder) remove(name string) error {
	if err := unix.Unlinkat(f.fd, name, 0); err != nil {
		return fmt.Errorf("delete %s: %w", jsonset.EscapeExact(f.path+"/"+name), err)
	}
	return f.sync()
}
