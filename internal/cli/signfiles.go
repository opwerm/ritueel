package cli

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"ritueel.id/ritueel/internal/fsx"
)

// The files of sign release. The file to sign can be longer than what package fsx reads, so it is read as a stream. The
// signature can replace one that is there, which package fsx never does.

// namedFile is a file that the command line names: its folder, held open, and its name in it.
type namedFile struct {
	root       *os.Root
	path, name string
}

// nameFile opens the folder of a file. The file need not be there. Its name follows the rule of package fsx, so that
// it can be shown in a list of digests as it is.
func nameFile(path string) (*namedFile, error) {
	dir, name := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	if err := fsx.CheckName(name); err != nil {
		return nil, UsageError{Msg: err.Error()}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &namedFile{root: root, path: path, name: name}, nil
}

func (f *namedFile) close() { _ = f.root.Close() } // a folder that was only looked into

// errNotPlain marks a file that is there and is a link, a folder, a pipe or a device.
var errNotPlain = errors.New("it is not a regular file")

// open opens the file for reading. A link is not followed, and a pipe is not waited for.
func (f *namedFile) open() (*os.File, fs.FileInfo, error) {
	seen, err := f.root.Lstat(f.name)
	if err != nil {
		return nil, nil, err
	}
	if !seen.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%s: %w", f.name, errNotPlain)
	}
	file, err := f.root.OpenFile(f.name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := file.Stat()
	if err == nil && !os.SameFile(seen, info) {
		err = fmt.Errorf("%s: it was changed while it was opened", f.name)
	}
	if err != nil {
		_ = file.Close()
		return nil, nil, err
	}
	return file, info, nil
}

// write writes the whole file, or nothing. The data goes into a file with a temporary name in the same folder, which
// then gets the name in one step. Without replace that step fails when the name is taken, and the error is an
// fs.ErrExist. The temporary file is removed, also after a fault.
func (f *namedFile) write(data []byte, replace bool) error {
	temp := ".ritueel-" + rand.Text()
	err := writeTemp(f.root, temp, data)
	if err == nil && replace {
		if err = f.root.Rename(temp, f.name); err == nil {
			return nil
		}
	} else if err == nil {
		err = f.root.Link(temp, f.name) // a second name for the same file: it never replaces
	}
	if gone := f.root.Remove(temp); gone != nil && !errors.Is(gone, fs.ErrNotExist) {
		err = errors.Join(err, fmt.Errorf("a temporary file is left: %w", gone))
	}
	return err
}

func writeTemp(root *os.Root, name string, data []byte) error {
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	return errors.Join(err, file.Close())
}
