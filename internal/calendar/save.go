package calendar

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// Name is the name of the calendar file.
const Name = "ritueel-dates.ics"

// ours is how every file of [File] begins.
const ours = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//ritueel//calendar//EN\r\n"

// ErrNotOurs is what [Save] refuses to replace.
var ErrNotOurs = errors.New("calendar: a file is there that ritueel did not write, and it was not changed")

// Save writes the calendar file at path. It replaces a calendar file of ritueel and nothing else: a cut leaves the old
// file or the new one.
func Save(path string, data []byte) (err error) {
	if err := checkOurs(path); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".ritueel-dates-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func checkOurs(path string) error {
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return err
	case !info.Mode().IsRegular():
		return ErrNotOurs
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }() // it was opened to read only
	head := make([]byte, len(ours))
	if _, err := io.ReadFull(f, head); err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if !bytes.Equal(head, []byte(ours)) {
		return ErrNotOurs
	}
	return nil
}
