//go:build linux || darwin || dragonfly || freebsd || netbsd || openbsd

// Package passfdtest makes the descriptors that a test gives to --passphrase-fd. It is for tests only.
package passfdtest

import (
	"os"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Lines gives the lines to a pipe and returns the number of its reading end, which belongs to the command alone: the command
// closes it. What a command left open is closed at the end of the test, and only when the number is still that pipe. By then
// it can be a file of another test that runs beside this one, and closing that breaks the other test.
func Lines(t testing.TB, lines ...string) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	if _, err := w.WriteString(strings.Join(lines, "\n") + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	// a number of its own, and high, so that it is not the next one that anything else gets
	fd, err := unix.FcntlInt(r.Fd(), unix.F_DUPFD_CLOEXEC, 100)
	if err != nil {
		t.Fatal(err)
	}
	var made unix.Stat_t
	if err := unix.Fstat(fd, &made); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		var now unix.Stat_t
		if unix.Fstat(fd, &now) == nil && now.Dev == made.Dev && now.Ino == made.Ino {
			_ = unix.Close(fd)
		}
	})
	return strconv.Itoa(fd)
}
