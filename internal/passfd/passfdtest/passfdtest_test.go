//go:build linux || darwin || dragonfly || freebsd || netbsd || openbsd

package passfdtest_test

import (
	"os"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"

	"ritueel.id/ritueel/internal/passfd/passfdtest"
)

func number(t *testing.T, s string) int {
	t.Helper()
	fd, err := strconv.Atoi(s)
	if err != nil {
		t.Fatal(err)
	}
	return fd
}

// The command closed the number, and another test got it: the end of the first test must leave it open.
func TestTheEndOfATestLeavesANumberThatAnotherOneHas(t *testing.T) {
	other, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	var fd int
	t.Run("the first test", func(t *testing.T) {
		fd = number(t, passfdtest.Lines(t, "one"))
		if err := unix.Close(fd); err != nil { // as the command does
			t.Fatal(err)
		}
		if err := unix.Dup2(int(other.Fd()), fd); err != nil {
			t.Fatal(err)
		}
	})
	if err := unix.Close(fd); err != nil {
		t.Errorf("the number of the other test: %v", err)
	}
}

func TestANumberThatNobodyClosedIsClosedAtTheEnd(t *testing.T) {
	var fd int
	t.Run("the first test", func(t *testing.T) {
		fd = number(t, passfdtest.Lines(t, "one", "two"))
		got := make([]byte, 100)
		n, err := unix.Read(fd, got)
		if err != nil || string(got[:n]) != "one\ntwo\n" {
			t.Errorf("%q, %v", got[:n], err)
		}
	})
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err == nil {
		t.Error("the number is still open")
	}
}
