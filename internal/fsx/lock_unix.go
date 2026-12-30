//go:build linux || darwin

package fsx

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// flockCall is the system call that locks a folder; a test puts another in its place.
var flockCall = unix.Flock

// lockFolder locks the folder that fsys holds open. The lock belongs to that handle: it ends with its close.
func lockFolder(fsys FS) error {
	d, ok := fsys.(*osDir)
	if !ok {
		return ErrNoLock
	}
	return d.with(func(fd int) error {
		for {
			err := flockCall(fd, unix.LOCK_EX|unix.LOCK_NB)
			switch {
			case err == nil:
				return nil
			case errors.Is(err, unix.EINTR): // a signal came first: the lock was neither given nor refused
			case errors.Is(err, unix.EWOULDBLOCK):
				return ErrInUse
			default:
				return fmt.Errorf("%w: %w", ErrNoLock, err)
			}
		}
	})
}
