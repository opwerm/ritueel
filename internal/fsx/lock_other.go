//go:build !linux && !darwin

package fsx

// lockFolder has no lock on this system, where [OpenFS] opens no folder either.
func lockFolder(FS) error { return ErrNoLock }
