//go:build linux || darwin

package fsx

// SetFlockCall puts call in the place of the system call that locks a folder, and returns the function that puts the
// original back. A test that uses it does not run in parallel with one that locks.
func SetFlockCall(call func(fd, how int) error) (restore func()) {
	old := flockCall
	flockCall = call
	return func() { flockCall = old }
}
