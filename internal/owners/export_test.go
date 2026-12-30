package owners

import "time"

// SetLockWait shortens the wait for another writer, and gives back what restores it.
func SetLockWait(d time.Duration) (restore func()) {
	old := lockWait
	lockWait = d
	return func() { lockWait = old }
}
