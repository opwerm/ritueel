package owners

import "time"

// ChangeMark is changeMark for the mark that is set.
func (s *Store) ChangeMark(serial string, change func(*List) error) error {
	return s.changeMark(serial, true, change)
}

// SetLockWait shortens the wait for another writer, and gives back what restores it.
func SetLockWait(d time.Duration) (restore func()) {
	old := lockWait
	lockWait = d
	return func() { lockWait = old }
}
