package fsx

import (
	"errors"
	"fmt"
)

// ErrInUse is wrapped by the error of [OpenLocked] for a folder that another writer holds.
var ErrInUse = errors.New("another program holds the lock on the folder")

// ErrNoLock is wrapped by the error of [OpenLocked] on a file system that did not give a lock for another reason than a
// holder. The cause is in the chain.
var ErrNoLock = errors.New("the file system gives no lock on a folder")

// OpenLocked is [Open] for a folder that one writer may hold at a time. It takes a lock of the operating system on the
// folder itself (flock, exclusive) and does not wait: when another one holds it the error wraps [ErrInUse], and nothing
// was written. [Writer.Close] lets go of it.
//
// There is no lock file. The lock is on the open folder, so it stands in no listing, no commit and no copy, it needs no
// right to write, a second path or a link to the same folder meets the same lock, and the system frees it when the
// process ends, however it ends. Two opens in one process meet each other too.
//
// It holds against those who ask for it: [Open], [OpenFS] and every other program still open the folder. It holds on one
// computer: a folder on a shared drive that two computers write to is not protected, and no error says so.
func OpenLocked(root string) (*Writer, error) {
	fsys, err := OpenFS(root)
	if err != nil {
		return nil, err
	}
	if err := lockFolder(fsys); err != nil {
		_ = fsys.Close() // nothing was written through it
		return nil, fmt.Errorf("fsx: lock the root %+q: %w", root, err)
	}
	return &Writer{FS: fsys}, nil
}
