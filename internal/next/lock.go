package next

import (
	"errors"
	"fmt"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
)

// ReasonBundleInUse is the reason code of the refusal of a bundle that another program works in.
const ReasonBundleInUse = "bundle-in-use"

const (
	bundleInUse = "another ritueel works in this bundle: wait until it has ended, or end it, then try again; nothing was changed"
	bundleNoWay = "this bundle cannot be locked, so another ritueel could write to it at the same time: copy the bundle to a disk of this computer and work there; nothing was changed"
)

// OpenToWrite opens the bundle folder dir for a program that writes to it, and holds it alone until the writer is closed
// (see [fsx.OpenLocked]). While another program holds it the error is a [*ceremony.RefusedError] with
// [ReasonBundleInUse]. A program that only reads a bundle does not call it, and is never stopped by it.
func OpenToWrite(dir string) (*fsx.Writer, error) {
	w, err := fsx.OpenLocked(dir)
	switch {
	case errors.Is(err, fsx.ErrInUse):
		return nil, &ceremony.RefusedError{Reasons: []string{ReasonBundleInUse}, Msg: bundleInUse}
	case errors.Is(err, fsx.ErrNoLock):
		return nil, noLock(err)
	}
	return w, err
}

// noLock says what a person does with a bundle on a file system that has no locks, which some shared drives are.
func noLock(err error) error { return fmt.Errorf("%s: %w", bundleNoWay, err) }
