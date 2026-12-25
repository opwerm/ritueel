package ceremony

import "ritueel.id/ritueel/internal/fsx"

// ReplaceRevocationFolderForTest replaces the calls on the folder for the revocation files of a birth, and returns
// what puts them back. A nil one stays as it is.
func ReplaceRevocationFolderForTest(open func(string) (*fsx.Writer, error), remove func(string) error) (restore func()) {
	wasOpen, wasRemove := openRevocations, removeProbe
	if open != nil {
		openRevocations = open
	}
	if remove != nil {
		removeProbe = remove
	}
	return func() { openRevocations, removeProbe = wasOpen, wasRemove }
}
