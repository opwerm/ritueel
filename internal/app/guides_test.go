//go:build linux

package app

import (
	"os"
	"testing"
)

// Every guide that the plan of a goal names is a file of the guides. The one of "sign an intermediate" is not written yet: the
// page shows nothing for a name that it has no title for.
func TestTheGuidesOfThePlansExist(t *testing.T) {
	for _, slug := range []string{gpgGuide, rootGuide, softwareGuide, lostCardGuide} {
		if _, err := os.Stat("../../docs/guides/" + slug + ".md"); err != nil {
			t.Errorf("the guide %q: %v", slug, err)
		}
	}
}
