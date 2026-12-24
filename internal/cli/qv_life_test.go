//go:build linux

package cli

import (
	"testing"
)

// The life of a personal bundle: adoptions that stop at each stop that the kits can make, closes, and adoptions again in the same bundle.

var qvUsedFx *rcFixture

func TestQvLifeOfABundle(t *testing.T) {
	qvUsedFx = rcAdopt(t, 0)

	// A different key is adopted the second time than the one whose adoption stopped.
}
