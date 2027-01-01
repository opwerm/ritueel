//go:build linux

package app_test

import (
	"testing"
	"time"

	"ritueel.id/ritueel/internal/app"
	"ritueel.id/ritueel/internal/appcmd"
)

// onTheDisk gives the keeper on the disk, new for each start.
func onTheDisk(t *testing.T) func() app.Keeper {
	home := t.TempDir()
	unlock := func() {}
	t.Cleanup(func() { unlock() })
	return func() app.Keeper {
		unlock()
		keeper, release, err := (&appcmd.Computer{}).Goals().Keeper(home, "", time.Now, func(err error) { t.Log(err) })
		if err != nil {
			t.Fatal(err)
		}
		unlock = release
		return keeper
	}
}

// The goals that replace and end a certificate root key go on with what the keeper on the disk kept of their plans.
func TestTheRootKeyGoalsGoOnWithTheKeeperOnTheDisk(t *testing.T) {
	t.Parallel()
	app.RootKeyAcrossAnEnd(t, onTheDisk(t))
}

// So does the end of the key that was brought along, with the reason of it.
func TestTheEndOfTheOldKeyGoesOnWithTheKeeperOnTheDisk(t *testing.T) {
	t.Parallel()
	app.BroughtKeyAcrossAnEnd(t, onTheDisk(t))
}
