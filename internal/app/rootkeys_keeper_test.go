//go:build linux

package app_test

import (
	"testing"
	"time"

	"ritueel.id/ritueel/internal/app"
	"ritueel.id/ritueel/internal/appcmd"
)

// The goals that replace and end a certificate root key go on with what the keeper on the disk kept of their plans.
func TestTheRootKeyGoalsGoOnWithTheKeeperOnTheDisk(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	unlock := func() {}
	t.Cleanup(func() { unlock() })
	app.RootKeyAcrossAnEnd(t, func() app.Keeper {
		unlock()
		keeper, release, err := (&appcmd.Computer{}).Goals().Keeper(home, "", time.Now, func(err error) { t.Log(err) })
		if err != nil {
			t.Fatal(err)
		}
		unlock = release
		return keeper
	})
}
