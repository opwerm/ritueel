//go:build linux

package app_test

import (
	"testing"
	"time"

	"ritueel.id/ritueel/internal/app"
	"ritueel.id/ritueel/internal/appcmd"
)

// The goal of a software key stops, the program ends, and it goes on with what the keeper on the disk kept of its plan.
func TestTheSoftwareKeyGoesOnWithTheKeeperOnTheDisk(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	unlock := func() {}
	t.Cleanup(func() { unlock() })
	app.SoftwareAcrossAnEnd(t, func() app.Keeper {
		unlock()
		keeper, release, err := (&appcmd.Computer{}).Goals().Keeper(home, "", time.Now, func(err error) { t.Log(err) })
		if err != nil {
			t.Fatal(err)
		}
		unlock = release
		return keeper
	})
}
