//go:build linux

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/appcmd"
	"ritueel.id/ritueel/internal/owners"
	"ritueel.id/ritueel/internal/window"
)

// The app, a goal and `ritueel keys` read one list of owners: the one in the folder of settings (record 0020), with
// XDG_CONFIG_HOME and without it.
func TestEveryCommandReadsTheSameListOfOwners(t *testing.T) {
	t.Parallel()
	const name = "Quokka Tester (TEST ONLY)"
	for _, variable := range []bool{false, true} {
		t.Run(fmt.Sprintf("XDG_CONFIG_HOME=%v", variable), func(t *testing.T) {
			t.Parallel()
			home, xdg := t.TempDir(), ""
			if variable {
				xdg = filepath.Join(t.TempDir(), "settings")
			}
			settings := owners.SettingsDir(home, xdg)

			// the goal writes the list
			now := func() time.Time { return apClock }
			keeper, release, err := (&appcmd.Computer{}).Goals().Keeper(home, settings, now, func(error) {})
			if err != nil {
				t.Fatal(err)
			}
			_, err = keeper.NewBundle(name)
			release()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(settings, "list.json")); err != nil {
				t.Fatalf("the goal did not write the list into the folder of settings: %v", err)
			}

			// the app shows it
			opened, seen := 0, ""
			c := madeComputer(&opened, nil)
			c.Open = func(ctx context.Context, o window.Options) (appcmd.Window, error) {
				_, view, err := o.Program.View(ctx, 0)
				if err != nil {
					t.Errorf("the view: %v", err)
				}
				data, err := json.Marshal(view)
				if err != nil {
					t.Error(err)
				}
				seen = string(data)
				return quietWindow{}, nil
			}
			env := Env{Harden: hardenOK, Home: home, ConfigDir: settings, App: c, Now: now}
			if got := appRun(t, env); got.code != ExitOK || !strings.Contains(seen, name) {
				t.Errorf("the app: exit %d %s\n%s", got.code, got.stderr, seen)
			}

			// and so does ritueel keys
			got := adRun(t, func(e *Env) { e.Home, e.ConfigDir = home, settings }, "keys")
			if got.code != ExitOK || !strings.Contains(got.stdout, name) {
				t.Errorf("ritueel keys: exit %d %s\n%s", got.code, got.stderr, got.stdout)
			}
		})
	}
}
