//go:build linux

package cli

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/appcmd"
	"ritueel.id/ritueel/internal/window"
)

// A person with no old key stops after they said who they are and before the main keys are born: before the first root card is
// ready, and between the two root cards. Neither status nor ritueel alone speaks of an old key or of a fault, ritueel leads on to
// the goal, and the goal goes on.
func TestStoppedBeforeTheFirstKeyIsBornIsLedOn(t *testing.T) {
	for name, at := range map[string]string{"before the first root card": "Step 4 of", "between the root cards": "Step 5 of"} {
		t.Run(name, func(t *testing.T) {
			m := mgNew(t, "Quokka Tester", "TEST ONLY", nil)
			stop := func(news string) (string, bool) {
				switch last := mgLast(news); {
				case strings.HasSuffix(last, "Type yes or no."):
					return "no", true
				case strings.Contains(news, at) && strings.HasSuffix(last, "or type stop."):
					return "stop", true
				}
				return mgBorn(news)
			}
			if r, _, _ := mgMake(t, m, stop); r.code != ExitNotConfirmed {
				t.Fatalf("(%d, %q)", int(r.code), r.stderr)
			}
			for _, args := range [][]string{{"--dir", m.bundle(), "status"}, {}} {
				got := adRun(t, func(e *Env) { e.Home, e.Now = m.home, m.clock }, args...)
				// the line on the error stream is the code of the information, a fixed name that scripts read
				said := got.stdout + strings.ReplaceAll(got.stderr, "ritueel: warning: no-adoption\n", "")
				want := "holds no main key yet"
				if len(args) == 0 {
					want = "Next: ritueel keys make gpg\n"
				}
				if got.code != ExitOK || !strings.Contains(said, want) {
					t.Errorf("%q does not lead on: (%d)\n%s", args, int(got.code), said)
				}
				for _, not := range []string{"adoption", "--import", "alert", "critical", "apply --plan-only\n  -"} {
					if strings.Contains(said, not) {
						t.Errorf("%q says %q", args, not)
					}
				}
			}
			// Home of the app shows the goal that waits, and no card or fault of an old key
			opened, home := 0, ""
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
				home = string(data)
				return quietWindow{}, nil
			}
			if got := appRun(t, Env{Harden: hardenOK, Home: m.home, Now: m.clock, App: c}); got.code != ExitOK {
				t.Fatalf("app: (%d) %s", int(got.code), got.stderr)
			}
			t.Log(home)
			if strings.Contains(home, "adoption") || !strings.Contains(home, `"goal":{"id":"first-gpg"`) {
				t.Errorf("Home does not lead on: %s", home)
			}
			again, p, _ := mgMake(t, m, stop)
			if !strings.Contains(again.stderr, "You have a goal that is not finished") || strings.Contains(p.all.String(), "Type your name") {
				t.Errorf("the goal does not go on: (%d, %q)", int(again.code), again.stderr)
			}
		})
	}
}
