package cli

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"ritueel.id/ritueel/internal/appcmd"
	"ritueel.id/ritueel/internal/places"
	"ritueel.id/ritueel/internal/smartcard/usbreader"
	"ritueel.id/ritueel/internal/window"
	"ritueel.id/ritueel/internal/window/apppage"
)

// quietWindow closes at once, as a window that the person closes.
type quietWindow struct{ window.Asker }

func (quietWindow) Done() <-chan struct{} {
	done := make(chan struct{})
	close(done)
	return done
}
func (quietWindow) Close() error { return nil }

// noDisks is a computer with no place for files.
type noDisks struct{}

func (noDisks) Places() ([]places.Place, error)               { return nil, nil }
func (noDisks) List(string, []string) (places.Listing, error) { return places.Listing{}, nil }
func (noDisks) Path(string, []string) (string, bool, error)   { return "", false, places.ErrGone }

// madeComputer counts the windows that the command opens. No window, reader or browser of this machine is used.
func madeComputer(opened *int, open func()) *appcmd.Computer {
	c := &appcmd.Computer{
		Page: func() (fs.FS, error) { return fstest.MapFS{"index.html": {}}, nil },
		Open: func(context.Context, window.Options) (appcmd.Window, error) {
			*opened++
			if open != nil {
				open()
			}
			return quietWindow{}, nil
		},
		Disks: noDisks{},
	}
	c.Readers.Watch = func(ctx context.Context, _ func(usbreader.Change)) error { <-ctx.Done(); return ctx.Err() }
	return c
}

func appRun(t *testing.T, env Env, args ...string) result {
	t.Helper()
	var stdout, stderr bytes.Buffer
	env.Stdout, env.Stderr = &stdout, &stderr
	code := Run(t.Context(), append([]string{"app"}, args...), env)
	return result{code: code, stdout: stdout.String(), stderr: stderr.String()}
}

func TestAppOpensOneWindowAndEndsWithIt(t *testing.T) {
	t.Parallel()
	opened := 0
	got := appRun(t, Env{Harden: hardenOK, Home: t.TempDir(), App: madeComputer(&opened, nil)})
	if got.code != ExitOK || opened != 1 {
		t.Fatalf("exit %d, %d windows: %s", got.code, opened, got.stderr)
	}
	if !strings.HasPrefix(got.stderr, "This version makes test keys on test cards only.") {
		t.Errorf("the first line is %q", got.stderr)
	}
}

func TestASecondAppSaysThatOneIsOpen(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	opened, second := 0, result{}
	c := madeComputer(&opened, nil)
	first := c.Open
	c.Open = func(ctx context.Context, o window.Options) (appcmd.Window, error) {
		second = appRun(t, Env{Harden: hardenOK, Home: home, App: madeComputer(&opened, nil)})
		return first(ctx, o)
	}
	got := appRun(t, Env{Harden: hardenOK, Home: home, App: c})
	if got.code != ExitOK || opened != 1 {
		t.Fatalf("exit %d, %d windows: %s", got.code, opened, got.stderr)
	}
	if second.code != ExitFailure || !strings.Contains(second.stderr, "ritueel app is open already") {
		t.Errorf("the second one: %d %q", second.code, second.stderr)
	}
	if after := appRun(t, Env{Harden: hardenOK, Home: home, App: madeComputer(&opened, nil)}); after.code != ExitOK {
		t.Errorf("after the first one ended: %d %q", after.code, after.stderr)
	}
}

func TestAppRefuses(t *testing.T) {
	t.Parallel()
	opened := 0
	noPage := madeComputer(&opened, nil)
	noPage.Page = func() (fs.FS, error) { return nil, apppage.ErrNotBuilt }
	noBrowser := madeComputer(&opened, nil)
	noBrowser.Open = func(context.Context, window.Options) (appcmd.Window, error) {
		return nil, errors.New("there is no browser")
	}
	ok := madeComputer(&opened, nil)
	for name, tc := range map[string]struct {
		env  Env
		args []string
		code ExitCode
		want string
	}{
		"no way to open a window": {Env{Harden: hardenOK, Home: t.TempDir()}, nil, ExitFailure, "cannot open a window"},
		"no protection":           {Env{Home: t.TempDir(), App: ok}, nil, ExitFailure, "cannot protect its memory"},
		"built without the page":  {Env{Harden: hardenOK, Home: t.TempDir(), App: noPage}, nil, ExitFailure, "built without its window page"},
		"no home folder":          {Env{Harden: hardenOK, App: ok}, nil, ExitFailure, "home folder"},
		"no browser":              {Env{Harden: hardenOK, Home: t.TempDir(), App: noBrowser}, nil, ExitFailure, "there is no browser"},
		"an argument":             {Env{Harden: hardenOK, Home: t.TempDir(), App: ok}, []string{"now"}, ExitUsage, "takes no argument"},
		"a flag for real cards":   {Env{Harden: hardenOK, Home: t.TempDir(), App: ok}, []string{"--real-root-cards"}, ExitUsage, "real-root-cards"},
		"a bundle folder":         {Env{Harden: hardenOK, Home: t.TempDir(), App: ok}, []string{"--dir", "somewhere"}, ExitUsage, "--dir"},
	} {
		got := appRun(t, tc.env, tc.args...)
		if got.code != tc.code || !strings.Contains(got.stderr, tc.want) {
			t.Errorf("%s: exit %d, %q", name, got.code, got.stderr)
		}
		if tc.env.Home != "" && strings.Contains(got.stderr, tc.env.Home) {
			t.Errorf("%s: a path stands in %q", name, got.stderr)
		}
	}
	if opened != 0 {
		t.Errorf("%d windows opened", opened)
	}
}
