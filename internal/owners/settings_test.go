//go:build linux || darwin

package owners_test

import (
	"errors"
	"path/filepath"
	"testing"

	"ritueel.id/ritueel/internal/owners"
	"ritueel.id/ritueel/internal/publish"
)

func TestTheFolderOfSettingsFollowsXDG(t *testing.T) {
	home, xdg := t.TempDir(), t.TempDir()
	usual, chosen := filepath.Join(home, ".config", "ritueel"), filepath.Join(xdg, "ritueel")
	held := func(xdg, want string) {
		t.Helper()
		if got := owners.SettingsDir(home, xdg); got != want {
			t.Errorf("XDG_CONFIG_HOME=%q: %q, want %q", xdg, got, want)
		}
	}
	held("", usual)
	held("relative/place", usual)
	held(xdg, chosen)
	if got := owners.SettingsDir("", ""); got != "" {
		t.Errorf("no home: %q", got)
	}
	if got := owners.SettingsDir("", xdg); got != chosen {
		t.Errorf("no home: %q", got)
	}
	for _, name := range []string{"list.json", publish.ListFile} {
		home, xdg = t.TempDir(), t.TempDir()
		usual, chosen = filepath.Join(home, ".config", "ritueel"), filepath.Join(xdg, "ritueel")
		put(t, filepath.Join(usual, name), "x")
		held(xdg, usual) // what stands there already is still found
		put(t, filepath.Join(chosen, name), "x")
		held(xdg, chosen)
	}
}

func TestTheListIsReadAndWrittenInTheFolderOfSettings(t *testing.T) {
	for name, settings := range map[string]string{
		"a folder that is there":     filepath.Join(t.TempDir(), "ritueel"),
		"a folder that is not there": filepath.Join(t.TempDir(), "not-yet", "ritueel"),
	} {
		s, home := newStore(t)
		s.In(settings)
		if _, err := s.Read(); !errors.Is(err, owners.ErrMissing) {
			t.Fatalf("%s: %v", name, err)
		}
		if err := s.Save(&owners.List{}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := s.Read(); err != nil || s.ListPath() != filepath.Join(settings, "list.json") {
			t.Errorf("%s: %v at %s", name, err, s.ListPath())
		}
		if got := names(t, home); len(got) != 0 {
			t.Errorf("%s: %v was made in the home folder", name, got)
		}
	}
}
