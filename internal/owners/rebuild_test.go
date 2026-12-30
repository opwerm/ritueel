//go:build linux || darwin

package owners_test

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/owners"
)

func TestRebuildFromTheDefaultPlace(t *testing.T) {
	s, home := newStore(t)
	data := s.DataPath()
	put(t, filepath.Join(data, "ada/gpg/ritueel.yaml"), personal)
	put(t, filepath.Join(data, "ada/gpg/want/cards/root-a.yaml"), card("0012"))
	put(t, filepath.Join(data, "ada/gpg/want/cards/root-b.yaml"), "not: a card\n")
	put(t, filepath.Join(data, "ada/home-root/ritueel.yaml"), company)
	put(t, filepath.Join(data, "ada/home-root/want/cards/safe.yaml"), card("12"))
	put(t, filepath.Join(data, "ada/plan.json"), "{}")
	put(t, filepath.Join(data, "acme/acme-root/ritueel.yaml"), company)
	put(t, filepath.Join(data, "acme/gpg/ritueel.yaml"), personal) // the name of a folder that ada has
	put(t, filepath.Join(data, "broken/old-keys/ritueel.yaml"), "::")
	put(t, filepath.Join(data, "nothing/notes/readme.txt"), "x")
	ok(t, os.Symlink(filepath.Join(data, "ada"), filepath.Join(data, "linked")))
	ok(t, os.Symlink(filepath.Join(data, "ada/gpg"), filepath.Join(data, "ada/again")))

	l, left, err := s.Rebuild()
	ok(t, err)
	want := []owners.Owner{
		// this folder is the first by name, so it keeps the name gpg
		{Name: "Eve Example", Folder: "acme", Bundles: []string{filepath.Join(data, "acme/acme-root"), filepath.Join(data, "acme/gpg")}},
		{Name: "Eve Example (ada)", Folder: "ada", Bundles: []string{filepath.Join(data, "ada/home-root")}},
		{Name: "broken", Folder: "broken", Bundles: []string{filepath.Join(data, "broken/old-keys")}},
	}
	if !reflect.DeepEqual(l.Owners, want) {
		t.Errorf("owners\n%+v, want\n%+v", l.Owners, want)
	}
	if !reflect.DeepEqual(l.Cards, []owners.Card{{Serial: "12", Name: "safe"}}) {
		t.Errorf("cards %+v", l.Cards)
	}
	if len(left) != 1 || left[0].Path != filepath.Join(data, "ada/gpg") || !strings.Contains(left[0].Why, `"gpg" already`) {
		t.Errorf("left out %+v", left)
	}
	if got := names(t, home); !reflect.DeepEqual(got, []string{".local"}) {
		t.Errorf("a rebuild wrote: %q", got)
	}
	ok(t, s.Save(l))
}

func TestRebuildNamesACardFileThatCannotBeRead(t *testing.T) {
	s, _ := newStore(t)
	put(t, filepath.Join(s.DataPath(), "ada/gpg/ritueel.yaml"), personal)
	put(t, filepath.Join(s.DataPath(), "ada/gpg/want/cards/day-a.yaml"), "serial: x\n")
	l, left, err := s.Rebuild()
	ok(t, err)
	if len(l.Owners) != 1 || l.Owners[0].Name != "Eve Example" || len(l.Cards) != 0 || len(left) != 1 || !strings.Contains(left[0].Why, "day-a") {
		t.Errorf("%+v, %+v", l, left)
	}
}

func TestRebuildOfNothing(t *testing.T) {
	s, _ := newStore(t)
	l, left, err := s.Rebuild()
	if err != nil || len(l.Owners) != 0 || len(left) != 0 {
		t.Errorf("%+v, %+v, %v", l, left, err)
	}
}
