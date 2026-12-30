//go:build linux || darwin

package owners_test

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/owners"
	"ritueel.id/ritueel/internal/wanted"
)

// A name never leads out of the default place, whatever it holds.
func TestTheFolderOfAStrangeOwnerName(t *testing.T) {
	for name, want := range map[string]string{
		"Ada Example":            "ada-example",
		"Acme B.V.":              "acme-b-v",
		"../../etc/passwd":       "etc-passwd",
		"/":                      "keys",
		"..":                     "keys",
		"Žluťoučký kůň":          "lu-ou-k-k",
		"日本語":                    "keys",
		"-rf ~":                  "rf",
		"CON":                    "con",
		"$(reboot)":              "reboot",
		strings.Repeat("ab", 32): strings.Repeat("ab", 31) + "a",
	} {
		s, home := newStore(t)
		l := &owners.List{}
		o, err := l.AddOwner(name)
		if err != nil {
			t.Errorf("%q: %v", name, err)
			continue
		}
		if o.Folder != want || wanted.ValidName(o.Folder) != nil {
			t.Errorf("%q gets the folder %q, want %q", name, o.Folder, want)
		}
		if filepath.Dir(s.OwnerPath(*o)) != filepath.Join(home, ".local/share/ritueel") {
			t.Errorf("%q leads to %s", name, s.OwnerPath(*o))
		}
		ok(t, s.Save(l))
		got, err := s.Read()
		ok(t, err)
		if got.Owner(name) == nil || got.Owner(name).Name != name {
			t.Errorf("%q came back as %+v", name, got.Owners)
		}
	}
}

func TestNamesThatNoOwnerCanHave(t *testing.T) {
	for _, name := range []string{
		"", " ", " Ada", "Ada ", "Ada  Example", "Ada\nExample", "Ada\x1b[31m", "Ada\u202eelpmaxE", "Ada\u00a0Example", "\xff", strings.Repeat("a", 65),
	} {
		if _, err := (&owners.List{}).AddOwner(name); err == nil {
			t.Errorf("%q was taken", name)
		}
	}
}

func TestTwoOwnersNeverShareAFolder(t *testing.T) {
	l := &owners.List{}
	var got []string
	for _, name := range []string{"Acme", "Acme!", "ACME.", strings.Repeat("x", 64), strings.Repeat("x", 63) + "!", strings.Repeat("x", 63) + "?"} {
		o, err := l.AddOwner(name)
		ok(t, err)
		got = append(got, o.Folder)
	}
	if want := []string{"acme", "acme-2", "acme-3", strings.Repeat("x", 63), strings.Repeat("x", 61) + "-2", strings.Repeat("x", 61) + "-3"}; !reflect.DeepEqual(got, want) {
		t.Errorf("%q", got)
	}
	if _, err := l.AddOwner("acme"); err == nil {
		t.Error("one owner twice, in other letters")
	}
}

func TestAddBundle(t *testing.T) {
	l := twoOwners(t)
	before := len(l.Owners[0].Bundles)
	for what, err := range map[string]error{
		"an owner that is not there":        l.AddBundle("Nobody", "/srv/x"),
		"the same folder":                   l.AddBundle("Acme", "/srv/keys/gpg"),
		"the name of another folder":        l.AddBundle("Acme", "/mnt/stick/gpg"),
		"a path that starts where it stood": l.AddBundle("Ada Example", "keys"),
		"a path with a way up":              l.AddBundle("Ada Example", "/srv/../x"),
		"the top":                           l.AddBundle("Ada Example", "/"),
		"a line break":                      l.AddBundle("Ada Example", "/srv/a\nb"),
	} {
		if err == nil {
			t.Errorf("%s was taken", what)
		}
	}
	if len(l.Owners[0].Bundles) != before {
		t.Errorf("a refused folder is in the list: %+v", l.Owners)
	}
	ok(t, l.AddBundle("ada example", "/mnt/My keys é"))
}

func TestSetCard(t *testing.T) {
	l := &owners.List{}
	ok(t, l.SetCard("0042", "root-a", "blue"))
	ok(t, l.SetCard("42", "root-b", "rose"))
	if c, found := l.Card("00042"); !found || len(l.Cards) != 1 || c != (owners.Card{Serial: "42", Name: "root-b", Colour: "rose"}) {
		t.Errorf("%+v", l.Cards)
	}
	for what, err := range map[string]error{
		"no serial":          l.SetCard("", "root-a", "blue"),
		"letters":            l.SetCard("12a", "root-a", "blue"),
		"a name with spaces": l.SetCard("1", "My card", "blue"),
		"another colour":     l.SetCard("1", "root-a", "red"),
	} {
		if err == nil {
			t.Errorf("%s was taken", what)
		}
	}
	if len(l.Cards) != 1 {
		t.Errorf("a refused card is in the list: %+v", l.Cards)
	}
	if _, found := l.Card(""); found {
		t.Error("a card without a serial was found")
	}
}
