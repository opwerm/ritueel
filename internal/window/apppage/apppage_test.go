package apppage

import (
	"errors"
	"io/fs"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
)

func TestAProgramWithoutThePageSaysSo(t *testing.T) {
	for name, all := range map[string]fstest.MapFS{
		"nothing built":       {"files/README.md": {}},
		"a build cut in half": {"files/README.md": {}, "files/app/assets/index.js": {}},
	} {
		if app, err := in(all); app != nil || !errors.Is(err, ErrNotBuilt) {
			t.Errorf("%s: got %v, %v", name, app, err)
		}
	}
	app, err := in(fstest.MapFS{"files/app/index.html": {Data: []byte("x")}, "files/README.md": {}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Stat(app, "index.html"); err != nil {
		t.Error(err)
	}
	if _, err := fs.Stat(app, "README.md"); err == nil {
		t.Error("the window would give out a file that is no part of the page")
	}
}

// Every file that the page names is there. What the page may hold and do is checked with its build, ui/scripts/check-program.mjs.
func TestTheBuiltPageIsWhole(t *testing.T) {
	app, err := Files()
	if errors.Is(err, ErrNotBuilt) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	html, err := fs.ReadFile(app, "index.html")
	if err != nil {
		t.Fatal(err)
	}
	named := regexp.MustCompile(`(?:src|href)="([^"]*)"`).FindAllSubmatch(html, -1)
	if len(named) < 4 {
		t.Fatalf("the page names only %d files", len(named))
	}
	for _, one := range named {
		name, fromTheTop := strings.CutPrefix(string(one[1]), "/")
		if !fromTheTop {
			t.Errorf("%q is no file of the page", one[1])
		} else if _, err := fs.Stat(app, name); err != nil {
			t.Error(err)
		}
	}
}
