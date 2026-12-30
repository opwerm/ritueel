// Package apppage holds the app page of ritueel: the screens that the window shows. The command `ritueel app` shows them.
//
// The page is written in TypeScript, in ui/src/app. `just ui-program` builds it into files/app, and the Go compiler takes it
// from there into the program. git keeps no built page, so a program that was compiled without that step has none, and
// [Files] says so.
package apppage

import (
	"embed"
	"errors"
	"io/fs"
)

//go:embed all:files
var files embed.FS

// ErrNotBuilt says that this program was compiled without the page.
var ErrNotBuilt = errors.New("this ritueel was built without its window page. Run \"just ui-program\" and build it again")

// Files returns the files of the page, for the field App of window.Options.
func Files() (fs.FS, error) { return in(files) }

func in(all fs.FS) (fs.FS, error) {
	app, err := fs.Sub(all, "files/app")
	if err != nil {
		return nil, err
	}
	if _, err := fs.Stat(app, "index.html"); err != nil {
		return nil, ErrNotBuilt
	}
	return app, nil
}
