package goalterm

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"ritueel.id/ritueel/internal/app"
	"ritueel.id/ritueel/internal/places"
)

// The page of the app that chooses a folder or a file, at a terminal. The person types a path. As in the app it must be
// in one of the places of the computer, and is no hidden name and no link: the goal asks the computer for it again.

// The kinds of choice that are a file: the page has the same words.
const (
	chooseOldKey  = "old-key"
	chooseRequest = "request"
)

// chooseEndPlace is the folder with the files that can end a key.
const chooseEndPlace = "end-place"

// chooseKeyringPlace is the folder for the keyring file of a software key.
const chooseKeyringPlace = "keyring-place"

// whole is a path as the person typed it, made whole, "" for none. "~/" is not read by the program but by a shell, so it
// is read here.
func whole(path string) string {
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		if home, err := os.UserHomeDir(); err == nil {
			path = filepath.Join(home, rest)
		}
	}
	full, err := filepath.Abs(path)
	if err != nil || path == "" {
		return ""
	}
	return full
}

// locate splits a path into the place that holds it and the names from there. The nearest place wins.
func locate(all []places.Place, path string) (place string, way []string, ok bool) {
	for _, p := range all {
		rel, err := filepath.Rel(p.Path, path)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || len(p.Path) < len(place) {
			continue
		}
		place, way, ok = p.Path, []string{}, true
		if rel != "." {
			way = strings.Split(rel, string(filepath.Separator))
		}
	}
	return place, way, ok
}

// choose answers the page that chooses: a path, or back.
func (w *walker) choose(ctx context.Context, v *app.ChooseView) error {
	file := v.Kind == chooseOldKey || v.Kind == chooseRequest
	switch {
	case v.Why == "same":
		w.c.say("That is the folder of the other place. Choose another one.")
	case v.Why != "":
		w.c.say("ritueel cannot use that. A hidden name, a link and what is gone cannot be chosen.")
	}
	what, kind := "the folder, for example on a USB stick,", "folder"
	switch v.Kind {
	case chooseOldKey:
		what, kind = "the file of your old key", "file"
		w.c.say("Export your old GPG key to a file: gpg --export-secret-keys --armor YOUR-ADDRESS > old-key.asc")
	case chooseRequest:
		what, kind = "the request file", "file"
	case chooseEndPlace:
		what = "the folder with the files that can end a key, for example on a USB stick,"
	case chooseKeyringPlace:
		what = "the folder for the keyring file,"
	}
	w.c.say("It must be in one of these:")
	for _, p := range v.Places {
		w.c.say("  %s: %s", p.Name, p.Path)
	}
	for {
		w.c.say("Type the path of %s and press Enter, or type back, or stop.", what)
		line, err := w.c.line()
		switch {
		case err != nil || line == "stop":
			return w.stop(ctx)
		case line == "back":
			return w.act(ctx, `{"do":"choose-back"}`)
		}
		path := whole(line)
		info, err := os.Stat(path)
		if err != nil || info.IsDir() == file || (file && !info.Mode().IsRegular()) {
			w.c.say("There is no %s with this name.", kind)
			continue
		}
		place, way, ok := locate(v.Places, path)
		if !ok {
			w.c.say("That is in none of these.")
			continue
		}
		text, err := json.Marshal(map[string]any{"do": "choose-use", "place": place, "names": way})
		if err != nil {
			return err
		}
		return w.act(ctx, string(text))
	}
}
