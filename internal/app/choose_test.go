//go:build linux

package app

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/places"
	"ritueel.id/ritueel/internal/window"
)

// computer is the list of folders of a test: a real finder on a made-up home folder, without the disks of this machine.
type computer struct {
	*places.Finder
	home string
}

func newComputer(t *testing.T) *computer {
	t.Helper()
	home := filepath.Join(t.TempDir(), "person")
	for _, dir := range []string{"Documents/copies", "Documents/.secret", "Documents/first", "Downloads"} {
		if err := os.MkdirAll(filepath.Join(home, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, "Documents", "note.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(home, filepath.Join(home, "Documents", "way-out")); err != nil {
		t.Fatal(err)
	}
	return &computer{Finder: places.New(func(name string) string { return map[string]string{"HOME": home}[name] }), home: home}
}

func (c *computer) Places() ([]places.Place, error) {
	all, err := c.Finder.Places()
	return slices.DeleteFunc(all, func(p places.Place) bool { return !strings.HasPrefix(p.Path, c.home) }), err
}

func (c *computer) at(names ...string) string {
	return filepath.Join(append([]string{c.home}, names...)...)
}

// press sends an act and waits for the state that comes after it.
func (r *rig) press(text string, until func(View) bool) View {
	r.t.Helper()
	n, _ := r.view(0)
	if err := r.do(text); err != nil {
		r.t.Fatalf("%s: %v", text, err)
	}
	for {
		var v View
		if n, v = r.view(n); until(v) {
			return v
		}
	}
}

// pick is an act of the page that chooses a folder or a file.
func pick(word, place string, names ...string) string {
	return `{"do":"` + word + `","place":` + quoted(place) + `,"names":` + quoted0(names) + `}`
}

func quoted0(names []string) string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = quoted(n)
	}
	return "[" + strings.Join(out, ",") + "]"
}

func choosing(v View) bool { return v.Choose != nil }

// inFolder says that the page shows the folder at these names, with this word about the last press.
func inFolder(why string, names ...string) func(View) bool {
	return func(v View) bool {
		return v.Choose != nil && v.Choose.Folder != nil && v.Choose.Why == why && slices.Equal(v.Choose.Folder.Names, names)
	}
}

func shows(places ...string) func(View) bool {
	return func(v View) bool {
		return v.Choose == nil && v.Goal != nil && v.Goal.Now.Phase == PhaseForm && slices.Equal(v.Goal.Now.Places, places)
	}
}

func (r *rig) holdChoose(name string, v View) {
	r.t.Helper()
	holdViewAs(r.t, name, v, r.computer.home, "/home/person")
}

func (r *rig) refused(want error, acts ...string) {
	r.t.Helper()
	for _, text := range acts {
		if err := r.do(text); !errors.Is(err, want) {
			r.t.Errorf("%s: %v, want %v", text, err, want)
		}
	}
}

func TestAPlaceForFilesIsChosen(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	c := r.computer
	r.start()
	r.walk(at(StepEndPlaces, PhaseForm, func(n Now) bool { return n.Places != nil }))
	docs := c.at("Documents")
	r.refused(window.ErrNotNow, pick("choose-open", docs), pick("choose-use", docs), `{"do":"choose-places"}`, `{"do":"choose-back"}`,
		`{"do":"old-key-file"}`)
	r.refused(window.ErrMessage, `{"do":"change-place"}`, `{"do":"change-place","at":1,"path":"/"}`, `{"do":"choose-open","place":"/"}`,
		`{"do":"choose-use","names":[]}`, `{"do":"choose-use","place":"/","names":"x"}`, `{"do":"choose-back","at":1}`)

	v := r.press(`{"do":"change-place","at":1}`, choosing)
	if v.Choose.Kind != "backup-place" || v.Choose.Nth != 2 || v.Choose.Folder != nil || len(v.Choose.Places) != 3 {
		t.Fatalf("the page that chooses: %+v", v.Choose)
	}
	r.holdChoose("choose-places", v)
	// while the person chooses, the step behind takes nothing
	r.refused(window.ErrNotNow, `{"do":"places-chosen"}`, `{"do":"change-place","at":0}`)

	v = r.press(pick("choose-open", docs), inFolder(""))
	r.holdChoose("choose-folder", v)
	if f := v.Choose.Folder; f.NotShown != 1 || slices.ContainsFunc(f.Entries, func(e places.Entry) bool { return e.Name != "copies" && e.Name != "first" && e.Name != "note.txt" }) {
		t.Errorf("a link or a hidden name is listed: %+v", f)
	}
	// what cannot be opened leaves the folder that was there
	for _, name := range []string{".secret", "..", "way-out", "note.txt", "copies/.."} {
		r.press(pick("choose-open", docs, name), inFolder("closed"))
		r.press(pick("choose-open", docs), inFolder(""))
		r.press(pick("choose-use", docs, name), func(v View) bool {
			return name == "note.txt" && inFolder("")(v) || inFolder("closed")(v) // a file where a folder is wanted is nothing
		})
		r.press(pick("choose-open", docs), inFolder(""))
	}
	// a place that ritueel did not list, and a folder that is gone
	for _, gone := range []string{pick("choose-open", "/etc"), pick("choose-open", c.at("Documents", "copies")), pick("choose-use", "/etc"),
		pick("choose-open", docs, "nothing"), pick("choose-use", docs, "nothing")} {
		r.press(gone, func(v View) bool { return v.Choose != nil && v.Choose.Why == "gone" && v.Choose.Folder == nil })
		r.press(`{"do":"choose-places"}`, func(v View) bool { return v.Choose != nil && v.Choose.Why == "" })
	}
	// the other place
	r.press(pick("choose-open", docs), inFolder(""))
	before := r.walkTo().Goal.Now.Places
	if before[0] != "Blue stick" {
		t.Fatalf("the places are %q", before)
	}
	r.press(`{"do":"choose-back"}`, shows(before...))

	// Back drops the choice, and so does a stop
	r.press(`{"do":"change-place","at":0}`, choosing)
	r.press(`{"do":"choose-back"}`, shows(before...))
	r.press(`{"do":"change-place","at":0}`, choosing)
	// before the old key is in the bundle nothing is kept of a goal that stops
	r.press(`{"do":"stop"}`, func(v View) bool { return v.Goal == nil && v.Choose == nil })
	r.walk(at(StepEndPlaces, PhaseForm, func(n Now) bool { return n.Places != nil }))
	r.refused(window.ErrNotNow, `{"do":"change-place","at":2}`, `{"do":"change-place","at":-1}`)

	r.press(`{"do":"change-place","at":0}`, choosing)
	r.press(pick("choose-use", docs, "first"), shows("Documents/first", "Red stick"))
	r.press(`{"do":"change-place","at":1}`, choosing)
	r.press(pick("choose-open", docs), inFolder(""))
	r.press(pick("choose-use", docs, "first"), inFolder("same"))
	r.press(pick("choose-use", docs, "copies"), shows("Documents/first", "Documents/copies"))

	r.walk(at("files", PhaseForm, func(n Now) bool { return n.Places != nil }))
	// the first copy is written, so its place is fixed
	r.refused(window.ErrNotNow, `{"do":"change-place","at":0}`)
	r.press(`{"do":"change-place","at":1}`, choosing)
	r.press(`{"do":"choose-back"}`, shows("Documents/first", "Documents/copies"))
	r.walk(finished)
	r.finishedWell("day-a")
	for _, place := range []string{"first", "copies"} {
		if found, _ := filepath.Glob(c.at("Documents", place, "ritueel-*", noticeFolderName, "*")); len(found) == 0 {
			t.Errorf("no file that can end a key is in %s", place)
		}
	}
}

// walkTo is the state of now.
func (r *rig) walkTo() View {
	r.t.Helper()
	_, v := r.view(0)
	return v
}

func TestAPlaceThatIsGoneIsNotUsed(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	c := r.computer
	r.start()
	r.walk(at(StepEndPlaces, PhaseForm, func(n Now) bool { return n.Places != nil }))
	r.press(`{"do":"change-place","at":1}`, choosing)
	r.press(pick("choose-use", c.at("Documents"), "copies"), shows("Blue stick", "Documents/copies"))
	if err := os.Remove(c.at("Documents", "copies")); err != nil {
		t.Fatal(err)
	}
	// the press is for what was shown, which is not there: the page shows what there is, and waits for another press
	v := r.press(`{"do":"places-chosen"}`, shows("Blue stick", "Red stick"))
	if v.Goal.Steps[v.Goal.At].base().Kind != StepEndPlaces {
		t.Errorf("the goal went on with a place that is gone: %+v", v.Goal)
	}
}

func TestTheFirstPlaceIsAskedAgainAfterARestart(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	c := r.computer
	r.start()
	r.walk(at(StepEndPlaces, PhaseForm, func(n Now) bool { return n.Places != nil }))
	r.press(`{"do":"change-place","at":0}`, choosing)
	r.press(pick("choose-use", c.at("Documents"), "first"), shows("Documents/first", "Red stick"))
	r.walk(at("files", PhaseForm, func(n Now) bool { return n.Places != nil }))
	r.stop()
	r.start()
	r.walk(at("files", PhaseForm, func(n Now) bool { return n.Places != nil }))
	v := r.press(`{"do":"save-files"}`, choosing)
	if v.Choose.Nth != 1 || !r.person.read("first copy") {
		t.Errorf("the first place is not asked for: %+v, said %q", v.Choose, r.person.said)
	}
	r.press(pick("choose-use", c.at("Documents"), "first"), shows("Documents/first", "Red stick"))
	r.walk(finished)
	r.clean()
}

func TestTheFileOfTheOldKeyIsChosen(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	c := r.computer
	key := r.places.keys[0]
	r.places.keys = nil
	data, err := os.ReadFile(key.Path)
	if err != nil {
		t.Fatal(err)
	}
	downloads := c.at("Downloads")
	chosen := filepath.Join(downloads, "mine.gpg")
	if err := os.WriteFile(chosen, data, 0o600); err != nil {
		t.Fatal(err)
	}
	r.start()
	r.walk(at(StepOldKey, PhaseForm))
	r.refused(window.ErrNotNow, `{"do":"change-place","at":0}`)
	v := r.press(`{"do":"old-key-file"}`, choosing)
	if v.Choose.Kind != "old-key" || v.Choose.Nth != 0 {
		t.Fatalf("the page that chooses: %+v", v.Choose)
	}
	v = r.press(pick("choose-open", downloads), inFolder(""))
	r.holdChoose("choose-old-key", v)
	// a folder is no file
	r.press(pick("choose-use", downloads), inFolder(""))
	r.press(pick("choose-use", c.at("Documents"), "copies"), inFolder(""))
	r.press(pick("choose-use", c.at("Documents"), "way-out"), inFolder("closed"))
	picked := func(v View) bool {
		return v.Choose == nil && v.Goal.Now.OldKey != nil && v.Goal.Now.OldKey.File == "mine.gpg" && v.Goal.Now.Ask != nil
	}
	r.press(pick("choose-use", downloads, "mine.gpg"), picked)

	// a link that took the place of the file is not read
	if err := errors.Join(os.Remove(chosen), os.Symlink(key.Path, chosen)); err != nil {
		t.Fatal(err)
	}
	r.press(`{"do":"ask","kind":"old-key"}`, func(v View) bool { return v.Goal.Now.OldKey.NoFile })
	if n := r.person.count("Open your old key"); n != 0 {
		t.Errorf("a file behind a link was opened: %d questions", n)
	}
	if err := errors.Join(os.Remove(chosen), os.WriteFile(chosen, data, 0o600)); err != nil {
		t.Fatal(err)
	}
	r.press(`{"do":"old-key-file"}`, choosing)
	r.press(pick("choose-use", downloads, "mine.gpg"), picked)
	r.walk(finished)
	r.clean()
}
