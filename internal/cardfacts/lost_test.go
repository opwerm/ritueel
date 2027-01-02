//go:build linux || darwin

package cardfacts_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/cardview"
	"ritueel.id/ritueel/internal/ceremony/ceremonytest"
	"ritueel.id/ritueel/internal/ceremony/companytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

// lose removes the folders, and every file of roots/ that keep does not take. It returns how many files of roots/ stay.
func lose(t *testing.T, dir string, keep func(name string) bool, folders ...string) (left int) {
	t.Helper()
	for _, name := range folders {
		if err := os.RemoveAll(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	err := filepath.WalkDir(filepath.Join(dir, "roots"), func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil || d.IsDir():
			return err
		case keep(filepath.ToSlash(p)):
			left++
			return nil
		}
		return os.Remove(p)
	})
	if err != nil {
		t.Fatal(err)
	}
	return left
}

func rootFile(name string) bool { return strings.HasSuffix(name, "/"+files.RootJSONFile) }

// A folder that lost its history still says in roots/ that a key was made or taken over. It is never a folder without a
// key, whatever else is gone with the history: every card that has a name is refused.
func TestAFolderThatLostItsHistoryIsNotRead(t *testing.T) {
	for kind, made := range map[string]struct {
		dir func(t *testing.T) string
		// card is one that a root file names, "" for none that the test knows.
		card string
	}{
		"main keys on cards": {func(t *testing.T) string { return person(t, 2).Dir }, rootOne},
		"the first key of a person": {func(t *testing.T) string {
			b := onCards(t, 2)
			b.FirstBirth(nil)
			return b.Dir
		}, rootOne},
		"a key that was taken over": {func(t *testing.T) string {
			b := severaltest.New(t)
			b.Adopt()
			return b.Dir
		}, ""},
		"a company root on cards": {func(t *testing.T) string { return company(t).Dir }, ""},
		"a root in key files": {func(t *testing.T) string {
			return ceremonytest.Bundle(t, ceremonytest.Options{Step: ceremonytest.Recorded}).Dir
		}, ""},
	} {
		for what, keep := range map[string]func(name string) bool{
			"only the root files":    rootFile,
			"all of roots":           func(string) bool { return true },
			"all but the root files": func(name string) bool { return !rootFile(name) },
		} {
			t.Run(kind+", "+what, func(t *testing.T) {
				dir := made.dir(t)
				put(t, dir, "ritueel.yaml", []byte(settings))
				w := newWorld(t)
				w.owner("Ada", dir)
				w.card(spare, "spare-a")
				if lose(t, dir, keep, "history", "trust", "requests", "sealed") == 0 {
					t.Skip("this kind has no such file")
				}
				r, v := w.read(card(t, spare))
				refused(t, "a card of the list", v, cardview.ReasonFolder)
				says(t, r, "no record of the history lists roots/")
				if made.card == "" || what == "all but the root files" {
					return
				}
				if !slices.ContainsFunc(r.Input.Folders[0].Keys, func(k cardview.Key) bool {
					return k.State == cardview.KeyInUse && slices.ContainsFunc(k.Homes, func(h cardview.Home) bool { return h.Serial == made.card })
				}) {
					t.Errorf("no key in use on the card that the root file names: %+v", r.Input.Folders[0].Keys)
				}
			})
		}
	}
}

// The sealed file of an encryption key that ritueel made is left alone: the check of the history refuses it.
func TestASealedKeyWithoutAHistoryIsNotRead(t *testing.T) {
	b := person(t, 2)
	b.Make("B", 1, later)
	w := newWorld(t)
	w.owner("Ada", b.Dir)
	w.card(spare, "spare-a")
	lose(t, b.Dir, func(string) bool { return false }, "history", "trust", "requests")
	_, v := w.read(card(t, spare))
	refused(t, "a card of the list", v, cardview.ReasonFolder)
}

// What a stopped birth leaves in roots/ is explained: by its journal while it is open, and by the closing record after
// that. A file that neither of them knows is not.
func TestTheRootFilesOfAStoppedBirthAreExplained(t *testing.T) {
	for name, stop := range map[string]func(b *companytest.Bundle, c *companytest.Ceremony){
		"open":   func(b *companytest.Bundle, c *companytest.Ceremony) { b.Stop(c, rootFile) },
		"closed": func(b *companytest.Bundle, c *companytest.Ceremony) { b.Close(c, rootFile) },
	} {
		t.Run(name, func(t *testing.T) {
			b := company(t)
			stop(b, b.Add("C", "A", replacesB))
			if _, err := os.Stat(filepath.Join(b.Dir, "roots", "C", files.RootJSONFile)); err != nil {
				t.Fatal(err)
			}
			w := newWorld(t)
			w.owner("Example", b.Dir)
			w.ok(os.MkdirAll(filepath.Join(b.Dir, "roots", "D", "attestation"), 0o700)) // a folder without files is no key
			_, v := w.clean(card(t, spare))
			allowed(t, "a spare card", v, cardview.NormalYes, cardview.NormalYes)

			put(t, b.Dir, "roots/D/attestation/card.pem", []byte("x"))
			r, _ := w.read(card(t, spare))
			says(t, r, "no record of the history lists roots/D")
		})
	}
}

// The mark "Never empty this card" goes from the real list to the answer, by the serial number, also without a name.
func TestTheMarkOfTheListIsRead(t *testing.T) {
	w := newWorld(t)
	w.ok(w.list.MarkNeverEmpty(spare))
	for serial, want := range map[string]cardview.Tri{spare: cardview.Yes, dayCard: cardview.No} {
		if r, _ := w.read(card(t, serial)); r.NeverEmpty != want {
			t.Errorf("the mark is %v, want %v", r.NeverEmpty, want)
		}
	}
}
