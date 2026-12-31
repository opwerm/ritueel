package ceremony_test

import (
	"os"
	"path/filepath"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
)

// A folder is left behind only when nothing was recorded in it. An adoption that stopped after its root file, in a folder
// that holds a completed ceremony, is left to close and its words.
func TestAFolderWithACompletedRecordIsNotBeyondClose(t *testing.T) {
	s := qwPick(t, "open, signatures", 5)
	beyond := func(t *testing.T, bundle, name string) bool {
		t.Helper()
		fsys, err := fsx.OpenFS(bundle)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = fsys.Close() }()
		is, err := ceremony.AdoptionBeyondClose(t.Context(), fsys, name)
		if err != nil {
			t.Fatal(err)
		}
		return is
	}
	stand := func(t *testing.T, bundle, label string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(bundle, "roots", label), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(bundle, "roots", label, "root.json"), []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("nothing recorded", func(t *testing.T) {
		w := qwNewWorld(t, s.tree)
		stand(t, w.bundle(), "A")
		if !beyond(t, w.bundle(), s.name) {
			t.Error("an adoption with a root file and no record is not beyond close")
		}
	})

	t.Run("a completed ceremony", func(t *testing.T) {
		qwAllStops(t)
		w := qwNewWorld(t, qwKept.whole.tree)
		from := qwNewWorld(t, s.tree)
		const second = "20261127T120000Z-apply"
		qwAddAttempt(t, w, from, s, second, func(p *files.Plan, a *files.Attempt) {
			r := *p.Root
			r.Label = "B"
			p.Root = &r
			a.Root = "B"
		})
		stand(t, w.bundle(), "B")
		if beyond(t, w.bundle(), second) {
			t.Error("a folder with a completed ceremony is left behind")
		}
	})
}
