//go:build linux || darwin

package folderoff_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/folderoff"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/owners"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

const name = "Eve Example"

type world struct {
	t     *testing.T
	home  string
	store *owners.Store
}

func newWorld(t *testing.T) *world {
	t.Helper()
	home := t.TempDir()
	store, err := owners.New(home)
	if err != nil {
		t.Fatal(err)
	}
	return &world{t: t, home: home, store: store}
}

func (w *world) ok(err error) {
	w.t.Helper()
	if err != nil {
		w.t.Fatal(err)
	}
}

// list enters the owner with the folders, and a card with a name and a look.
func (w *world) list(owner string, dirs ...string) {
	w.t.Helper()
	l, err := w.store.Read()
	if err != nil {
		l = &owners.List{}
	}
	if l.Owner(owner) == nil {
		_, err := l.AddOwner(owner)
		w.ok(err)
	}
	for _, d := range dirs {
		w.ok(l.AddBundle(owner, d))
	}
	w.ok(l.SetCard("1111111", "root-a", "blue"))
	w.ok(l.SetLook("1111111", "eel", "on my keys"))
	w.ok(w.store.Save(l))
}

func (w *world) read() *owners.List {
	w.t.Helper()
	l, err := w.store.Read()
	w.ok(err)
	return l
}

func (w *world) look(dir string) *folderoff.Facts {
	w.t.Helper()
	f, err := folderoff.Look(context.Background(), w.store, dir)
	w.ok(err)
	return f
}

// bundle is a folder with keys on two root cards, outside the default place.
func (w *world) bundle() string {
	w.t.Helper()
	return w.keys().Dir
}

// keys is a bundle with an adopted key, and the keys that were made on two root cards.
func (w *world) keys() *severaltest.Bundle {
	w.t.Helper()
	b := severaltest.New(w.t)
	b.Attested = true
	b.EditRoot = func(r *files.RootJSON) {
		r.StoreRef = &files.StoreRef{Serial: map[string]string{"B": "1111111", "C": "2222222"}[r.Label], Row: 2}
	}
	b.Adopt()
	b.Birth()
	// the settings of severaltest are a stub, and this one reads them
	w.ok(os.WriteFile(filepath.Join(b.Dir, "ritueel.yaml"), []byte(settings), 0o644))
	return b
}

const settings = `version: 1
name: Example
release_address: release@example.org
policy:
  stores: [piv, openpgp-card, aws-kms]
  min_firmware: 5.7.0
  pin_policy: [once, always]
  require_name_constraints: true
  validity_months: 13
`

func TestAnOpenCeremonyOfTheFolderRefuses(t *testing.T) {
	w := newWorld(t)
	b := w.keys()
	b.StoppedBind("B", "sign", "day", severaltest.Card{Name: "day-b", Serial: "4444444"}, severaltest.Born.AddDate(0, 2, 0))
	w.list(name, b.Dir)
	// without the record that closed it, the ceremony is open
	entries, err := os.ReadDir(filepath.Join(b.Dir, "history"))
	w.ok(err)
	w.ok(os.RemoveAll(filepath.Join(b.Dir, "history", entries[len(entries)-1].Name())))
	f := w.look(b.Dir)
	if !strings.Contains(string(f.Refused), "ceremony") {
		t.Fatalf("%q, state %d", f.Refused, f.State)
	}
	var refused folderoff.Refused
	if err := f.Forget(context.Background(), name); !errors.As(err, &refused) {
		t.Fatal(err)
	}
}

// tree is a digest of every file and link below dir.
func tree(t *testing.T, dir string) [32]byte {
	t.Helper()
	h := sha256.New()
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		h.Write([]byte(path + "\x00" + info.Mode().String()))
		if d.Type().IsRegular() {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			h.Write(data)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return [32]byte(h.Sum(nil))
}

func TestTheFolderGoesAndNothingElse(t *testing.T) {
	w := newWorld(t)
	dir := w.bundle()
	other := filepath.Join(t.TempDir(), "second")
	w.ok(os.Mkdir(other, 0o700))
	w.list(name, dir, other)
	before := tree(t, dir)
	cards := w.read().Cards

	f := w.look(dir + "/")
	if f.Owner != name || f.Path != dir || f.State != folderoff.Read || f.Own || f.Refused != "" {
		t.Fatalf("%+v", f)
	}
	if f.InUse == 0 || len(f.Cards) == 0 {
		t.Errorf("no key in use or no card: %d, %q", f.InUse, f.Cards)
	}
	words := strings.Join(f.Lines(), "\n")
	if !strings.Contains(words, "in use") || !strings.Contains(words, "no longer warns") || strings.Contains(words, "1111111") {
		t.Errorf("the words:\n%s", words)
	}
	w.ok(f.Forget(context.Background(), name))
	l := w.read()
	if got := l.Owner(name).Bundles; !slices.Equal(got, []string{other}) {
		t.Errorf("the folders: %q", got)
	}
	if !slices.Equal(l.Cards, cards) {
		t.Errorf("the cards changed: %+v", l.Cards)
	}
	if tree(t, dir) != before {
		t.Error("a file of the folder changed")
	}
	if done := strings.Join(f.Done(), " "); !strings.Contains(done, "Nothing was deleted: the folder is still at "+dir) {
		t.Error(done)
	}
	if _, err := folderoff.Look(context.Background(), w.store, dir); !errors.Is(err, folderoff.ErrNotListed) {
		t.Errorf("a second time: %v", err)
	}
}

func TestAnotherNameChangesNothing(t *testing.T) {
	w := newWorld(t)
	dir := w.bundle()
	w.list(name, dir)
	f := w.look(dir)
	for _, typed := range []string{"", "eve example", name + " ", "Eve"} {
		if err := f.Forget(context.Background(), typed); !errors.Is(err, folderoff.ErrName) {
			t.Errorf("%q: %v", typed, err)
		}
	}
	if len(w.read().Owner(name).Bundles) != 1 {
		t.Error("the folder is gone")
	}
}

func TestAListThatChangedSinceThePageIsNotWritten(t *testing.T) {
	w := newWorld(t)
	dir := w.bundle()
	w.list(name, dir)
	f := w.look(dir)
	second := filepath.Join(t.TempDir(), "second")
	w.list(name, second)
	if err := f.Forget(context.Background(), name); !errors.Is(err, folderoff.ErrChanged) {
		t.Fatal(err)
	}
	if got := w.read().Owner(name).Bundles; !slices.Equal(got, []string{dir, second}) {
		t.Errorf("%q", got)
	}
}

func TestALinkNamesTheFolderOfTheList(t *testing.T) {
	w := newWorld(t)
	dir := w.bundle()
	w.list(name, dir)
	link := filepath.Join(t.TempDir(), "link")
	w.ok(os.Symlink(dir, link))
	if f := w.look(link + "/"); f.Path != dir {
		t.Errorf("%q", f.Path)
	}
	if _, err := folderoff.Look(context.Background(), w.store, t.TempDir()); !errors.Is(err, folderoff.ErrNotListed) {
		t.Errorf("a folder that is not listed: %v", err)
	}
}

func TestAFolderThatIsNotThereOrDamagedCanGo(t *testing.T) {
	for what, state := range map[string]folderoff.State{"missing": folderoff.Missing, "damaged": folderoff.Unreadable} {
		t.Run(what, func(t *testing.T) {
			w := newWorld(t)
			dir := filepath.Join(t.TempDir(), "keys")
			if state == folderoff.Unreadable {
				w.ok(os.Mkdir(dir, 0o700))
				w.ok(os.WriteFile(filepath.Join(dir, "ritueel.yaml"), []byte("nonsense: ["), 0o600))
			}
			w.list(name, dir)
			f := w.look(dir)
			if f.State != state || f.Refused != "" || !strings.Contains(strings.Join(f.Lines(), " "), "cannot say which cards and keys") {
				t.Fatalf("%+v %q", f, f.Lines())
			}
			w.ok(f.Forget(context.Background(), name))
			if len(w.read().Owner(name).Bundles) != 0 {
				t.Error("the folder is still listed")
			}
		})
	}
}

func TestAFolderOfTheOwnPlaceIsSaidToBeReadStill(t *testing.T) {
	w := newWorld(t)
	dir := filepath.Join(w.store.DataPath(), "eve-example", "eve-example")
	w.ok(os.MkdirAll(dir, 0o700))
	w.list(name, dir)
	f := w.look(dir)
	words := strings.Join(append(f.Lines(), f.Done()...), " ")
	if !f.Own || !strings.Contains(words, "still reads") || strings.Contains(words, "no longer warns") {
		t.Errorf("%v %s", f.Own, words)
	}
}

func TestAStoppedPlanOfTheFolderRefuses(t *testing.T) {
	w := newWorld(t)
	dir := w.bundle()
	w.list(name, dir)
	f := w.look(dir)
	o := *w.read().Owner(name)
	w.ok(os.MkdirAll(w.store.OwnerPath(o), 0o700))
	plan := &owners.Plan{AgreedAt: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), Bundle: filepath.Base(dir),
		Answers: guide.Answers{Goal: guide.GoalAddCard, Key: guide.KeyGPG, Place: guide.PlaceCards,
			Names: guide.Names{Root: []string{"root-a", "root-b"}, NewDaily: []string{"day-b"}}}}
	w.ok(w.store.SavePlan(o, plan))
	// the plan came after the page was shown
	var refused folderoff.Refused
	if err := f.Forget(context.Background(), name); !errors.As(err, &refused) || !strings.Contains(err.Error(), "did not finish") {
		t.Fatal(err)
	}
	now := w.look(dir)
	if now.Refused == "" {
		t.Fatal("not refused")
	}
	if err := now.Forget(context.Background(), name); !errors.As(err, &refused) {
		t.Fatal(err)
	}
	if len(w.read().Owner(name).Bundles) != 1 {
		t.Error("the folder is gone")
	}
	// a plan of another folder of the owner does not hold this one
	w.ok(w.store.DropPlan(o, plan))
	plan.Bundle = "another"
	w.ok(w.store.SavePlan(o, plan))
	if got := w.look(dir).Refused; got != "" {
		t.Error(got)
	}
}
