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
	"strconv"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/cardfacts"
	"ritueel.id/ritueel/internal/cardview"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/folderoff"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/jsonset"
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
	words := strings.Join(f.Lines(raw), "\n")
	if !strings.Contains(words, "in use") || !strings.Contains(words, "no longer warns") || strings.Contains(words, "1111111") ||
		!strings.Contains(words, "can then empty these cards, after a longer yes. That deletes the keys for ever.") {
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
	if done := strings.Join(f.Done(raw), " "); !strings.Contains(done, "Nothing of the folder was deleted: it is still at "+dir) ||
		!strings.Contains(done, "deletes the keys for ever") {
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
			want := map[folderoff.State]string{folderoff.Missing: "is not there", folderoff.Unreadable: "cannot be read whole"}[state]
			if f.State != state || f.Refused != "" || !strings.Contains(strings.Join(f.Lines(raw), " "), want) {
				t.Fatalf("%+v %q", f, f.Lines(raw))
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
	words := strings.Join(append(f.Lines(raw), f.Done(raw)...), " ")
	if !f.Own || !strings.Contains(words, "still reads") || strings.Contains(words, "no longer warns") {
		t.Errorf("%v %s", f.Own, words)
	}
	if done := strings.Join(f.Done(raw), " "); !strings.Contains(done, "move the folder out of "+w.store.DataPath()) {
		t.Errorf("after the yes: %s", done)
	}
}

// A link in the default place is read as a folder there is.
func TestALinkInTheOwnPlaceIsSaidToBeReadStill(t *testing.T) {
	w := newWorld(t)
	link := filepath.Join(w.store.DataPath(), "eve-example", "keys")
	w.ok(os.MkdirAll(filepath.Dir(link), 0o700))
	w.ok(os.Symlink(w.bundle(), link))
	w.list(name, link)
	f := w.look(link)
	if words := strings.Join(f.Lines(raw), " "); !f.Own || !strings.Contains(words, "still reads") {
		t.Errorf("%v %s", f.Own, words)
	}
}

func raw(s string) string { return s }

// refusals are those of the GPG part of the card 1111111, as the emptying of a card reads them.
func (w *world) refusals() (out []string) {
	w.t.Helper()
	r := cardfacts.Read(context.Background(), w.home, "", cardview.Card{Serial: 1111111, Whole: true})
	for _, f := range cardview.Of(r.Input).OpenPGP.Verdict.Refusals {
		out = append(out, f.Reason)
	}
	return out
}

// plan saves a stopped plan of the owner for the folder with this name.
func (w *world) plan(bundle string) (owners.Owner, *owners.Plan) {
	w.t.Helper()
	o := *w.read().Owner(name)
	w.ok(os.MkdirAll(w.store.OwnerPath(o), 0o700))
	p := &owners.Plan{AgreedAt: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), Bundle: bundle,
		Answers: guide.Answers{Goal: guide.GoalAddCard, Key: guide.KeyGPG, Place: guide.PlaceCards,
			Names: guide.Names{Root: []string{"root-a", "root-b"}, NewDaily: []string{"day-b"}}}}
	w.ok(w.store.SavePlan(o, p))
	return o, p
}

// damaged is a folder that stands there and cannot be read.
func (w *world) damaged() string {
	w.t.Helper()
	dir := filepath.Join(w.t.TempDir(), "keys")
	w.ok(os.Mkdir(dir, 0o700))
	w.ok(os.WriteFile(filepath.Join(dir, "ritueel.yaml"), []byte("nonsense: ["), 0o600))
	return dir
}

func TestThePlanOfAFolderThatCannotBeReadEndsWithIt(t *testing.T) {
	for what, make := range map[string]func(w *world) string{
		"missing": func(w *world) string { return filepath.Join(w.t.TempDir(), "keys") },
		"damaged": (*world).damaged,
	} {
		t.Run(what, func(t *testing.T) {
			w := newWorld(t)
			dir := make(w)
			w.list(name, dir)
			o, _ := w.plan("keys")
			if !slices.Contains(w.refusals(), cardview.ReasonInPlan) {
				t.Fatalf("the plan holds no card: %q", w.refusals())
			}
			f := w.look(dir)
			if words := strings.Join(f.Lines(raw), " "); !f.EndsPlan || f.Refused != "" || !strings.Contains(words, "ends too") || !strings.Contains(words, "cannot be gone on with") {
				t.Fatalf("%q %s", f.Refused, words)
			}
			w.ok(f.Forget(context.Background(), name))
			if _, err := w.store.ReadPlan(o); !errors.Is(err, owners.ErrMissing) {
				t.Errorf("the plan: %v", err)
			}
			if got := w.refusals(); slices.Contains(got, cardview.ReasonInPlan) {
				t.Errorf("the card is still in a plan: %q", got)
			}
		})
	}
}

func TestAPlanOfAnotherFolderStays(t *testing.T) {
	w := newWorld(t)
	dir, second := filepath.Join(t.TempDir(), "keys"), filepath.Join(t.TempDir(), "other")
	w.list(name, dir, second)
	o, _ := w.plan("other")
	f := w.look(dir)
	if f.EndsPlan {
		t.Fatal("the plan of another folder would end")
	}
	w.ok(f.Forget(context.Background(), name))
	_, err := w.store.ReadPlan(o)
	w.ok(err)
}

func TestAPlanThatCannotBeReadIsNotDeleted(t *testing.T) {
	w := newWorld(t)
	dir := filepath.Join(t.TempDir(), "keys")
	w.list(name, dir)
	o, _ := w.plan("keys")
	file := filepath.Join(w.store.OwnerPath(o), "plan.json")
	w.ok(os.WriteFile(file, []byte("{"), 0o600))
	f := w.look(dir)
	if !strings.Contains(string(f.Refused), file) || !strings.Contains(string(f.Refused), "by hand") {
		t.Fatal(f.Refused)
	}
	var refused folderoff.Refused
	if err := f.Forget(context.Background(), name); !errors.As(err, &refused) {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); err != nil || len(w.read().Owner(name).Bundles) != 1 {
		t.Errorf("something went: %v", err)
	}
}

// The plan is ended first. A list that cannot be written after that leaves a state from which the same can be done again.
func TestACutBetweenThePlanAndTheListCanBeDoneAgain(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes in every folder")
	}
	w := newWorld(t)
	dir := filepath.Join(t.TempDir(), "keys")
	w.list(name, dir)
	o, _ := w.plan("keys")
	f := w.look(dir)
	settingsDir := filepath.Dir(w.store.ListPath())
	w.ok(os.Chmod(settingsDir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(settingsDir, 0o700) })
	if err := f.Forget(context.Background(), name); !errors.Is(err, folderoff.ErrHalf) {
		t.Fatal(err)
	}
	if _, err := w.store.ReadPlan(o); !errors.Is(err, owners.ErrMissing) {
		t.Fatalf("the plan was not ended first: %v", err)
	}
	w.ok(os.Chmod(settingsDir, 0o700))
	if len(w.read().Owner(name).Bundles) != 1 {
		t.Fatal("the folder is gone")
	}
	w.ok(w.look(dir).Forget(context.Background(), name))
	if len(w.read().Owner(name).Bundles) != 0 {
		t.Error("the folder is still listed")
	}
}

// One stray file makes the folder unreadable. What was read is still said, and the open ceremony too.
func TestWhatCouldBeReadOfADamagedFolderIsSaid(t *testing.T) {
	w := newWorld(t)
	b := w.keys()
	b.StoppedBind("B", "sign", "day", severaltest.Card{Name: "day-b", Serial: "4444444"}, severaltest.Born.AddDate(0, 2, 0))
	entries, err := os.ReadDir(filepath.Join(b.Dir, "history"))
	w.ok(err)
	w.ok(os.RemoveAll(filepath.Join(b.Dir, "history", entries[len(entries)-1].Name())))
	w.ok(os.WriteFile(filepath.Join(b.Dir, "trust", "note.txt"), []byte("x"), 0o600))
	w.list(name, b.Dir)
	f := w.look(b.Dir)
	words := strings.Join(f.Lines(raw), "\n")
	for _, want := range []string{"cannot be read whole: ", "note.txt", "at least " + strconv.Itoa(f.InUse), "A ceremony in this folder stopped"} {
		if f.State != folderoff.Unreadable || f.InUse == 0 || !strings.Contains(words, want) {
			t.Errorf("no %q (state %d, %d keys):\n%s", want, f.State, f.InUse, words)
		}
	}
}

func TestANameThatCannotBeTypedSafely(t *testing.T) {
	w := newWorld(t)
	const owner = "Évé Example"
	dir := filepath.Join(t.TempDir(), "My Keys")
	w.list(owner, dir)
	f := w.look(dir)
	if words := strings.Join(f.Lines(jsonset.Escape), "\n"); f.Answer() != "take it off" || !strings.Contains(words, "My Keys") ||
		!strings.Contains(words, `\u00c9v\u00e9`) || !strings.Contains(words, `you type "take it off"`) {
		t.Errorf("%q\n%s", f.Answer(), words)
	}
	if err := f.Forget(context.Background(), owner); !errors.Is(err, folderoff.ErrName) {
		t.Error(err)
	}
	w.ok(f.Forget(context.Background(), "take it off"))
}

// A folder of a practice that was deleted blocks every named card until it is off the list of practising.
func TestAFolderOfAPracticeCanGo(t *testing.T) {
	w := newWorld(t)
	w.list(name)
	practice, err := owners.OpenPractice(w.home, "")
	w.ok(err)
	l := &owners.List{}
	_, err = l.AddOwner("Practice")
	w.ok(err)
	dir := filepath.Join(practice.DataPath(), "practice", "practice")
	w.ok(l.AddBundle("Practice", dir))
	w.ok(practice.Save(l))
	before := w.refusals()
	f, err := folderoff.LookBoth(context.Background(), w.store, practice, dir)
	w.ok(err)
	if !f.Practice {
		t.Fatalf("%+v", f)
	}
	w.ok(f.Forget(context.Background(), "Practice"))
	if after := w.refusals(); len(after) >= len(before) {
		t.Errorf("before %q, after %q", before, after)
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
